// Daily DB-IP Lite refresh (#113 Phase A1, ADR-029).
//
// Once a day the observation-jobs function checks whether a newer monthly
// release exists. Only then does it download the country and ASN databases
// (public CC BY 4.0 data, no account or key), validate both, and store the
// original .mmdb.gz files in the private `geoip` bucket with their hashes.
// Ingest later offers the newest stored release to the shipper through
// short-lived signed URLs. A failed download or check stores nothing, so the
// sensor keeps its current database; the next day's run tries again.
// No source address is ever involved here.

import { ipv4Bytes, MmdbError, MmdbReader } from "./mmdb.ts";

export const DBIP_BASE_URL = "https://download.db-ip.com/free";
export const GEOIP_BUCKET = "geoip";
/**
 * Compressed and uncompressed size caps (each file is about 5 MB / 9 MB today).
 * Peak live memory during the ASN step is both compressed files plus the ASN
 * database twice (chunks and the joined copy): 2 x 32 + 2 x 64 = 192 MiB, under
 * the 256 MB Edge Function limit.
 */
export const MAX_GZ_BYTES = 32 * 1024 * 1024;
export const MAX_MMDB_BYTES = 64 * 1024 * 1024;
/** Releases kept in the bucket; older ones are deleted. */
export const KEEP_RELEASES = 3;

export type GeoipKind = "country" | "asn";

const EXPECTED_TYPE: Record<GeoipKind, RegExp> = {
  country: /^DBIP-Country-Lite\b/,
  asn: /^DBIP-ASN-Lite\b/,
};

export interface GeoipFile {
  object: string;
  gzSha256: string;
  mmdbSha256: string;
  gzBytes: number;
  buildEpoch: number;
}

export interface GeoipRelease {
  version: string;
  country: GeoipFile;
  asn: GeoipFile;
}

export interface GeoipRepository {
  /** Newest stored release version (YYYY-MM), or null. */
  latestVersion(): Promise<string | null>;
  listVersions(): Promise<string[]>;
  uploadObject(path: string, body: Uint8Array): Promise<void>;
  insertRelease(release: GeoipRelease): Promise<void>;
  deleteRelease(version: string, objects: string[]): Promise<void>;
}

export interface GeoipRefreshResult {
  status: "up_to_date" | "stored" | "not_published";
  version: string;
  pruned: number;
}

/** YYYY-MM for a date in UTC, shifted by `monthsBack`. */
export function monthVersion(now: Date, monthsBack = 0): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - monthsBack, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

export function objectPath(version: string, kind: GeoipKind): string {
  return `dbip-lite/${version}/${kind}.mmdb.gz`;
}

export function releaseUrl(version: string, kind: GeoipKind): string {
  return `${DBIP_BASE_URL}/dbip-${kind}-lite-${version}.mmdb.gz`;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Reads a response body with a hard byte cap (no trust in Content-Length). */
async function readCapped(stream: ReadableStream<Uint8Array>, cap: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) {
        // Stop the transfer (or the gzip pipeline) now, not at its timeout.
        await reader.cancel().catch(() => undefined);
        throw new Error("download exceeds the size cap");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function gunzipCapped(gz: Uint8Array, cap = MAX_MMDB_BYTES): Promise<Uint8Array> {
  const stream = new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"));
  try {
    return await readCapped(stream, cap);
  } catch (err) {
    if (err instanceof Error && err.message === "download exceeds the size cap") {
      throw new Error("decompressed database exceeds the size cap");
    }
    throw new Error("database is not valid gzip");
  }
}

/**
 * Structural and content checks before a file may reach a sensor: the expected
 * database type, IPv6 tree (IPv4 lives inside it), a recent build, and fixed
 * well-known lookups with the fields the shipper reads.
 */
export function validateDatabase(kind: GeoipKind, mmdb: Uint8Array, now: Date): number {
  let reader: MmdbReader;
  try {
    reader = new MmdbReader(mmdb);
  } catch (err) {
    throw new Error(`${kind} database is malformed: ${err instanceof MmdbError ? err.message : "parse error"}`);
  }
  const meta = reader.metadata;
  if (!EXPECTED_TYPE[kind].test(meta.databaseType)) {
    throw new Error(`${kind} database has an unexpected type`);
  }
  if (meta.ipVersion !== 6) throw new Error(`${kind} database is not an IPv6 tree`);
  const ageDays = (now.getTime() / 1000 - meta.buildEpoch) / 86_400;
  if (ageDays > 120 || ageDays < -2) throw new Error(`${kind} database build time is implausible`);

  const probe = (ip: string): Record<string, unknown> | null => {
    try {
      const value = reader.lookup(ipv4Bytes(ip));
      return value && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)
        ? (value as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  };
  // Long-stable allocations: Google Public DNS and Cloudflare DNS.
  for (const [ip, asn] of [["8.8.8.8", 15169], ["1.1.1.1", 13335]] as const) {
    const record = probe(ip);
    if (kind === "asn") {
      if (!record || record.autonomous_system_number !== asn) {
        throw new Error("asn database failed a known lookup");
      }
      if (typeof record.autonomous_system_organization !== "string") {
        throw new Error("asn database lacks the organization field");
      }
    } else {
      const country = record?.country as Record<string, unknown> | undefined;
      if (!country || typeof country.iso_code !== "string" || !/^[A-Z]{2}$/.test(country.iso_code)) {
        throw new Error("country database failed a known lookup");
      }
    }
  }
  // Only a missing record passes: a decode error or any value means the file
  // is corrupt or maps private space.
  let privateRecord: unknown;
  try {
    privateRecord = reader.lookup(ipv4Bytes("10.0.0.1"));
  } catch (err) {
    throw new Error(`${kind} database is malformed: ${err instanceof MmdbError ? err.message : "lookup error"}`);
  }
  if (privateRecord !== null) throw new Error(`${kind} database maps a private address`);
  return meta.buildEpoch;
}

export interface GeoipRefreshOptions {
  fetchImpl: typeof fetch;
  repository: GeoipRepository;
  now: Date;
  deadlineMs: number;
}

async function download(
  fetchImpl: typeof fetch,
  url: string,
  deadlineMs: number,
): Promise<Uint8Array | null> {
  const remaining = deadlineMs - Date.now();
  if (remaining < 5_000) throw new Error("time budget exhausted");
  const response = await fetchImpl(url, {
    redirect: "error",
    signal: AbortSignal.timeout(Math.min(remaining, 60_000)),
  });
  if (response.status === 404) {
    await response.body?.cancel();
    return null;
  }
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error(`download failed with HTTP ${response.status}`);
  }
  return await readCapped(response.body, MAX_GZ_BYTES);
}

async function fetchAndCheck(
  options: GeoipRefreshOptions,
  version: string,
  kind: GeoipKind,
): Promise<{ gz: Uint8Array; file: GeoipFile } | null> {
  const gz = await download(options.fetchImpl, releaseUrl(version, kind), options.deadlineMs);
  if (!gz) return null;
  const mmdb = await gunzipCapped(gz);
  const buildEpoch = validateDatabase(kind, mmdb, options.now);
  return {
    gz,
    file: {
      object: objectPath(version, kind),
      gzSha256: await sha256Hex(gz),
      mmdbSha256: await sha256Hex(mmdb),
      gzBytes: gz.byteLength,
      buildEpoch,
    },
  };
}

export async function syncGeoip(options: GeoipRefreshOptions): Promise<GeoipRefreshResult> {
  const { repository, now } = options;
  const stored = await repository.latestVersion();
  // DB-IP publishes at the start of each month; early on the 1st the new month
  // may not exist yet, so fall back to the previous one.
  for (const version of [monthVersion(now), monthVersion(now, 1)]) {
    if (stored !== null && stored >= version) {
      return { status: "up_to_date", version: stored, pruned: await prune(repository) };
    }
    const country = await fetchAndCheck(options, version, "country");
    if (!country) continue;
    const asn = await fetchAndCheck(options, version, "asn");
    if (!asn) continue;
    await repository.uploadObject(country.file.object, country.gz);
    await repository.uploadObject(asn.file.object, asn.gz);
    // The row goes last: ingest offers only releases whose files are stored.
    await repository.insertRelease({ version, country: country.file, asn: asn.file });
    return { status: "stored", version, pruned: await prune(repository) };
  }
  return { status: "not_published", version: stored ?? "", pruned: 0 };
}

async function prune(repository: GeoipRepository): Promise<number> {
  const versions = (await repository.listVersions()).sort().reverse();
  let pruned = 0;
  for (const version of versions.slice(KEEP_RELEASES)) {
    await repository.deleteRelease(version, [objectPath(version, "country"), objectPath(version, "asn")]);
    pruned += 1;
  }
  return pruned;
}
