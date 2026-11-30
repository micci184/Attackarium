// Service-role access to geoip_releases and the private `geoip` Storage bucket.
// Used by the daily refresh (write) and by ingest (read + signed URLs).

import { GEOIP_BUCKET, type GeoipFile, type GeoipRelease, type GeoipRepository } from "./refresh.ts";

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const UPLOAD_TIMEOUT_MS = 60_000;
const VERSION_RE = /^[0-9]{4}-(0[1-9]|1[0-2])$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const OBJECT_RE = /^dbip-lite\/[0-9]{4}-[0-9]{2}\/(country|asn)\.mmdb\.gz$/;

interface ReleaseRow {
  version?: unknown;
  country_object?: unknown;
  country_gz_sha256?: unknown;
  country_mmdb_sha256?: unknown;
  country_gz_bytes?: unknown;
  country_build_epoch?: unknown;
  asn_object?: unknown;
  asn_gz_sha256?: unknown;
  asn_mmdb_sha256?: unknown;
  asn_gz_bytes?: unknown;
  asn_build_epoch?: unknown;
}

function parseFile(row: ReleaseRow, prefix: "country" | "asn"): GeoipFile | null {
  const object = row[`${prefix}_object`];
  const gz = row[`${prefix}_gz_sha256`];
  const mmdb = row[`${prefix}_mmdb_sha256`];
  const bytes = row[`${prefix}_gz_bytes`];
  const epoch = row[`${prefix}_build_epoch`];
  if (
    typeof object !== "string" || !OBJECT_RE.test(object) ||
    typeof gz !== "string" || !SHA256_RE.test(gz) ||
    typeof mmdb !== "string" || !SHA256_RE.test(mmdb) ||
    typeof bytes !== "number" || !Number.isInteger(bytes) || bytes < 1 ||
    typeof epoch !== "number" || !Number.isInteger(epoch) || epoch < 1
  ) {
    return null;
  }
  return { object, gzSha256: gz, mmdbSha256: mmdb, gzBytes: bytes, buildEpoch: epoch };
}

export class SupabaseGeoipRepository implements GeoipRepository {
  private readonly supabaseUrl: string;
  private readonly serviceRoleKey: string;
  private readonly fetchImpl: typeof fetch;

  constructor(supabaseUrl: string, serviceRoleKey: string, fetchImpl: typeof fetch) {
    this.supabaseUrl = supabaseUrl.replace(/\/$/, "");
    this.serviceRoleKey = serviceRoleKey;
    this.fetchImpl = fetchImpl;
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    return {
      apikey: this.serviceRoleKey,
      authorization: `Bearer ${this.serviceRoleKey}`,
      accept: "application/json",
      ...extra,
    };
  }

  private async rest(path: string, init: RequestInit, what: string): Promise<Response> {
    const response = await this.fetchImpl(`${this.supabaseUrl}/rest/v1/${path}`, {
      ...init,
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Supabase ${what} failed with HTTP ${response.status}.`);
    }
    return response;
  }

  async latestVersion(): Promise<string | null> {
    const release = await this.latestRelease();
    return release?.version ?? null;
  }

  /** Newest stored release with all fields validated, or null. */
  async latestRelease(): Promise<GeoipRelease | null> {
    const response = await this.rest(
      "geoip_releases?select=*&order=version.desc&limit=1",
      { method: "GET", headers: this.headers() },
      "geoip_releases read",
    );
    const rows = (await response.json()) as ReleaseRow[];
    if (!Array.isArray(rows) || rows.length === 0) return null;
    const row = rows[0];
    const country = parseFile(row, "country");
    const asn = parseFile(row, "asn");
    if (typeof row.version !== "string" || !VERSION_RE.test(row.version) || !country || !asn) {
      throw new Error("geoip_releases returned an unexpected row.");
    }
    return { version: row.version, country, asn };
  }

  async listVersions(): Promise<string[]> {
    const response = await this.rest(
      "geoip_releases?select=version&order=version.desc&limit=100",
      { method: "GET", headers: this.headers() },
      "geoip_releases list",
    );
    const rows = (await response.json()) as ReleaseRow[];
    if (!Array.isArray(rows)) throw new Error("geoip_releases list did not return a list.");
    return rows.map((r) => r.version).filter((v): v is string => typeof v === "string" && VERSION_RE.test(v));
  }

  async uploadObject(path: string, body: Uint8Array): Promise<void> {
    if (!OBJECT_RE.test(path)) throw new Error("refusing to upload an unexpected object path");
    const response = await this.fetchImpl(`${this.supabaseUrl}/storage/v1/object/${GEOIP_BUCKET}/${path}`, {
      method: "POST",
      headers: this.headers({ "content-type": "application/gzip", "x-upsert": "true" }),
      body,
      signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Supabase storage upload failed with HTTP ${response.status}.`);
    }
    await response.body?.cancel();
  }

  async insertRelease(release: GeoipRelease): Promise<void> {
    const row = {
      version: release.version,
      source: "dbip-lite",
      country_object: release.country.object,
      country_gz_sha256: release.country.gzSha256,
      country_mmdb_sha256: release.country.mmdbSha256,
      country_gz_bytes: release.country.gzBytes,
      country_build_epoch: release.country.buildEpoch,
      asn_object: release.asn.object,
      asn_gz_sha256: release.asn.gzSha256,
      asn_mmdb_sha256: release.asn.mmdbSha256,
      asn_gz_bytes: release.asn.gzBytes,
      asn_build_epoch: release.asn.buildEpoch,
    };
    const response = await this.rest(
      "geoip_releases?on_conflict=version",
      {
        method: "POST",
        headers: this.headers({
          "content-type": "application/json",
          prefer: "resolution=merge-duplicates,return=minimal",
        }),
        body: JSON.stringify(row),
      },
      "geoip_releases upsert",
    );
    await response.body?.cancel();
  }

  async deleteRelease(version: string, objects: string[]): Promise<void> {
    if (!VERSION_RE.test(version) || !objects.every((o) => OBJECT_RE.test(o))) {
      throw new Error("refusing to delete an unexpected release");
    }
    // Files first, row last: the row is what later prunes list, so a failed
    // delete stays retryable. Only releases older than the newest one are
    // pruned, and ingest offers only the newest, so no offer points at a
    // release whose files are going away. Storage reports missing objects as
    // success, so a retry after a partial delete also succeeds.
    const removed = await this.fetchImpl(`${this.supabaseUrl}/storage/v1/object/${GEOIP_BUCKET}`, {
      method: "DELETE",
      headers: this.headers({ "content-type": "application/json" }),
      body: JSON.stringify({ prefixes: objects }),
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    });
    await removed.body?.cancel();
    if (!removed.ok) throw new Error(`Supabase storage delete failed with HTTP ${removed.status}.`);
    const response = await this.rest(
      `geoip_releases?version=eq.${version}`,
      { method: "DELETE", headers: this.headers({ prefer: "return=minimal" }) },
      "geoip_releases delete",
    );
    await response.body?.cancel();
  }

  /**
   * Short-lived download URL for one stored object. The returned URL is on this
   * project's host, which is the same host as the ingest endpoint, so the
   * sensor needs no new egress.
   */
  async signObject(path: string, expiresInSeconds: number): Promise<string> {
    if (!OBJECT_RE.test(path)) throw new Error("refusing to sign an unexpected object path");
    const response = await this.fetchImpl(`${this.supabaseUrl}/storage/v1/object/sign/${GEOIP_BUCKET}/${path}`, {
      method: "POST",
      headers: this.headers({ "content-type": "application/json" }),
      body: JSON.stringify({ expiresIn: expiresInSeconds }),
      signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Supabase storage sign failed with HTTP ${response.status}.`);
    }
    const body = (await response.json()) as { signedURL?: unknown };
    const signed = body.signedURL;
    if (typeof signed !== "string" || !signed.startsWith(`/object/sign/${GEOIP_BUCKET}/`)) {
      throw new Error("Supabase storage sign returned an unexpected URL.");
    }
    return `${this.supabaseUrl}/storage/v1${signed}`;
  }
}
