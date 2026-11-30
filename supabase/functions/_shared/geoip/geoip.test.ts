import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createHash } from "node:crypto";
import { ipv4Bytes, MmdbError, MmdbReader } from "./mmdb.ts";
import { classifyNetwork, NETWORK_TYPE_VERSION } from "./network-type.ts";
import {
  type GeoipRelease,
  type GeoipRepository,
  gunzipCapped,
  monthVersion,
  objectPath,
  releaseUrl,
  syncGeoip,
  validateDatabase,
} from "./refresh.ts";

// ---------------------------------------------------------------------------
// Minimal MMDB writer for tests (record size 24, IPv6 tree, IPv4 under ::/96)
// ---------------------------------------------------------------------------

type Value = string | number | boolean | { [key: string]: Value };

function ctrl(type: number, size: number): number[] {
  if (size > 284) throw new Error("test writer supports values up to 284 bytes");
  const [sizeBits, extra] = size < 29 ? [size, []] : [29, [size - 29]];
  const head = type <= 7 ? [(type << 5) | sizeBits] : [sizeBits, type - 7];
  return [...head, ...extra];
}

function encode(value: Value): number[] {
  if (typeof value === "string") {
    const bytes = Array.from(new TextEncoder().encode(value));
    return [...ctrl(2, bytes.length), ...bytes];
  }
  if (typeof value === "boolean") return ctrl(14, value ? 1 : 0);
  if (typeof value === "number") {
    const bytes: number[] = [];
    for (let v = value; v > 0; v = Math.floor(v / 256)) bytes.unshift(v % 256);
    return [...ctrl(value > 0xffffffff ? 9 : 6, bytes.length), ...bytes];
  }
  const entries = Object.entries(value);
  return [...ctrl(7, entries.length), ...entries.flatMap(([k, v]) => [...encode(k), ...encode(v)])];
}

interface Network {
  ip: string;
  prefix: number;
  data: Value;
}

function buildMmdb(networks: Network[], meta: Record<string, Value>): Uint8Array {
  interface Node {
    children: [Node | number | null, Node | number | null];
  }
  const data: number[] = [];
  const root: Node = { children: [null, null] };
  for (const net of networks) {
    const offset = data.length;
    data.push(...encode(net.data));
    const bits: number[] = Array(96).fill(0);
    for (const byte of ipv4Bytes(net.ip)) for (let b = 7; b >= 0; b -= 1) bits.push((byte >> b) & 1);
    let node = root;
    const depth = 96 + net.prefix;
    for (let i = 0; i < depth - 1; i += 1) {
      const next = node.children[bits[i]];
      if (next === null) {
        const created: Node = { children: [null, null] };
        node.children[bits[i]] = created;
        node = created;
      } else if (typeof next === "number") {
        throw new Error("overlapping test networks");
      } else {
        node = next;
      }
    }
    node.children[bits[depth - 1]] = -1 - offset; // data marker
  }
  const order: Node[] = [];
  const queue: Node[] = [root];
  while (queue.length) {
    const n = queue.shift()!;
    order.push(n);
    for (const c of n.children) if (c && typeof c === "object") queue.push(c);
  }
  const nodeCount = order.length;
  const index = new Map(order.map((n, i) => [n, i]));
  const tree: number[] = [];
  for (const n of order) {
    for (const c of n.children) {
      const record = c === null ? nodeCount : typeof c === "number" ? nodeCount + 16 + (-1 - c) : index.get(c)!;
      tree.push((record >> 16) & 0xff, (record >> 8) & 0xff, record & 0xff);
    }
  }
  const marker = [0xab, 0xcd, 0xef, ...new TextEncoder().encode("MaxMind.com")];
  const metadata = encode({
    binary_format_major_version: 2,
    binary_format_minor_version: 0,
    ip_version: 6,
    record_size: 24,
    node_count: nodeCount,
    ...meta,
  });
  return new Uint8Array([...tree, ...Array(16).fill(0), ...data, ...marker, ...metadata]);
}

const NOW = new Date("2026-11-29T08:45:00Z");
const BUILD = Math.floor(Date.parse("2026-11-01T02:47:00Z") / 1000);

function countryDb(overrides: Record<string, Value> = {}, extra: Network[] = []): Uint8Array {
  return buildMmdb(
    [
      { ip: "8.8.8.0", prefix: 24, data: { country: { iso_code: "US", is_in_european_union: false } } },
      { ip: "1.1.1.0", prefix: 24, data: { country: { iso_code: "AU" } } },
      ...extra,
    ],
    { database_type: "DBIP-Country-Lite", build_epoch: BUILD, ...overrides },
  );
}

function asnDb(overrides: Record<string, Value> = {}, asnFor8 = 15169): Uint8Array {
  return buildMmdb(
    [
      { ip: "8.8.8.0", prefix: 24, data: { autonomous_system_number: asnFor8, autonomous_system_organization: "Google LLC" } },
      { ip: "1.1.1.0", prefix: 24, data: { autonomous_system_number: 13335, autonomous_system_organization: "Cloudflare, Inc." } },
    ],
    { database_type: "DBIP-ASN-Lite (compat=GeoLite2-ASN)", build_epoch: BUILD, ...overrides },
  );
}

async function gzip(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

describe("MMDB reader", () => {
  it("reads metadata and IPv4 records inside an IPv6 tree", () => {
    const reader = new MmdbReader(countryDb());
    assert.equal(reader.metadata.databaseType, "DBIP-Country-Lite");
    assert.equal(reader.metadata.ipVersion, 6);
    // Maps are built without a prototype (no __proto__ keys from file data).
    const plain = (v: unknown) => JSON.parse(JSON.stringify(v));
    assert.deepEqual(plain(reader.lookup(ipv4Bytes("8.8.8.8"))), { country: { iso_code: "US", is_in_european_union: false } });
    assert.deepEqual(plain(reader.lookup(ipv4Bytes("1.1.1.255"))), { country: { iso_code: "AU" } });
    assert.equal(Object.getPrototypeOf(reader.lookup(ipv4Bytes("8.8.8.8"))), null);
    assert.equal(reader.lookup(ipv4Bytes("9.9.9.9")), null);
    assert.equal(reader.lookup(new Uint8Array(16)), null);
  });

  it("rejects files without metadata, with an oversized tree, or with bad offsets", () => {
    assert.throws(() => new MmdbReader(new Uint8Array(1024)), MmdbError);
    assert.throws(() => new MmdbReader(countryDb({ node_count: 10_000_000 })), /does not fit/);
    assert.throws(() => new MmdbReader(countryDb({ record_size: 20 })), /record_size/);
    assert.throws(() => new MmdbReader(countryDb({ binary_format_major_version: 3 })), /format version/);
    const db = countryDb();
    const reader = new MmdbReader(db);
    // Corrupt the first data byte into a pointer far outside the file.
    const dataStart = (reader.metadata.nodeCount * 6) + 16;
    db[dataStart] = (1 << 5) | (3 << 3);
    db.fill(0xff, dataStart + 1, dataStart + 5);
    assert.throws(() => new MmdbReader(db).lookup(ipv4Bytes("8.8.8.8")), MmdbError);
  });

  it("requires the 16-byte separator to be zero", () => {
    const db = countryDb();
    const separator = new MmdbReader(db).metadata.nodeCount * 6;
    db[separator + 7] = 1;
    assert.throws(() => new MmdbReader(db), /separator/);
  });

  it("rejects reserved records that point into the separator", () => {
    const db = countryDb();
    const reserved = new MmdbReader(db).metadata.nodeCount + 1;
    // Rewrite the root's left record (the IPv4 path) to nodeCount + 1.
    db[0] = (reserved >> 16) & 0xff;
    db[1] = (reserved >> 8) & 0xff;
    db[2] = reserved & 0xff;
    assert.throws(() => new MmdbReader(db).lookup(ipv4Bytes("8.8.8.8")), /out of range/);
  });

  it("bounds the values one decode may expand to through shared pointers", () => {
    // Five nested maps of 16 entries, each entry a pointer to the level below:
    // 16^5 values from a 300-byte record, far over the per-decode budget.
    const data: number[] = [];
    let below: number | null = null;
    for (let level = 0; level < 5; level += 1) {
      const start = data.length;
      data.push((7 << 5) | 16);
      for (let i = 0; i < 16; i += 1) {
        data.push((2 << 5) | 1, 97 + i); // key "a".."p"
        if (below === null) data.push((6 << 5) | 1, 1);
        else data.push((1 << 5) | ((below >> 8) & 0x7), below & 0xff); // 11-bit pointer
      }
      below = start;
    }
    const record = 1 + 16 + below!; // nodeCount 1: both root records point at the top map
    const node = [(record >> 16) & 0xff, (record >> 8) & 0xff, record & 0xff];
    const meta = encode({
      binary_format_major_version: 2,
      ip_version: 6,
      record_size: 24,
      node_count: 1,
      build_epoch: BUILD,
      database_type: "DBIP-Country-Lite",
    });
    const marker = [0xab, 0xcd, 0xef, ...new TextEncoder().encode("MaxMind.com")];
    const file = new Uint8Array([...node, ...node, ...Array(16).fill(0), ...data, ...marker, ...meta]);
    assert.throws(() => new MmdbReader(file).lookup(ipv4Bytes("8.8.8.8")), /too many values/);
  });

  it("bounds the data one decode may copy through shared pointers", () => {
    // Metadata: {"x": [ptr, ptr, ... x100]} where every pointer targets one
    // 60,000-byte string: about 6 MB of copies from a 60 KB file.
    const big = 60_000;
    const str = [(2 << 5) | 30, ((big - 285) >> 8) & 0xff, (big - 285) & 0xff, ...new Array(big).fill(0x61)];
    // map{1}, key "x", then array[100] (extended type 11: ctrl size 29, type byte 4, size byte 71).
    const head = [(7 << 5) | 1, (2 << 5) | 1, 0x78, 29, 11 - 7, 100 - 29];
    const pointerTarget = head.length + 100 * 2;
    const pointers: number[] = [];
    for (let i = 0; i < 100; i += 1) pointers.push((1 << 5) | ((pointerTarget >> 8) & 0x7), pointerTarget & 0xff);
    const meta = [...head, ...pointers, ...str];
    const marker = [0xab, 0xcd, 0xef, ...new TextEncoder().encode("MaxMind.com")];
    const file = new Uint8Array([...marker, ...meta]);
    assert.throws(() => new MmdbReader(file), /too much data/);
  });

  it("rejects invalid address literals", () => {
    for (const bad of ["1.2.3", "256.1.1.1", "01.2.3.4", "a.b.c.d"]) {
      assert.throws(() => ipv4Bytes(bad), MmdbError, bad);
    }
  });
});

describe("database validation", () => {
  it("accepts well-formed country and ASN databases", () => {
    assert.equal(validateDatabase("country", countryDb(), NOW), BUILD);
    assert.equal(validateDatabase("asn", asnDb(), NOW), BUILD);
  });

  it("rejects the wrong type, stale builds, wrong lookups, and private mappings", () => {
    assert.throws(() => validateDatabase("asn", countryDb(), NOW), /unexpected type/);
    assert.throws(() => validateDatabase("country", asnDb(), NOW), /unexpected type/);
    assert.throws(
      () => validateDatabase("country", countryDb({ build_epoch: BUILD - 200 * 86_400 }), NOW),
      /implausible/,
    );
    assert.throws(() => validateDatabase("asn", asnDb({}, 64512), NOW), /known lookup/);
    assert.throws(
      () => validateDatabase("country", countryDb({}, [{ ip: "10.0.0.0", prefix: 8, data: { country: { iso_code: "ZZ" } } }]), NOW),
      /private address/,
    );
    assert.throws(() => validateDatabase("country", new Uint8Array(64), NOW), /malformed/);
    // A corrupt record at the private probe is a failure, not "absent".
    const corrupt = countryDb({}, [{ ip: "10.0.0.0", prefix: 8, data: { country: { iso_code: "ZZ" } } }]);
    const dataStart = new MmdbReader(corrupt).metadata.nodeCount * 6 + 16;
    corrupt[corrupt.indexOf(0x5a, dataStart)] = 0xff; // invalid UTF-8 in the 10/8 record ("ZZ")
    assert.throws(() => validateDatabase("country", corrupt, NOW), /malformed/);
  });

  it("cancels a download that exceeds the cap", async () => {
    let cancelled = false;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(1024 * 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    await assert.rejects(
      syncGeoip({
        fetchImpl: (async () => new Response(endless)) as unknown as typeof fetch,
        repository: new FakeRepo(),
        now: NOW,
        deadlineMs: Date.now() + 60_000,
      }),
      /size cap/,
    );
    assert.equal(cancelled, true, "the upstream body must be cancelled on overflow");
  });

  it("bounds decompression", async () => {
    const gz = await gzip(new Uint8Array(4096));
    await assert.rejects(gunzipCapped(gz, 1024), /size cap/);
    await assert.rejects(gunzipCapped(new Uint8Array([1, 2, 3])), /not valid gzip/);
    assert.equal((await gunzipCapped(gz)).byteLength, 4096);
  });
});

class FakeRepo implements GeoipRepository {
  versions: string[] = [];
  uploads: string[] = [];
  releases: GeoipRelease[] = [];
  deleted: string[] = [];
  steps: string[] = [];
  async latestVersion() {
    return this.versions.slice().sort().pop() ?? null;
  }
  async listVersions() {
    return this.versions.slice();
  }
  async uploadObject(path: string) {
    this.steps.push(`upload:${path}`);
    this.uploads.push(path);
  }
  async insertRelease(release: GeoipRelease) {
    this.steps.push(`insert:${release.version}`);
    this.releases.push(release);
    this.versions.push(release.version);
  }
  async deleteRelease(version: string) {
    this.deleted.push(version);
    this.versions = this.versions.filter((v) => v !== version);
  }
}

function fakeFetch(files: Record<string, Uint8Array | number>, seen: Array<{ url: string; init?: RequestInit }> = []) {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    seen.push({ url, init });
    const file = files[url];
    if (file === undefined) return new Response("missing", { status: 404 });
    if (typeof file === "number") return new Response("err", { status: file });
    return new Response(file, { status: 200 });
  }) as typeof fetch;
}

describe("geoip refresh", () => {
  it("names monthly releases and objects", () => {
    assert.equal(monthVersion(NOW), "2026-11");
    assert.equal(monthVersion(new Date("2026-01-01T00:00:00Z"), 1), "2025-12");
    assert.equal(objectPath("2026-11", "asn"), "dbip-lite/2026-11/asn.mmdb.gz");
    assert.equal(releaseUrl("2026-11", "country"), "https://download.db-ip.com/free/dbip-country-lite-2026-11.mmdb.gz");
  });

  it("stores a new month: both files first, then the release row", async () => {
    const repo = new FakeRepo();
    repo.versions = ["2026-10"];
    const seen: Array<{ url: string; init?: RequestInit }> = [];
    const countryGz = await gzip(countryDb());
    const asnGz = await gzip(asnDb());
    const files = {
      [releaseUrl("2026-11", "country")]: countryGz,
      [releaseUrl("2026-11", "asn")]: asnGz,
    };
    const result = await syncGeoip({ fetchImpl: fakeFetch(files, seen), repository: repo, now: NOW, deadlineMs: Date.now() + 60_000 });
    assert.equal(result.status, "stored");
    assert.equal(result.version, "2026-11");
    assert.deepEqual(repo.steps, [
      "upload:dbip-lite/2026-11/country.mmdb.gz",
      "upload:dbip-lite/2026-11/asn.mmdb.gz",
      "insert:2026-11",
    ]);
    const release = repo.releases[0];
    // Ingest hands these to the sensor as the expected hashes: each must be the
    // digest of exactly the stored (gz) and decompressed (mmdb) bytes.
    const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
    assert.equal(release.country.gzSha256, sha(countryGz));
    assert.equal(release.country.mmdbSha256, sha(countryDb()));
    assert.equal(release.asn.gzSha256, sha(asnGz));
    assert.equal(release.asn.mmdbSha256, sha(asnDb()));
    assert.equal(release.country.gzBytes, countryGz.byteLength);
    assert.equal(release.asn.gzBytes, asnGz.byteLength);
    assert.equal(release.asn.buildEpoch, BUILD);
    for (const call of seen) assert.equal(call.init?.redirect, "error", "redirects must not be followed");
  });

  it("does nothing when the stored release is current", async () => {
    const repo = new FakeRepo();
    repo.versions = ["2026-11"];
    const seen: Array<{ url: string }> = [];
    const result = await syncGeoip({ fetchImpl: fakeFetch({}, seen), repository: repo, now: NOW, deadlineMs: Date.now() + 60_000 });
    assert.equal(result.status, "up_to_date");
    assert.equal(seen.length, 0);
  });

  it("falls back to the previous month early in a month", async () => {
    const repo = new FakeRepo();
    const files = {
      [releaseUrl("2026-10", "country")]: await gzip(countryDb()),
      [releaseUrl("2026-10", "asn")]: await gzip(asnDb()),
    };
    const result = await syncGeoip({
      fetchImpl: fakeFetch(files),
      repository: repo,
      now: new Date("2026-11-01T00:30:00Z"),
      deadlineMs: Date.now() + 60_000,
    });
    assert.equal(result.status, "stored");
    assert.equal(result.version, "2026-10");
  });

  it("stores nothing when a file fails validation or the server errors", async () => {
    for (const asnFile of [await gzip(asnDb({}, 64512)), await gzip(countryDb()), 503] as const) {
      const repo = new FakeRepo();
      repo.versions = ["2026-10"];
      const files = { [releaseUrl("2026-11", "country")]: await gzip(countryDb()), [releaseUrl("2026-11", "asn")]: asnFile };
      await assert.rejects(
        syncGeoip({ fetchImpl: fakeFetch(files), repository: repo, now: NOW, deadlineMs: Date.now() + 60_000 }),
      );
      assert.deepEqual(repo.steps, [], "no upload or row after a failed check");
    }
  });

  it("reports not_published when neither month exists", async () => {
    const repo = new FakeRepo();
    const result = await syncGeoip({ fetchImpl: fakeFetch({}), repository: repo, now: NOW, deadlineMs: Date.now() + 60_000 });
    assert.equal(result.status, "not_published");
    assert.deepEqual(repo.steps, []);
  });

  it("keeps the three newest releases", async () => {
    const repo = new FakeRepo();
    repo.versions = ["2026-07", "2026-08", "2026-09", "2026-10"];
    const files = {
      [releaseUrl("2026-11", "country")]: await gzip(countryDb()),
      [releaseUrl("2026-11", "asn")]: await gzip(asnDb()),
    };
    const result = await syncGeoip({ fetchImpl: fakeFetch(files), repository: repo, now: NOW, deadlineMs: Date.now() + 60_000 });
    assert.equal(result.pruned, 2);
    assert.deepEqual(repo.deleted.sort(), ["2026-07", "2026-08"]);
    assert.deepEqual(repo.versions.sort(), ["2026-09", "2026-10", "2026-11"]);
  });
});

describe("network type", () => {
  it("labels known cloud and hosting ASNs and leaves the rest unclassified", () => {
    assert.equal(NETWORK_TYPE_VERSION, "asn-v1");
    assert.equal(classifyNetwork(16509), "cloud");
    assert.equal(classifyNetwork(14061), "hosting");
    assert.equal(classifyNetwork(4134), "unclassified");
  });
});
