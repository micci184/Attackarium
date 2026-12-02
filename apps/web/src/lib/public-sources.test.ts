import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  fetchPublicSourceList,
  fetchPublicSourceProfile,
  parsePublicSourceList,
  parsePublicSourceProfile,
} from "./public-sources.ts";

const row = {
  source_id: "aaaaaaaaaaaaaaaa",
  first_seen: "2026-12-01T10:00:00+00:00",
  last_seen: "2026-12-02T03:00:00+00:00",
  active_days: 2,
  event_count: "3",
  service_count: 2,
  protocols: ["http", "ssh"],
  dst_ports: [22, 80],
  candidate_cve_event_count: 1,
  src_country: "US",
  src_network_type: "cloud",
};

const profile = {
  source_id: "aaaaaaaaaaaaaaaa",
  source_hash_count: 1,
  first_seen: "2026-12-01T10:00:00+00:00",
  last_seen: "2026-12-02T03:00:00+00:00",
  event_count: 3,
  active_days: 2,
  service_count: 2,
  candidate_cve_count: 0,
  daily: [{ date_utc: "2026-12-01", event_count: 1 }],
  services: [
    { protocol: "ssh", dst_port: 22, event_count: 2, first_seen: "2026-12-01T10:00:00+00:00", last_seen: "2026-12-02T03:00:00+00:00" },
  ],
  event_types: [{ event_type: "ssh_login_attempt", attack_category: null, event_count: 2 }],
  http_paths: [
    { http_method: "GET", path: "/common", event_count: 1, last_seen: "2026-12-02T03:00:00+00:00" },
    { http_method: "GET", path: null, event_count: 1, last_seen: "2026-12-01T10:00:00+00:00" },
  ],
  candidate_cves: [],
  labels: [
    { src_country: "US", src_network_type: "cloud", event_count: 2, first_seen: "2026-12-01T10:00:00+00:00", last_seen: "2026-12-02T03:00:00+00:00" },
  ],
};

type Result = { data: unknown; error: unknown };

/** Records the PostgREST builder calls and resolves with the given result. */
function fakeClient(result: () => Promise<Result>) {
  const calls: Array<[string, ...unknown[]]> = [];
  const builder: Record<string, unknown> = {};
  for (const method of ["select", "eq", "order", "limit"]) {
    builder[method] = (...args: unknown[]) => {
      calls.push([method, ...args]);
      return builder;
    };
  }
  builder.maybeSingle = () => {
    calls.push(["maybeSingle"]);
    return result();
  };
  builder.then = (resolve: (value: Result) => unknown, reject: (error: unknown) => unknown) =>
    result().then(resolve, reject);
  const client = {
    from(view: string) {
      calls.push(["from", view]);
      return builder;
    },
  } as unknown as SupabaseClient;
  return { client, calls };
}

describe("parsePublicSourceList / parsePublicSourceProfile", () => {
  it("keeps valid rows, drops malformed ones, and separates empty from unreadable", () => {
    assert.equal(parsePublicSourceList([row, { ...row, source_id: "a".repeat(64) }])?.length, 1);
    assert.deepEqual(parsePublicSourceList([]), []);
    assert.equal(parsePublicSourceList({ rows: [] }), null);
    assert.equal(parsePublicSourceList([{ ...row, event_count: null }]), null);
  });

  it("accepts a NULL (uncommon) path and rejects malformed profiles", () => {
    const parsed = parsePublicSourceProfile({ profile });
    assert.equal(parsed.kind, "profile");
    assert.equal(parsed.kind === "profile" && parsed.profile.http_paths[1]?.path, null);
    assert.deepEqual(parsePublicSourceProfile(null), { kind: "absent" });
    assert.deepEqual(parsePublicSourceProfile({ profile: { ...profile, service_count: undefined } }), { kind: "invalid" });
    assert.deepEqual(parsePublicSourceProfile({ nope: 1 }), { kind: "invalid" });
  });

  it("drops fields the public view never sends", () => {
    const parsed = parsePublicSourceProfile({
      profile: { ...profile, labels: [{ ...profile.labels[0], src_asn: "AS16509", src_as_org: "Org" }] },
    });
    assert.equal(parsed.kind, "profile");
    assert.equal(parsed.kind === "profile" && "src_asn" in (parsed.profile.labels[0] ?? {}), false);
  });
});

describe("fetchPublicSourceList / fetchPublicSourceProfile", () => {
  it("reads the public view for one window, ranked and bounded", async () => {
    const { client, calls } = fakeClient(async () => ({ data: [row], error: null }));
    const result = await fetchPublicSourceList(client, 30);
    assert.equal(result.status, "ok");
    assert.deepEqual(calls[0], ["from", "public_sources"]);
    assert.deepEqual(calls.find((c) => c[0] === "eq"), ["eq", "window_days", 30]);
    assert.deepEqual(calls.find((c) => c[0] === "limit"), ["limit", 100]);
  });

  it("reports read errors, throws, and unreadable payloads as errors", async () => {
    for (const result of [
      async () => ({ data: null, error: { message: "boom" } }),
      async () => {
        throw new Error("network");
      },
      async () => ({ data: { profile: { ...profile, event_count: "x" } }, error: null }),
    ]) {
      const { client } = fakeClient(result);
      assert.deepEqual(await fetchPublicSourceProfile(client, "aaaaaaaaaaaaaaaa"), { status: "error" });
    }
    const bad = fakeClient(async () => ({ data: "nope", error: null }));
    assert.deepEqual(await fetchPublicSourceList(bad.client, 7), { status: "error" });
  });

  it("never sends an invalid source ID and treats no row as an unknown source", async () => {
    const { client, calls } = fakeClient(async () => ({ data: null, error: null }));
    assert.deepEqual(await fetchPublicSourceProfile(client, "192.0.2.1"), { status: "error" });
    assert.equal(calls.length, 0);
    assert.deepEqual(await fetchPublicSourceProfile(client, "aaaaaaaaaaaaaaaa"), { status: "ok", data: null });
    assert.deepEqual(calls.find((c) => c[0] === "eq"), ["eq", "source_id", "aaaaaaaaaaaaaaaa"]);
  });
});
