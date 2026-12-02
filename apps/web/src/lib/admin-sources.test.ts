import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  fetchSourceList,
  fetchSourceProfile,
  isSourceId,
  parseSourceList,
  parseSourceProfile,
  parseSourceWindowDays,
} from "./admin-sources.ts";

const listRow = {
  source_id: "aaaaaaaaaaaaaaaa",
  first_seen: "2026-11-23T10:00:00+00:00",
  last_seen: "2026-11-24T23:30:00+00:00",
  active_days: 2,
  event_count: "3",
  protocols: ["http", "ssh"],
  dst_ports: [22, 80],
  candidate_cve_event_count: 1,
  src_country: "US",
  src_asn: "AS16509",
  src_as_org: "Amazon.com, Inc.",
  src_network_type: "cloud",
};

const profile = {
  source_id: "aaaaaaaaaaaaaaaa",
  source_hash_count: 1,
  first_seen: "2026-11-23T10:00:00+00:00",
  last_seen: "2026-11-24T23:30:00+00:00",
  event_count: 3,
  active_days: 2,
  service_count: 1,
  daily: [{ date_utc: "2026-11-23", event_count: 1 }],
  services: [
    { protocol: "ssh", dst_port: 22, event_count: 2, first_seen: "2026-11-23T10:00:00+00:00", last_seen: "2026-11-24T23:30:00+00:00" },
  ],
  event_types: [{ event_type: "ssh_login_attempt", attack_category: null, event_count: 2 }],
  http_paths: [],
  candidate_cves: [
    { cve_id: "CVE-2025-31324", match_type: "candidate_cve", max_confidence: 0.7, event_count: 1, last_seen: "2026-11-24T12:00:00+00:00" },
  ],
  labels: [],
};

type RpcResult = { data: unknown; error: unknown };

function fakeClient(result: () => Promise<RpcResult>) {
  const calls: Array<{ fn: string; args: Record<string, unknown> }> = [];
  const client = {
    rpc(fn: string, args: Record<string, unknown>) {
      calls.push({ fn, args });
      return result();
    },
  } as unknown as SupabaseClient;
  return { client, calls };
}

describe("source IDs and windows", () => {
  it("accepts only 16 lowercase hex characters", () => {
    assert.equal(isSourceId("0123456789abcdef"), true);
    assert.equal(isSourceId("0123456789ABCDEF"), false);
    assert.equal(isSourceId("a".repeat(64)), false); // a full hash is never an ID
    assert.equal(isSourceId("aaaa%"), false);
    assert.equal(isSourceId("192.0.2.1"), false); // an address is never an ID
    assert.equal(isSourceId(undefined), false);
  });

  it("defaults the window to 7 days and accepts only 1, 7, or 30", () => {
    assert.equal(parseSourceWindowDays(undefined), 7);
    assert.equal(parseSourceWindowDays("1"), 1);
    assert.equal(parseSourceWindowDays("30"), 30);
    assert.equal(parseSourceWindowDays("365"), 7);
    assert.equal(parseSourceWindowDays(["30", "1"]), 30);
  });
});

describe("parseSourceList / parseSourceProfile", () => {
  it("keeps valid rows and drops malformed ones", () => {
    const rows = parseSourceList([
      listRow,
      { ...listRow, source_id: "a".repeat(64) }, // full hash: dropped
      { ...listRow, dst_ports: [0] },
      null,
    ]);
    assert.equal(rows?.length, 1);
    assert.equal(rows?.[0]?.event_count, 3);
  });

  it("separates an empty window from an unreadable payload", () => {
    assert.deepEqual(parseSourceList([]), []);
    assert.equal(parseSourceList({ not: "an array" }), null);
    assert.equal(parseSourceList(null), null);
    assert.equal(parseSourceList([{ ...listRow, source_id: "x" }]), null);
  });

  it("rejects null, boolean, and malformed numbers instead of coercing them", () => {
    for (const bad of [
      { event_count: null },
      { event_count: true },
      { event_count: "" },
      { event_count: "3.5" },
      { dst_ports: [true] },
      { dst_ports: [null] },
    ]) {
      assert.equal(parseSourceList([{ ...listRow, ...bad }]), null, JSON.stringify(bad));
    }
    assert.equal(parseSourceList([{ ...listRow, event_count: 3 }])?.[0]?.event_count, 3);
  });

  it("keeps a source that touched more than 64 ports", () => {
    const ports = Array.from({ length: 300 }, (_, i) => i + 1);
    assert.equal(parseSourceList([{ ...listRow, dst_ports: ports }])?.[0]?.dst_ports.length, 300);
  });

  it("separates SQL NULL from a malformed profile", () => {
    assert.deepEqual(parseSourceProfile(null), { kind: "absent" });
    assert.deepEqual(parseSourceProfile({ ...profile, source_id: "x" }), { kind: "invalid" });
    assert.deepEqual(parseSourceProfile({ ...profile, service_count: undefined }), { kind: "invalid" });
    assert.deepEqual(
      parseSourceProfile({ ...profile, candidate_cves: [{ ...profile.candidate_cves[0], cve_id: "<b>" }] }),
      { kind: "invalid" },
    );
    assert.deepEqual(
      parseSourceProfile({ ...profile, candidate_cves: [{ ...profile.candidate_cves[0], max_confidence: null }] }),
      { kind: "invalid" },
    );
    const parsed = parseSourceProfile(profile);
    assert.equal(parsed.kind === "profile" && parsed.profile.candidate_cves[0]?.cve_id, "CVE-2025-31324");
  });
});

describe("fetchSourceList / fetchSourceProfile", () => {
  it("calls the operator RPCs with bounded arguments", async () => {
    const { client, calls } = fakeClient(async () => ({ data: [listRow], error: null }));
    const result = await fetchSourceList(client, { now: new Date("2026-11-25T00:00:00Z"), days: 30 });
    assert.equal(result.status, "ok");
    assert.deepEqual(calls[0], {
      fn: "admin_source_list",
      args: { p_now: "2026-11-25T00:00:00.000Z", p_days: 30, p_limit: 100 },
    });
  });

  it("reports read errors and throws as errors, not as empty data", async () => {
    for (const result of [
      async () => ({ data: null, error: { message: "boom" } }),
      async () => {
        throw new Error("network");
      },
    ]) {
      const { client } = fakeClient(result);
      assert.deepEqual(await fetchSourceList(client, { now: new Date(), days: 7 }), { status: "error" });
      assert.deepEqual(await fetchSourceProfile(client, "aaaaaaaaaaaaaaaa"), { status: "error" });
    }
  });

  it("never sends an invalid source ID to the database", async () => {
    const { client, calls } = fakeClient(async () => ({ data: profile, error: null }));
    assert.deepEqual(await fetchSourceProfile(client, "a".repeat(64)), { status: "error" });
    assert.equal(calls.length, 0);
    const ok = await fetchSourceProfile(client, "aaaaaaaaaaaaaaaa");
    assert.equal(ok.status, "ok");
    assert.equal(ok.status === "ok" && ok.data?.source_id, "aaaaaaaaaaaaaaaa");
    assert.equal(ok.status === "ok" && ok.data?.event_count, 3);
    assert.deepEqual(calls[0], { fn: "admin_source_profile", args: { p_source_id: "aaaaaaaaaaaaaaaa" } });
  });

  it("reports an unreadable payload as an error, not as an empty or unknown source", async () => {
    const list = fakeClient(async () => ({ data: { rows: [] }, error: null }));
    assert.deepEqual(await fetchSourceList(list.client, { now: new Date(), days: 7 }), { status: "error" });
    const empty = fakeClient(async () => ({ data: [], error: null }));
    assert.deepEqual(await fetchSourceList(empty.client, { now: new Date(), days: 7 }), { status: "ok", data: [] });
    const bad = fakeClient(async () => ({ data: { ...profile, event_count: undefined }, error: null }));
    assert.deepEqual(await fetchSourceProfile(bad.client, "aaaaaaaaaaaaaaaa"), { status: "error" });
  });

  it("treats a NULL profile as an unknown source", async () => {
    const { client } = fakeClient(async () => ({ data: null, error: null }));
    assert.deepEqual(await fetchSourceProfile(client, "aaaaaaaaaaaaaaaa"), { status: "ok", data: null });
  });
});
