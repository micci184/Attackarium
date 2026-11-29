import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildSignaturePayload,
  type CommitBatchResult,
  computeHmacSha256Hex,
  handleIngestRequest,
  type IngestConfig,
  type IngestRepository,
} from "./core.ts";
import type { HostHealthReport, NormalizedAttackEvent } from "./schema.ts";
import { generateSyntheticBatch } from "./synthetic.ts";

class InMemoryIngestRepo implements IngestRepository {
  overloads: Array<{ sensorId: string; rejected: number; deadlineCut: number; windowStartIso: string; windowEndIso: string }> = [];
  failOverload = false;
  async recordSensorOverload(params: {
    sensorId: string;
    rejected: number;
    deadlineCut: number;
    windowStartIso: string;
    windowEndIso: string;
  }): Promise<void> {
    if (this.failOverload) throw new Error("Simulated overload RPC failure");
    this.overloads.push(params);
  }
  registeredSensors = new Set<string>(["sensor-dev-01"]);
  receipts = new Map<string, { sensorId: string; receivedAtMs: number; expiresAtMs: number }>();
  events = new Map<string, NormalizedAttackEvent>();
  heartbeats = new Map<string, string>();
  failNextCommit = false;

  async commitBatch(params: {
    sensorId: string;
    requestId: string;
    receivedAtIso: string;
    expiresAtIso: string;
    rateLimitPerMinute: number;
    events: NormalizedAttackEvent[];
  }): Promise<CommitBatchResult> {
    if (!this.registeredSensors.has(params.sensorId)) {
      return { status: "unknown_sensor" };
    }

    const receiptKey = `${params.sensorId}::${params.requestId}`;
    if (this.receipts.has(receiptKey)) {
      return { status: "replayed" };
    }

    const receivedAtMs = Date.parse(params.receivedAtIso);
    const windowStartMs = receivedAtMs - 60_000;
    let recentCount = 0;
    for (const r of this.receipts.values()) {
      if (r.sensorId === params.sensorId && r.receivedAtMs >= windowStartMs) {
        recentCount += 1;
      }
    }
    if (recentCount >= params.rateLimitPerMinute) {
      return { status: "rate_limited" };
    }

    // Simulate transactional rollback if event persistence throws
    if (this.failNextCommit) {
      this.failNextCommit = false;
      throw new Error("Simulated transient DB write failure");
    }

    this.receipts.set(receiptKey, {
      sensorId: params.sensorId,
      receivedAtMs,
      expiresAtMs: Date.parse(params.expiresAtIso),
    });

    let inserted = 0;
    for (const ev of params.events) {
      if (!this.events.has(ev.id)) {
        this.events.set(ev.id, ev);
        inserted += 1;
      }
    }

    this.heartbeats.set(params.sensorId, params.receivedAtIso);
    return { status: "ok", inserted };
  }

  patchStatus = new Map<string, { patchLastSuccessAtIso: string | null; receivedAtIso: string }>();
  failStatus = false;
  hostHealth: Array<{ sensorId: string; receivedAtIso: string; health: HostHealthReport }> = [];
  failHostHealth = false;

  async recordSensorHostHealth(params: {
    sensorId: string;
    receivedAtIso: string;
    health: HostHealthReport;
  }): Promise<void> {
    if (this.failHostHealth) throw new Error("Simulated host health RPC failure");
    this.hostHealth.push(params);
  }

  async recordSensorStatus(params: {
    sensorId: string;
    patchLastSuccessAtIso: string | null;
    receivedAtIso: string;
  }): Promise<void> {
    if (this.failStatus) throw new Error("Simulated status RPC failure");
    this.patchStatus.set(params.sensorId, {
      patchLastSuccessAtIso: params.patchLastSuccessAtIso,
      receivedAtIso: params.receivedAtIso,
    });
  }
}

const TEST_SECRET = "test-sensor-hmac-secret-at-least-32-chars";
const BASE_NOW_MS = Date.parse("2026-11-21T10:00:00.000Z");

function makeConfig(overrides: Partial<IngestConfig> = {}): IngestConfig {
  return {
    sensorSecrets: { "sensor-dev-01": TEST_SECRET },
    maxSkewSeconds: 300,
    maxBodyBytes: 64 * 1024,
    maxBatchEvents: 50,
    rateLimitPerMinute: 5,
    ipHashSalt: "test-ip-salt-value-at-least-16",
    ...overrides,
  };
}

async function makeSignedRequest(options: {
  body: string;
  sensorId?: string;
  requestId?: string;
  timestampSec?: number;
  secret?: string;
  method?: string;
  contentType?: string;
  signatureOverride?: string;
}): Promise<Request> {
  const sensorId = options.sensorId ?? "sensor-dev-01";
  const requestId = options.requestId ?? "req-00000001";
  const timestamp = String(options.timestampSec ?? Math.floor(BASE_NOW_MS / 1000));
  const payload = buildSignaturePayload(sensorId, timestamp, requestId, options.body);
  const sigHex = await computeHmacSha256Hex(options.secret ?? TEST_SECRET, payload);

  const headers = new Headers({
    "content-type": options.contentType ?? "application/json",
    "x-sensor-id": sensorId,
    "x-timestamp": timestamp,
    "x-request-id": requestId,
    "x-signature": options.signatureOverride ?? `sha256=${sigHex}`,
  });

  return new Request("https://ingest.local/functions/v1/ingest", {
    method: options.method ?? "POST",
    headers,
    body: options.method === "GET" ? undefined : options.body,
  });
}

describe("ingest Edge Function core security & idempotency", () => {
  it("accepts a valid signed batch, redacts secrets, hashes src_ip, and drops the plaintext address", async () => {
    const repo = new InMemoryIngestRepo();
    const events = generateSyntheticBatch(BASE_NOW_MS, 6);
    const req = await makeSignedRequest({
      body: JSON.stringify({ events }),
      requestId: "req-valid-001",
    });

    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.accepted, 6);
    assert.equal(body.inserted, 6);
    assert.equal(body.duplicates, 0);
    assert.equal(repo.events.size, 6);
    assert.equal(repo.heartbeats.get("sensor-dev-01"), new Date(BASE_NOW_MS).toISOString());

    // Verify HTTP path redaction, metadata secret stripping, and raw IP minimization
    const httpEv = repo.events.get("00000000-0000-4000-8000-000000000002");
    assert.ok(httpEv);
    assert.equal(
      httpEv.http_path_redacted,
      "/wp-login.php?user=[REDACTED]&password=[REDACTED]&redirect=[REDACTED]",
    );
    assert.equal(httpEv.metadata.authorization, "[REDACTED]");
    assert.equal(httpEv.metadata.cookie, "[REDACTED]");
    assert.equal("src_ip" in httpEv, false);
    assert.equal("raw_object_key" in httpEv, false);
    assert.ok(httpEv.src_ip_hash && httpEv.src_ip_hash.length === 64);

    // Verify SSH password in metadata is redacted
    const sshEv = repo.events.get("00000000-0000-4000-8000-000000000001");
    assert.ok(sshEv);
    assert.equal(sshEv.metadata.password, "[REDACTED]");
    assert.equal("src_ip" in sshEv, false);
    assert.equal(sshEv.attack_category, "auth_attempt");
    assert.equal(httpEv.attack_category, "http_path_probe");
  });

  it("deduplicates retried events with a new request_id without creating duplicate rows", async () => {
    const repo = new InMemoryIngestRepo();
    const events = generateSyntheticBatch(BASE_NOW_MS, 3);
    const bodyStr = JSON.stringify({ events });

    const first = await makeSignedRequest({ body: bodyStr, requestId: "req-retry-001" });
    const res1 = await handleIngestRequest(first, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res1.status, 200);

    const retry = await makeSignedRequest({ body: bodyStr, requestId: "req-retry-002" });
    const res2 = await handleIngestRequest(retry, makeConfig(), repo, BASE_NOW_MS + 1000);
    assert.equal(res2.status, 200);
    const json2 = (await res2.json()) as Record<string, unknown>;
    assert.equal(json2.accepted, 3);
    assert.equal(json2.inserted, 0);
    assert.equal(json2.duplicates, 3);
    assert.equal(repo.events.size, 3);
  });

  it("rejects replayed request_id with 409 Conflict", async () => {
    const repo = new InMemoryIngestRepo();
    const bodyStr = JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1) });

    const req1 = await makeSignedRequest({ body: bodyStr, requestId: "req-replay-001" });
    const res1 = await handleIngestRequest(req1, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res1.status, 200);

    const req2 = await makeSignedRequest({ body: bodyStr, requestId: "req-replay-001" });
    const res2 = await handleIngestRequest(req2, makeConfig(), repo, BASE_NOW_MS + 2000);
    assert.equal(res2.status, 409);
  });

  it("does not burn request_id nonce when atomic commit fails", async () => {
    const repo = new InMemoryIngestRepo();
    repo.failNextCommit = true;
    const bodyStr = JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1) });

    const req1 = await makeSignedRequest({ body: bodyStr, requestId: "req-atomic-001" });
    await assert.rejects(
      () => handleIngestRequest(req1, makeConfig(), repo, BASE_NOW_MS),
      /Simulated transient DB write failure/,
    );
    assert.equal(repo.receipts.size, 0);

    const req2 = await makeSignedRequest({ body: bodyStr, requestId: "req-atomic-001" });
    const res2 = await handleIngestRequest(req2, makeConfig(), repo, BASE_NOW_MS + 1000);
    assert.equal(res2.status, 200);
  });

  it("returns identical 401 error for invalid HMAC and unknown sensor IDs (anti-enumeration)", async () => {
    const repo = new InMemoryIngestRepo();
    const bodyStr = JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1) });

    const wrongSecretReq = await makeSignedRequest({
      body: bodyStr,
      requestId: "req-bad-sig-1",
      secret: "wrong-secret-00000000000000000000",
    });
    const wrongSecretRes = await handleIngestRequest(
      wrongSecretReq,
      makeConfig(),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(wrongSecretRes.status, 401);
    const wrongSecretBody = (await wrongSecretRes.json()) as Record<string, unknown>;

    const unknownSensorReq = await makeSignedRequest({
      body: bodyStr,
      sensorId: "sensor-unknown-99",
      requestId: "req-bad-sig-2",
    });
    const unknownSensorRes = await handleIngestRequest(
      unknownSensorReq,
      makeConfig(),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(unknownSensorRes.status, 401);
    const unknownSensorBody = (await unknownSensorRes.json()) as Record<string, unknown>;

    assert.deepEqual(wrongSecretBody, unknownSensorBody);
    assert.equal(wrongSecretBody.error, "Authentication failed");
  });

  it("rejects stale or far-future timestamps with uniform 401", async () => {
    const repo = new InMemoryIngestRepo();
    const bodyStr = JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1) });
    const nowSec = Math.floor(BASE_NOW_MS / 1000);

    const staleReq = await makeSignedRequest({
      body: bodyStr,
      requestId: "req-stale-001",
      timestampSec: nowSec - 600,
    });
    const staleRes = await handleIngestRequest(staleReq, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(staleRes.status, 401);
    assert.deepEqual(await staleRes.json(), { error: "Authentication failed" });

    const futureReq = await makeSignedRequest({
      body: bodyStr,
      requestId: "req-future-001",
      timestampSec: nowSec + 600,
    });
    const futureRes = await handleIngestRequest(futureReq, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(futureRes.status, 401);
    assert.deepEqual(await futureRes.json(), { error: "Authentication failed" });
  });

  it("rejects oversized payloads with 413 and aborts unbounded streams early", async () => {
    const repo = new InMemoryIngestRepo();
    const hugeBody = JSON.stringify({
      events: generateSyntheticBatch(BASE_NOW_MS, 1),
      padding: "x".repeat(4096),
    });
    const req = await makeSignedRequest({ body: hugeBody, requestId: "req-oversize-1" });
    const res = await handleIngestRequest(
      req,
      makeConfig({ maxBodyBytes: 1024 }),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(res.status, 413);

    // Streaming body without Content-Length must cancel as soon as maxBodyBytes is crossed
    let chunksProduced = 0;
    let streamCancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksProduced += 1;
        controller.enqueue(new Uint8Array(600).fill(65));
        if (chunksProduced >= 100) {
          controller.close();
        }
      },
      cancel() {
        streamCancelled = true;
      },
    });
    const nowSec = Math.floor(BASE_NOW_MS / 1000);
    const streamReq = new Request("https://ingest.local/functions/v1/ingest", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-sensor-id": "sensor-dev-01",
        "x-timestamp": String(nowSec),
        "x-request-id": "req-stream-oversize-1",
        "x-signature": "sha256=" + "0".repeat(64),
      },
      body: stream,
      duplex: "half",
    } as RequestInit);

    const streamRes = await handleIngestRequest(
      streamReq,
      makeConfig({ maxBodyBytes: 1024 }),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(streamRes.status, 413);
    assert.equal(streamCancelled, true);
    assert.ok(chunksProduced <= 4, `Expected early stream abort, got ${chunksProduced} chunks`);
  });

  it("rejects unexpected fields, malformed JSON, invalid IPs/keys, and oversize batch counts with 400", async () => {
    const repo = new InMemoryIngestRepo();

    const extraTopFieldReq = await makeSignedRequest({
      body: JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1), rogue: true }),
      requestId: "req-bad-schema-1",
    });
    assert.equal((await handleIngestRequest(extraTopFieldReq, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    const extraEventField = {
      ...generateSyntheticBatch(BASE_NOW_MS, 1)[0],
      unexpected_col: "nope",
    };
    const extraEventFieldReq = await makeSignedRequest({
      body: JSON.stringify({ events: [extraEventField] }),
      requestId: "req-bad-schema-2",
    });
    assert.equal((await handleIngestRequest(extraEventFieldReq, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    const malformedReq = await makeSignedRequest({
      body: "{not-json",
      requestId: "req-bad-schema-3",
    });
    assert.equal((await handleIngestRequest(malformedReq, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    const tooManyReq = await makeSignedRequest({
      body: JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 5) }),
      requestId: "req-bad-schema-4",
    });
    assert.equal(
      (await handleIngestRequest(tooManyReq, makeConfig({ maxBatchEvents: 3 }), repo, BASE_NOW_MS)).status,
      400,
    );

    const badIpv6Event = {
      ...generateSyntheticBatch(BASE_NOW_MS, 1)[0],
      src_ip: "::::::",
    };
    const badIpv6Req = await makeSignedRequest({
      body: JSON.stringify({ events: [badIpv6Event] }),
      requestId: "req-bad-schema-5",
    });
    assert.equal((await handleIngestRequest(badIpv6Req, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    const badCategoryEvent = {
      ...generateSyntheticBatch(BASE_NOW_MS, 1)[0],
      attack_category: "confirmed_exploit",
    };
    const badCategoryReq = await makeSignedRequest({
      body: JSON.stringify({ events: [badCategoryEvent] }),
      requestId: "req-bad-schema-7",
    });
    assert.equal((await handleIngestRequest(badCategoryReq, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    const badKeyEvent = {
      ...generateSyntheticBatch(BASE_NOW_MS, 1)[0],
      raw_object_key: "/etc/passwd",
    };
    const badKeyReq = await makeSignedRequest({
      body: JSON.stringify({ events: [badKeyEvent] }),
      requestId: "req-bad-schema-6",
    });
    assert.equal((await handleIngestRequest(badKeyReq, makeConfig(), repo, BASE_NOW_MS)).status, 400);

    // Valid IPv6 and IPv4-mapped IPv6 are accepted
    const validIpv6Events = [
      { ...generateSyntheticBatch(BASE_NOW_MS, 1)[0], src_ip: "2001:db8::1" },
      {
        ...generateSyntheticBatch(BASE_NOW_MS, 2)[1],
        src_ip: "::ffff:198.51.100.42",
      },
    ];
    const validIpv6Req = await makeSignedRequest({
      body: JSON.stringify({ events: validIpv6Events }),
      requestId: "req-good-ipv6-1",
    });
    assert.equal((await handleIngestRequest(validIpv6Req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
  });

  it("enforces per-sensor rate limits with 429 and Retry-After", async () => {
    const repo = new InMemoryIngestRepo();
    const config = makeConfig({ rateLimitPerMinute: 2 });
    const bodyStr = JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1) });

    for (let i = 1; i <= 2; i += 1) {
      const req = await makeSignedRequest({ body: bodyStr, requestId: `req-rate-00${i}` });
      const res = await handleIngestRequest(req, config, repo, BASE_NOW_MS + i * 100);
      assert.equal(res.status, 200);
    }

    const req3 = await makeSignedRequest({ body: bodyStr, requestId: "req-rate-003" });
    const res3 = await handleIngestRequest(req3, config, repo, BASE_NOW_MS + 300);
    assert.equal(res3.status, 429);
    assert.equal(res3.headers.get("retry-after"), "60");
  });

  it("accepts signed empty batches as sensor heartbeats without inserting events", async () => {
    const repo = new InMemoryIngestRepo();
    const hbReq = await makeSignedRequest({
      body: JSON.stringify({ events: [] }),
      requestId: "req-heartbeat-001",
    });
    const res = await handleIngestRequest(hbReq, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      accepted: number;
      inserted: number;
      duplicates: number;
    };
    assert.equal(body.accepted, 0);
    assert.equal(body.inserted, 0);
    assert.equal(body.duplicates, 0);
    assert.equal(repo.events.size, 0);
    assert.equal(repo.heartbeats.get("sensor-dev-01"), new Date(BASE_NOW_MS).toISOString());
  });

  it("rejects non-POST methods (405) and non-JSON content types (415)", async () => {
    const repo = new InMemoryIngestRepo();
    const getReq = await makeSignedRequest({ body: "", method: "GET", requestId: "req-method-1" });
    assert.equal((await handleIngestRequest(getReq, makeConfig(), repo, BASE_NOW_MS)).status, 405);

    const textReq = await makeSignedRequest({
      body: "plain text",
      contentType: "text/plain",
      requestId: "req-ct-001",
    });
    assert.equal((await handleIngestRequest(textReq, makeConfig(), repo, BASE_NOW_MS)).status, 415);
  });

  it("preserves sanitized signature_detections and suspected_cve_probe category", async () => {
    const repo = new InMemoryIngestRepo();
    const detection = {
      signature_id: "http-log4shell-jndi-lookup",
      rule_version: "1.1.0",
      classification: "candidate_cve",
      attack_technique: "jndi_injection",
      candidate_cves: ["CVE-2021-44228"],
      candidate_cve: "CVE-2021-44228",
      matched_location: "header:redacted",
      match_strength: "high",
      confidence: 0.9,
      evidence: {
        indicator: "jndi_lookup_with_scheme",
        obfuscation_detected: false,
      },
      references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
      summary:
        "Suspected CVE-2021-44228 (Log4Shell) JNDI lookup probe; candidate hypothesis only, not confirmed exploitation.",
    };
    const techniqueOnly = {
      signature_id: "http-sqli-attempt",
      rule_version: "1.0.0",
      classification: "indicator_match",
      attack_technique: "sql_injection",
      candidate_cves: [],
      candidate_cve: null,
      matched_location: "url",
      match_strength: "medium",
      confidence: 0.7,
      evidence: {
        indicator: "union_select_pattern",
        obfuscation_detected: false,
      },
      references: ["https://owasp.org/www-community/attacks/SQL_Injection"],
      summary: "Observed SQL injection indicator; no specific CVE inferred.",
    };
    const req = await makeSignedRequest({
      body: JSON.stringify({
        events: [
          {
            id: "77777777-7777-4777-8777-777777777777",
            observed_at: new Date(BASE_NOW_MS - 1_000).toISOString(),
            protocol: "http",
            dst_port: 80,
            event_type: "http_probe",
            attack_category: "suspected_cve_probe",
            src_ip: "198.51.100.42",
            http_method: "GET",
            http_path: "/",
            metadata: {
              signature_detections: [detection],
            },
          },
          {
            id: "88888888-8888-4888-8888-888888888888",
            observed_at: new Date(BASE_NOW_MS - 500).toISOString(),
            protocol: "http",
            dst_port: 80,
            event_type: "http_probe",
            attack_category: "web_attack_attempt",
            src_ip: "198.51.100.43",
            http_method: "GET",
            http_path: "/items?id=1",
            metadata: {
              signature_detections: [techniqueOnly],
            },
          },
        ],
      }),
      requestId: "req-cve-sig-001",
    });
    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    const saved = repo.events.get("77777777-7777-4777-8777-777777777777");
    assert.ok(saved);
    assert.equal(saved.attack_category, "suspected_cve_probe");
    assert.deepEqual(saved.metadata.signature_detections, [detection]);

    const savedTech = repo.events.get("88888888-8888-4888-8888-888888888888");
    assert.ok(savedTech);
    assert.equal(savedTech.attack_category, "web_attack_attempt");
    assert.equal(savedTech.http_path_redacted, "/items?id=[REDACTED]");
    assert.deepEqual(savedTech.metadata.signature_detections, [techniqueOnly]);
  });

  it("masks all query values, percent-encoded keys, JWTs, API keys, emails, and path secrets", async () => {
    const repo = new InMemoryIngestRepo();
    const jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "signaturepart123"].join(".");
    const awsKey = `${"AKIA"}${"IOSFODNN7EXAMPLE"}`;
    const ghToken = `${"ghp"}_1234567890abcdef`;
    const req = await makeSignedRequest({
      body: JSON.stringify({
        events: [
          {
            id: "99999999-9999-4999-8999-999999999991",
            observed_at: new Date(BASE_NOW_MS - 1000).toISOString(),
            protocol: "http",
            dst_port: 80,
            event_type: "http_probe",
            attack_category: "http_path_probe",
            src_ip: "198.51.100.55",
            http_method: "GET",
            http_path: `/cgi-bin/luci/;stok=deadbeef99/users/victim@example.invalid?%74%6f%6b%65%6e=${jwt}&aws=${awsKey}&gh=${ghToken}&wsdl&%70%61%73%73`,
            metadata: {},
          },
          {
            id: "99999999-9999-4999-8999-999999999992",
            observed_at: new Date(BASE_NOW_MS - 500).toISOString(),
            protocol: "http",
            dst_port: 80,
            event_type: "http_probe",
            attack_category: "http_path_probe",
            src_ip: "198.51.100.56",
            http_method: "GET",
            http_path: "/proxy/https://alice:s3cr3t@example.invalid/cb?code=999111",
            metadata: {},
          },
        ],
      }),
      requestId: "req-masking-p0-001",
    });

    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);

    const ev1 = repo.events.get("99999999-9999-4999-8999-999999999991");
    assert.ok(ev1);
    assert.equal(
      ev1.http_path_redacted,
      "/cgi-bin/luci/;stok=[REDACTED]/users/[REDACTED]?%74%6f%6b%65%6e=[REDACTED]&aws=[REDACTED]&gh=[REDACTED]&wsdl&[REDACTED]",
    );

    const ev2 = repo.events.get("99999999-9999-4999-8999-999999999992");
    assert.ok(ev2);
    assert.equal(
      ev2.http_path_redacted,
      "/proxy/https://[REDACTED]@example.invalid/cb?code=[REDACTED]",
    );
  });

  it("does not misclassify plain SSH connections or Redis command probes as auth_attempt", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({
        events: [
          {
            id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
            observed_at: new Date(BASE_NOW_MS - 3000).toISOString(),
            protocol: "ssh",
            dst_port: 22,
            event_type: "ssh_new_connection",
            src_ip: "198.51.100.61",
            metadata: {},
          },
          {
            id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
            observed_at: new Date(BASE_NOW_MS - 2000).toISOString(),
            protocol: "redis",
            dst_port: 6379,
            event_type: "redis_command_probe",
            src_ip: "198.51.100.62",
            metadata: {},
          },
          {
            id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
            observed_at: new Date(BASE_NOW_MS - 1000).toISOString(),
            protocol: "ssh",
            dst_port: 22,
            event_type: "ssh_login_attempt",
            src_ip: "198.51.100.63",
            metadata: {},
          },
        ],
      }),
      requestId: "req-category-accuracy-001",
    });

    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    assert.equal(repo.events.get("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1")?.attack_category, "port_scan");
    assert.equal(repo.events.get("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2")?.attack_category, null);
    assert.equal(repo.events.get("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3")?.attack_category, "auth_attempt");
  });
});

describe("ingest sensor_status (patch freshness, #94)", () => {
  const PATCHED_AT = "2026-11-20T07:00:17Z";

  it("records patch_last_success_at from a signed heartbeat after the batch commits", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { patch_last_success_at: PATCHED_AT } }),
      requestId: "req-status-001",
    });
    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    assert.deepEqual(repo.patchStatus.get("sensor-dev-01"), {
      patchLastSuccessAtIso: "2026-11-20T07:00:17.000Z",
      receivedAtIso: new Date(BASE_NOW_MS).toISOString(),
    });
  });

  it("keeps working without sensor_status (older shippers)", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 2) }),
      requestId: "req-status-002",
    });
    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    assert.equal(repo.patchStatus.size, 0);
  });

  it("rejects malformed or unexpected sensor_status fields without committing", async () => {
    const bad: unknown[] = [
      "2026-11-20",
      { patch_last_success_at: "yesterday" },
      { patch_last_success_at: "2026-11-20T07:00:17+09:00" },
      { patch_last_success_at: 1764000000 },
      { patch_last_success_at: PATCHED_AT, kernel: "7.0.0" },
      { patch_last_success_at: "2026-02-30T07:00:17Z" },
      { patch_last_success_at: "2026-11-25T24:00:00Z" },
      { patch_last_success_at: "2025-02-29T00:00:00Z" },
    ];
    for (const [i, status] of bad.entries()) {
      const repo = new InMemoryIngestRepo();
      const req = await makeSignedRequest({
        body: JSON.stringify({ events: [], sensor_status: status }),
        requestId: `req-status-bad-${i}`,
      });
      const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
      assert.equal(res.status, 400, JSON.stringify(status));
      assert.equal(repo.receipts.size, 0);
      assert.equal(repo.patchStatus.size, 0);
    }
  });

  it("accepts a real leap day", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { patch_last_success_at: "2024-02-29T12:00:00Z" } }),
      requestId: "req-status-leap",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.equal(repo.patchStatus.get("sensor-dev-01")?.patchLastSuccessAtIso, "2024-02-29T12:00:00.000Z");
  });

  it("an explicit null clears the stored value (restored pre-patch host)", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { patch_last_success_at: null } }),
      requestId: "req-status-null",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.equal(repo.patchStatus.has("sensor-dev-01"), true);
    assert.equal(repo.patchStatus.get("sensor-dev-01")?.patchLastSuccessAtIso, null);
  });

  it("does not record status for a replayed request", async () => {
    const repo = new InMemoryIngestRepo();
    const body = JSON.stringify({ events: [], sensor_status: { patch_last_success_at: PATCHED_AT } });
    const first = await makeSignedRequest({ body, requestId: "req-status-replay" });
    assert.equal((await handleIngestRequest(first, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    repo.patchStatus.clear();
    const again = await makeSignedRequest({ body, requestId: "req-status-replay" });
    assert.equal((await handleIngestRequest(again, makeConfig(), repo, BASE_NOW_MS)).status, 409);
    assert.equal(repo.patchStatus.size, 0);
  });

  it("does not record status for an unauthenticated request", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { patch_last_success_at: PATCHED_AT } }),
      requestId: "req-status-badsig",
      secret: "wrong-secret-value-that-is-long-enough-123",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 401);
    assert.equal(repo.patchStatus.size, 0);
  });

  it("a status RPC failure never fails the committed batch", async () => {
    const repo = new InMemoryIngestRepo();
    repo.failStatus = true;
    const req = await makeSignedRequest({
      body: JSON.stringify({
        events: generateSyntheticBatch(BASE_NOW_MS, 1),
        sensor_status: { patch_last_success_at: PATCHED_AT },
      }),
      requestId: "req-status-rpcfail",
    });
    const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 200);
    assert.equal(repo.events.size, 1);
  });
});

describe("ingest sensor_status.http_collector (overload coverage, #95)", () => {
  const block = {
    rejected: 7,
    deadline_cut: 3,
    window_start: "2026-11-21T09:50:00Z",
    window_end: "2026-11-21T09:59:00Z",
  };

  it("records overload after the batch commits and leaves patch status untouched", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { http_collector: block } }),
      requestId: "req-overload-001",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.deepEqual(repo.overloads, [
      {
        sensorId: "sensor-dev-01",
        rejected: 7,
        deadlineCut: 3,
        windowStartIso: "2026-11-21T09:50:00.000Z",
        windowEndIso: "2026-11-21T09:59:00.000Z",
      },
    ]);
    assert.equal(repo.patchStatus.size, 0);
  });

  it("accepts an empty sensor_status as a no-op", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: {} }),
      requestId: "req-overload-empty",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.equal(repo.overloads.length, 0);
    assert.equal(repo.patchStatus.size, 0);
  });

  it("rejects malformed overload blocks without committing", async () => {
    const bad: unknown[] = [
      "x",
      { ...block, extra: 1 },
      { ...block, rejected: -1 },
      { ...block, rejected: 1.5 },
      { ...block, deadline_cut: 99_999_999 },
      { ...block, window_start: "yesterday" },
      { ...block, window_start: "2026-11-21T10:00:00Z", window_end: "2026-11-21T09:00:00Z" },
      { ...block, window_end: "2026-11-21T11:00:00Z" },
      { ...block, window_start: "2026-11-01T00:00:00Z" },
    ];
    for (const [i, hc] of bad.entries()) {
      const repo = new InMemoryIngestRepo();
      const req = await makeSignedRequest({
        body: JSON.stringify({ events: [], sensor_status: { http_collector: hc } }),
        requestId: `req-overload-bad-${i}`,
      });
      const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
      assert.equal(res.status, 400, JSON.stringify(hc));
      assert.equal(repo.receipts.size, 0);
      assert.equal(repo.overloads.length, 0);
    }
  });

  it("does not record overload for a replayed request", async () => {
    const repo = new InMemoryIngestRepo();
    const body = JSON.stringify({ events: [], sensor_status: { http_collector: block } });
    await handleIngestRequest(await makeSignedRequest({ body, requestId: "req-overload-replay" }), makeConfig(), repo, BASE_NOW_MS);
    repo.overloads = [];
    const res = await handleIngestRequest(await makeSignedRequest({ body, requestId: "req-overload-replay" }), makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 409);
    assert.equal(repo.overloads.length, 0);
  });

  it("does not acknowledge a coverage report that could not be stored; the retry records it", async () => {
    const repo = new InMemoryIngestRepo();
    const events = generateSyntheticBatch(BASE_NOW_MS, 2);
    const body = JSON.stringify({ events, sensor_status: { http_collector: block } });
    repo.failOverload = true;
    const first = await handleIngestRequest(
      await makeSignedRequest({ body, requestId: "req-overload-fail-1" }),
      makeConfig(),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(first.status, 503);
    assert.equal(repo.events.size, 2); // events committed
    repo.failOverload = false;
    const retry = await handleIngestRequest(
      await makeSignedRequest({ body, requestId: "req-overload-fail-2" }), // shipper uses a new id
      makeConfig(),
      repo,
      BASE_NOW_MS,
    );
    assert.equal(retry.status, 200);
    const out = (await retry.json()) as Record<string, number>;
    assert.equal(out.inserted, 0);
    assert.equal(out.duplicates, 2);
    assert.equal(repo.overloads.length, 1);
  });
});

describe("ingest sensor_status.host_health (spool and OpenCanary liveness, #32)", () => {
  const health = {
    spool_utilization: 0.0312,
    opencanary_last_start_at: "2026-11-21T09:30:00Z",
    opencanary_starts_24h: 2,
    opencanary_failed_modules: 0,
    decoy_ports_missing: [23, 22, 23],
  };

  it("records host health after the batch commits, ports sorted and unique", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: [], sensor_status: { host_health: health } }),
      requestId: "req-health-001",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.deepEqual(repo.hostHealth, [
      {
        sensorId: "sensor-dev-01",
        receivedAtIso: new Date(BASE_NOW_MS).toISOString(),
        health: {
          spoolUtilization: 0.0312,
          opencanaryLastStartAt: "2026-11-21T09:30:00.000Z",
          opencanaryStarts24h: 2,
          opencanaryFailedModules: 0,
          decoyPortsMissing: [22, 23],
        },
      },
    ]);
    // Host health alone does not touch patch status.
    assert.equal(repo.patchStatus.size, 0);
  });

  it("accepts nulls for an unseen start and a disabled listener check", async () => {
    const repo = new InMemoryIngestRepo();
    const req = await makeSignedRequest({
      body: JSON.stringify({
        events: [],
        sensor_status: { host_health: { ...health, opencanary_last_start_at: null, decoy_ports_missing: null } },
      }),
      requestId: "req-health-null",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.equal(repo.hostHealth[0]?.health.opencanaryLastStartAt, null);
    assert.equal(repo.hostHealth[0]?.health.decoyPortsMissing, null);
  });

  it("rejects malformed host health without committing", async () => {
    const bad: unknown[] = [
      "x",
      { ...health, extra: 1 },
      { ...health, spool_utilization: -0.1 },
      { ...health, spool_utilization: 3 },
      { ...health, spool_utilization: "0.5" },
      { ...health, opencanary_starts_24h: 1.5 },
      { ...health, opencanary_failed_modules: -1 },
      { ...health, opencanary_last_start_at: "2026-11-21T09:30:00+09:00" },
      { ...health, opencanary_last_start_at: "2026-11-21T11:00:00Z" },
      { ...health, decoy_ports_missing: [0] },
      { ...health, decoy_ports_missing: ["22"] },
      { ...health, decoy_ports_missing: Array.from({ length: 33 }, (_, i) => i + 1) },
      { spool_utilization: 0.1 },
    ];
    for (const [i, hh] of bad.entries()) {
      const repo = new InMemoryIngestRepo();
      const req = await makeSignedRequest({
        body: JSON.stringify({ events: [], sensor_status: { host_health: hh } }),
        requestId: `req-health-bad-${i}`,
      });
      const res = await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
      assert.equal(res.status, 400, JSON.stringify(hh));
      assert.equal(repo.receipts.size, 0);
      assert.equal(repo.hostHealth.length, 0);
    }
  });

  it("does not record host health for a replayed request", async () => {
    const repo = new InMemoryIngestRepo();
    const body = JSON.stringify({ events: [], sensor_status: { host_health: health } });
    await handleIngestRequest(await makeSignedRequest({ body, requestId: "req-health-replay" }), makeConfig(), repo, BASE_NOW_MS);
    repo.hostHealth = [];
    const res = await handleIngestRequest(await makeSignedRequest({ body, requestId: "req-health-replay" }), makeConfig(), repo, BASE_NOW_MS);
    assert.equal(res.status, 409);
    assert.equal(repo.hostHealth.length, 0);
  });

  it("a host health RPC failure never fails the committed batch", async () => {
    const repo = new InMemoryIngestRepo();
    repo.failHostHealth = true;
    const req = await makeSignedRequest({
      body: JSON.stringify({ events: generateSyntheticBatch(BASE_NOW_MS, 1), sensor_status: { host_health: health } }),
      requestId: "req-health-rpcfail",
    });
    assert.equal((await handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS)).status, 200);
    assert.equal(repo.events.size, 1);
  });
});

describe("ingest source enrichment and database updates (#113)", () => {
  const RELEASE = {
    version: "2026-11",
    country: {
      object: "dbip-lite/2026-11/country.mmdb.gz",
      gzSha256: "a".repeat(64),
      mmdbSha256: "b".repeat(64),
      gzBytes: 4_205_904,
      buildEpoch: 1_793_501_259,
    },
    asn: {
      object: "dbip-lite/2026-11/asn.mmdb.gz",
      gzSha256: "c".repeat(64),
      mmdbSha256: "d".repeat(64),
      gzBytes: 5_237_630,
      buildEpoch: 1_793_501_563,
    },
  };

  class GeoipRepo extends InMemoryIngestRepo {
    geoipReports: Array<{ sensorId: string; receivedAtIso: string; version: string | null }> = [];
    release: typeof RELEASE | null = RELEASE;
    signed: Array<{ object: string; ttl: number }> = [];
    failRelease = false;
    failSign = false;
    failGeoipReport = false;
    async recordSensorGeoip(params: { sensorId: string; receivedAtIso: string; version: string | null }) {
      if (this.failGeoipReport) throw new Error("Simulated geoip report failure");
      this.geoipReports.push(params);
    }
    async latestGeoipRelease() {
      if (this.failRelease) throw new Error("Simulated release read failure");
      return this.release;
    }
    async signGeoipObject(object: string, ttl: number) {
      if (this.failSign) throw new Error("sign failed https://secret.example/?token=abc");
      this.signed.push({ object, ttl });
      return `https://project.supabase.co/storage/v1/object/sign/geoip/${object}?token=t`;
    }
  }

  function event(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    const base = generateSyntheticBatch(BASE_NOW_MS, 1)[0] as unknown as Record<string, unknown>;
    return { ...base, src_ip: "203.0.113.7", ...overrides };
  }

  async function send(
    repo: InMemoryIngestRepo,
    body: Record<string, unknown>,
    requestId = "req-geoip-0001",
  ): Promise<Response> {
    const req = await makeSignedRequest({ body: JSON.stringify(body), requestId });
    return handleIngestRequest(req, makeConfig(), repo, BASE_NOW_MS);
  }

  it("stores sensor-derived country, ASN, organization, provenance, and a network type", async () => {
    const repo = new GeoipRepo();
    const ev = event({
      src_country: "US",
      src_asn: "AS16509",
      src_as_org: "  Amazon.com,\u0007 Inc.\n ",
      enrichment: { source: "dbip-lite", db_version: "2026-11" },
    });
    const res = await send(repo, { events: [ev] });
    assert.equal(res.status, 200);
    const stored = repo.events.get(String(ev.id).toLowerCase());
    assert.ok(stored);
    assert.equal(stored.src_country, "US");
    assert.equal(stored.src_asn, "AS16509");
    assert.equal(stored.src_as_org, "Amazon.com, Inc.");
    assert.equal(stored.src_network_type, "cloud");
    assert.equal(stored.network_type_version, "asn-v1");
    assert.equal(stored.enrichment_source, "dbip-lite");
    assert.equal(stored.enrichment_db_version, "2026-11");
    assert.equal(stored.src_ip, undefined, "plaintext address must still be dropped");
    assert.match(String(stored.src_ip_hash), /^[0-9a-f]{64}$/);
  });

  it("labels hosting and unlisted networks, normalizes the ASN, and bounds the organization", async () => {
    const repo = new GeoipRepo();
    const hosting = event({ src_asn: "AS0014061" });
    const other = event({
      id: "6f1c2d3e-4b5a-4c6d-8e7f-8091a2b3c4d5",
      src_asn: "AS4134",
      src_as_org: "x".repeat(300),
      enrichment: { source: "dbip-lite", db_version: "2026-10" },
    });
    assert.equal((await send(repo, { events: [hosting, other] })).status, 200);
    const h = repo.events.get(String(hosting.id).toLowerCase());
    const o = repo.events.get("6f1c2d3e-4b5a-4c6d-8e7f-8091a2b3c4d5");
    assert.equal(h?.src_asn, "AS14061");
    assert.equal(h?.src_network_type, "hosting");
    assert.equal(h?.enrichment_source, null);
    assert.equal(o?.src_network_type, "unclassified");
    assert.equal(o?.src_as_org?.length, 128);
  });

  it("removes C1 control characters from the organization (the column check rejects them)", async () => {
    const repo = new GeoipRepo();
    const ev = event({
      src_asn: "AS64500",
      src_as_org: "Example\u0085 \u009fLLC\u0080",
      enrichment: { source: "dbip-lite", db_version: "2026-11" },
    });
    assert.equal((await send(repo, { events: [ev] })).status, 200);
    assert.equal(repo.events.get(String(ev.id).toLowerCase())?.src_as_org, "Example LLC");
  });

  it("leaves every enrichment field empty when the sensor sends none", async () => {
    const repo = new GeoipRepo();
    const ev = event();
    delete ev.src_country;
    delete ev.src_asn;
    assert.equal((await send(repo, { events: [ev] })).status, 200);
    const stored = repo.events.get(String(ev.id).toLowerCase());
    assert.equal(stored?.src_asn, null);
    assert.equal(stored?.src_network_type, null);
    assert.equal(stored?.network_type_version, null);
    assert.equal(stored?.src_as_org, null);
  });

  it("rejects malformed enrichment fields", async () => {
    const bad: Array<Record<string, unknown>> = [
      { src_asn: "15169" },
      { src_asn: "AS0" },
      { src_asn: "AS99999999999" },
      { src_asn: 15169 },
      { src_as_org: "Google LLC" },
      { src_as_org: 7, enrichment: { source: "dbip-lite", db_version: "2026-11" } },
      { src_as_org: "y".repeat(513), enrichment: { source: "dbip-lite", db_version: "2026-11" } },
      { enrichment: "dbip-lite" },
      { enrichment: { source: "maxmind", db_version: "2026-11" } },
      { enrichment: { source: "dbip-lite", db_version: "2026-13" } },
      { enrichment: { source: "dbip-lite", db_version: "2026-11", url: "https://x" } },
      { src_country: "us" },
    ];
    for (const [index, overrides] of bad.entries()) {
      const repo = new GeoipRepo();
      const res = await send(repo, { events: [event(overrides)] }, `req-geoip-bad-${index}`);
      assert.equal(res.status, 400, JSON.stringify(overrides));
      assert.equal(repo.events.size, 0);
    }
  });

  it("records the reported version and offers a newer release with short-lived URLs", async () => {
    const repo = new GeoipRepo();
    const res = await send(repo, { events: [], sensor_status: { geoip: { version: "2026-10" } } });
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, any>;
    assert.deepEqual(repo.geoipReports, [
      { sensorId: "sensor-dev-01", receivedAtIso: new Date(BASE_NOW_MS).toISOString(), version: "2026-10" },
    ]);
    assert.equal(body.geoip_update.version, "2026-11");
    assert.equal(body.geoip_update.source, "dbip-lite");
    assert.equal(body.geoip_update.files.country.gz_sha256, "a".repeat(64));
    assert.equal(body.geoip_update.files.asn.mmdb_sha256, "d".repeat(64));
    assert.equal(body.geoip_update.files.asn.gz_bytes, 5_237_630);
    assert.match(body.geoip_update.files.country.url, /^https:\/\/project\.supabase\.co\/storage\/v1\/object\/sign\/geoip\//);
    assert.deepEqual(repo.signed.map((s) => s.ttl), [600, 600]);
  });

  it("offers a release to a shipper with no database, and nothing when it is current", async () => {
    const none = new GeoipRepo();
    const first = (await (await send(none, { events: [], sensor_status: { geoip: { version: null } } })).json()) as Record<string, any>;
    assert.equal(first.geoip_update.version, "2026-11");
    assert.deepEqual(none.geoipReports.map((r) => r.version), [null]);

    for (const version of ["2026-11", "2026-12"]) {
      const repo = new GeoipRepo();
      const body = (await (await send(repo, { events: [], sensor_status: { geoip: { version } } })).json()) as Record<string, unknown>;
      assert.equal(body.geoip_update, undefined, version);
      assert.equal(repo.signed.length, 0);
    }
  });

  it("never offers to shippers that do not report a version (older shippers)", async () => {
    const repo = new GeoipRepo();
    const body = (await (await send(repo, { events: [event()] })).json()) as Record<string, unknown>;
    assert.equal(body.geoip_update, undefined);
    assert.equal(repo.geoipReports.length, 0);
    assert.equal(repo.signed.length, 0);
  });

  it("keeps the batch when the report, the release read, or signing fails, and logs no URL", async () => {
    const errors: string[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => errors.push(args.map(String).join(" "));
    try {
      for (const fail of ["failRelease", "failSign", "failGeoipReport"] as const) {
        const repo = new GeoipRepo();
        repo[fail] = true;
        const ev = event();
        const res = await send(repo, { events: [ev], sensor_status: { geoip: { version: null } } }, `req-${fail}-01`);
        assert.equal(res.status, 200, fail);
        const body = (await res.json()) as Record<string, unknown>;
        assert.equal(repo.events.size, 1, fail);
        if (fail !== "failGeoipReport") assert.equal(body.geoip_update, undefined, fail);
      }
    } finally {
      console.error = original;
    }
    assert.ok(errors.length >= 3);
    for (const line of errors) assert.doesNotMatch(line, /token|https?:/, line);
  });

  it("rejects malformed geoip status", async () => {
    const bad: unknown[] = [
      "2026-11",
      { version: "2026-1" },
      { version: 202611 },
      { version: "2026-11", url: "https://x" },
      {},
    ];
    for (const [index, geoip] of bad.entries()) {
      const repo = new GeoipRepo();
      const res = await send(repo, { events: [], sensor_status: { geoip } }, `req-geoip-status-${index}`);
      assert.equal(res.status, 400, JSON.stringify(geoip));
      assert.equal(repo.geoipReports.length, 0);
    }
  });
});
