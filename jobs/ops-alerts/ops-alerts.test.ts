import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { classifyPatchFreshness } from "../../apps/web/src/lib/patch-freshness.ts";
import {
  DEFAULT_OPTIONS,
  EDGE_RUNNER_HEARTBEAT_KEY,
  evaluateEdgeRunner,
  isPatchCurrent,
  buildSlackMessage,
  buildSlackTestMessage,
  evaluateAlerts,
  fetchSensors,
  isSlackWebhookUrl,
  planNotifications,
  postSlack,
  runOpsAlerts,
  runWatchdog,
  type AlertState,
  type SensorHealthRow,
} from "./core.ts";

const NOW = Date.parse("2026-12-10T12:00:00Z");
const minutesAgo = (m: number) => new Date(NOW - m * 60_000).toISOString();
const daysAgo = (d: number) => new Date(NOW - d * 86_400_000).toISOString();
const MB = 1024 * 1024;
const opts = { ...DEFAULT_OPTIONS, nowMs: NOW };

const healthy: SensorHealthRow = {
  id: "sensor-a",
  is_active: true,
  last_heartbeat_at: minutesAgo(3),
  last_patch_success_at: daysAgo(1),
  host_health_reported_at: minutesAgo(3),
  spool_utilization: 0.01,
  opencanary_last_start_at: daysAgo(2),
  opencanary_starts_24h: 0,
  opencanary_failed_modules: 0,
  decoy_ports_missing: [],
};

const active = (checks: ReturnType<typeof evaluateAlerts>) =>
  checks.filter((c) => c.active).map((c) => c.key).sort();

describe("evaluateAlerts", () => {
  it("is quiet for a healthy sensor and a small database", () => {
    assert.deepEqual(active(evaluateAlerts([healthy], 70 * MB, opts)), []);
  });

  it("flags a missing or never-reported heartbeat", () => {
    const checks = evaluateAlerts([{ ...healthy, last_heartbeat_at: minutesAgo(45) }], 70 * MB, opts);
    assert.deepEqual(active(checks), ["heartbeat_stale"]);
    assert.match(checks.find((c) => c.key === "heartbeat_stale")!.detail, /longest: 45 min/);
    assert.deepEqual(
      active(evaluateAlerts([{ ...healthy, last_heartbeat_at: null }], 70 * MB, opts)),
      ["heartbeat_stale"],
    );
    // Inactive sensors are ignored.
    assert.deepEqual(
      active(evaluateAlerts([healthy, { ...healthy, id: "old", is_active: false, last_heartbeat_at: null }], 70 * MB, opts)),
      [],
    );
  });

  it("compares the heartbeat age before rounding", () => {
    const at = (ms: number) => new Date(NOW - ms).toISOString();
    assert.deepEqual(active(evaluateAlerts([{ ...healthy, last_heartbeat_at: at(20 * 60_000) }], 70 * MB, opts)), []);
    assert.deepEqual(
      active(evaluateAlerts([{ ...healthy, last_heartbeat_at: at(20 * 60_000 + 1) }], 70 * MB, opts)),
      ["heartbeat_stale"],
    );
    assert.deepEqual(
      active(evaluateAlerts([{ ...healthy, last_heartbeat_at: at(20 * 60_000 + 30_000) }], 70 * MB, opts)),
      ["heartbeat_stale"],
    );
  });

  it("flags database storage at the threshold", () => {
    assert.deepEqual(active(evaluateAlerts([healthy], 349 * MB, opts)), []);
    const checks = evaluateAlerts([healthy], 350 * MB, opts);
    assert.deepEqual(active(checks), ["db_storage"]);
    assert.match(checks.find((c) => c.key === "db_storage")!.detail, /350 MB of 500 MB \(70%\)/);
  });

  it("flags stale OS updates and no active sensors", () => {
    assert.deepEqual(
      active(evaluateAlerts([{ ...healthy, last_patch_success_at: daysAgo(5) }], 70 * MB, opts)),
      ["patch_freshness"],
    );
    assert.deepEqual(active(evaluateAlerts([], 70 * MB, opts)), ["no_active_sensors"]);
  });
});

describe("isPatchCurrent", () => {
  it("matches the operator console's classifyPatchFreshness at every boundary", () => {
    const H = 3_600_000;
    const ages = [0, 1, H, 71 * H, 72 * H - 1, 72 * H, 72 * H + 1, 5 * 24 * H, 8 * 24 * H, -4 * 60_000, -6 * 60_000];
    for (const age of ages) {
      const iso = new Date(NOW - age).toISOString();
      assert.equal(
        isPatchCurrent(iso, NOW),
        classifyPatchFreshness(iso, NOW).state === "current",
        `age ${age} ms`,
      );
    }
    for (const bad of [null, undefined, "", "not-a-date"]) {
      assert.equal(isPatchCurrent(bad, NOW), classifyPatchFreshness(bad, NOW).state === "current");
    }
  });
});

describe("evaluateAlerts host health (#32)", () => {
  it("flags a sensor that beats but sends no host health, not a silent one", () => {
    const old = { ...healthy, host_health_reported_at: minutesAgo(61) };
    assert.deepEqual(active(evaluateAlerts([old], 70 * MB, opts)), ["host_health_missing"]);
    assert.deepEqual(
      active(evaluateAlerts([{ ...healthy, host_health_reported_at: undefined }], 70 * MB, opts)),
      ["host_health_missing"],
    );
    // A silent sensor is heartbeat_stale only; stale host values are not judged.
    assert.deepEqual(
      active(
        evaluateAlerts(
          [{ ...healthy, last_heartbeat_at: minutesAgo(90), host_health_reported_at: minutesAgo(90), spool_utilization: 0.95 }],
          70 * MB,
          opts,
        ),
      ),
      ["heartbeat_stale"],
    );
  });

  it("flags spool pressure at the shipper's 70% threshold", () => {
    assert.deepEqual(active(evaluateAlerts([{ ...healthy, spool_utilization: 0.69 }], 70 * MB, opts)), []);
    const checks = evaluateAlerts([{ ...healthy, spool_utilization: 0.7234 }], 70 * MB, opts);
    assert.deepEqual(active(checks), ["spool_pressure"]);
    assert.match(checks.find((c) => c.key === "spool_pressure")!.detail, /highest: 72.3%/);
  });

  it("reports a recent OpenCanary start once, then resolves", () => {
    const recent = evaluateAlerts(
      [{ ...healthy, opencanary_last_start_at: minutesAgo(10), opencanary_starts_24h: 4 }],
      70 * MB,
      opts,
    );
    assert.deepEqual(active(recent), ["opencanary_restarted"]);
    assert.match(recent.find((c) => c.key === "opencanary_restarted")!.detail, /up to 4 start\(s\) in 24 h/);
    assert.deepEqual(active(evaluateAlerts([{ ...healthy, opencanary_last_start_at: minutesAgo(61) }], 70 * MB, opts)), []);
    assert.deepEqual(active(evaluateAlerts([{ ...healthy, opencanary_last_start_at: null }], 70 * MB, opts)), []);
  });

  it("flags missing listeners and failed modules as a decoy outage", () => {
    const down = evaluateAlerts([{ ...healthy, decoy_ports_missing: [22, 23] }], 70 * MB, opts);
    assert.deepEqual(active(down), ["decoy_down"]);
    assert.match(down.find((c) => c.key === "decoy_down")!.detail, /No listener on TCP 22, 23/);
    const failed = evaluateAlerts([{ ...healthy, opencanary_failed_modules: 1 }], 70 * MB, opts);
    assert.deepEqual(active(failed), ["decoy_down"]);
    assert.match(failed.find((c) => c.key === "decoy_down")!.detail, /1 OpenCanary module\(s\) failed/);
    // A disabled listener check (null) is not an outage.
    assert.deepEqual(active(evaluateAlerts([{ ...healthy, decoy_ports_missing: null }], 70 * MB, opts)), []);
  });
});

describe("planNotifications", () => {
  const firing = evaluateAlerts([{ ...healthy, last_heartbeat_at: minutesAgo(45) }], 70 * MB, opts);
  const quiet = evaluateAlerts([healthy], 70 * MB, opts);

  it("notifies once when an alert starts, not on every run", () => {
    const first = planNotifications(firing, [], NOW);
    assert.deepEqual(first.notifications.map((n) => [n.kind, n.check.key]), [["firing", "heartbeat_stale"]]);
    assert.equal(first.nextStates.length, 1);
    const second = planNotifications(firing, first.nextStates, NOW + 15 * 60_000);
    assert.equal(second.notifications.length, 0);
    assert.equal(second.nextStates.length, 0);
  });

  it("reminds daily while active and notifies once on resolve", () => {
    const state: AlertState[] = [
      { alert_key: "heartbeat_stale", active: true, since: daysAgo(2), last_notified_at: daysAgo(1) },
    ];
    assert.deepEqual(
      planNotifications(firing, state, NOW).notifications.map((n) => n.kind),
      ["reminder"],
    );
    const resolved = planNotifications(quiet, state, NOW);
    assert.deepEqual(resolved.notifications.map((n) => [n.kind, n.check.key]), [["resolved", "heartbeat_stale"]]);
    assert.equal(resolved.nextStates[0].active, false);
    // Already resolved: nothing more.
    assert.equal(planNotifications(quiet, resolved.nextStates, NOW + 60_000).notifications.length, 0);
  });

  it("creates no rows for alerts that were never active", () => {
    const plan = planNotifications(quiet, [], NOW);
    assert.deepEqual(plan, { notifications: [], nextStates: [] });
  });
});

describe("evaluateEdgeRunner (watchdog)", () => {
  const beat = (ago: number): AlertState => ({
    alert_key: EDGE_RUNNER_HEARTBEAT_KEY,
    active: false,
    since: new Date(NOW - ago).toISOString(),
    last_notified_at: null,
  });

  it("is quiet while the Edge runner completed a run within 60 minutes", () => {
    assert.equal(evaluateEdgeRunner([beat(59 * 60_000)], NOW).active, false);
    assert.equal(evaluateEdgeRunner([beat(60 * 60_000)], NOW).active, false);
  });

  it("alerts when the Edge runner is late or never ran", () => {
    assert.equal(evaluateEdgeRunner([beat(60 * 60_000 + 1)], NOW).active, true);
    const never = evaluateEdgeRunner([], NOW);
    assert.equal(never.active, true);
    assert.match(never.detail, /never completed/);
  });

  it("owns a separate alert key from the health checks", () => {
    const keys = evaluateAlerts([healthy], 70 * MB, opts).map((c) => c.key);
    assert.ok(!keys.includes(evaluateEdgeRunner([], NOW).key));
  });
});

describe("Slack delivery", () => {
  it("accepts only Slack incoming-webhook URLs", () => {
    assert.equal(isSlackWebhookUrl("https://hooks.slack.com/services/T000/B000/XXXX"), true);
    for (const bad of [
      "http://hooks.slack.com/services/T/B/X",
      "https://hooks.slack.com.evil.example/services/T/B/X",
      "https://example.com/services/T/B/X",
      "https://hooks.slack.com/other",
      "not a url",
      "",
    ]) {
      assert.equal(isSlackWebhookUrl(bad), false, bad);
    }
  });

  it("builds an explicit test message that implies no alert", () => {
    const text = buildSlackTestMessage(NOW).text;
    assert.match(text, /Test message/);
    assert.match(text, /no alert is implied/);
  });

  it("escapes Slack control characters and labels each kind", () => {
    const message = buildSlackMessage([
      { kind: "firing", check: { key: "db_storage", active: true, title: "A <b> & c", detail: "<!channel>" } },
      { kind: "resolved", check: { key: "heartbeat_stale", active: false, title: "Beat", detail: "ok" } },
    ]);
    assert.match(message.text, /ALERT/);
    assert.match(message.text, /RESOLVED/);
    assert.ok(!message.text.includes("<!channel>"));
    assert.ok(message.text.includes("&lt;!channel&gt;"));
  });

  it("refuses to post to a non-Slack URL and reports HTTP failures", async () => {
    let called = false;
    const fetchFn = (async () => {
      called = true;
      return new Response("", { status: 200 });
    }) as typeof fetch;
    await assert.rejects(postSlack("https://example.com/hook", { text: "x" }, fetchFn));
    assert.equal(called, false);
    const failing = (async () => new Response("", { status: 404 })) as typeof fetch;
    await assert.rejects(
      postSlack("https://hooks.slack.com/services/T/B/X", { text: "x" }, failing),
      /HTTP 404/,
    );
  });
});

describe("fetchSensors", () => {
  it("fails when the response may be truncated", async () => {
    const fetchFn = (async () =>
      new Response(JSON.stringify([{ id: "a", is_active: true }]), {
        status: 200,
        headers: { "content-range": "0-0/2" },
      })) as typeof fetch;
    await assert.rejects(fetchSensors("https://x.supabase.co", "k", fetchFn), /truncated/);
  });
});

describe("runOpsAlerts", () => {
  it("records the Edge runner heartbeat only when asked, after the checks", async () => {
    const saved: unknown[] = [];
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/rest/v1/sensors")) {
        return new Response(JSON.stringify([healthy]), { status: 200, headers: { "content-range": "0-0/1" } });
      }
      if (url.includes("/rpc/ops_database_size_bytes")) return new Response(String(70 * MB), { status: 200 });
      if (url.includes("/rest/v1/ops_alert_state") && (init?.method ?? "GET") === "GET") {
        return new Response("[]", { status: 200 });
      }
      if (url.includes("/rest/v1/ops_alert_state") && init?.method === "POST") {
        saved.push(...(JSON.parse(String(init.body)) as unknown[]));
        return new Response(null, { status: 201 });
      }
      throw new Error(`unexpected request ${url}`);
    }) as typeof fetch;
    const config = {
      supabaseUrl: "https://x.supabase.co",
      serviceRoleKey: "k",
      webhookUrl: "https://hooks.slack.com/services/T/B/X",
    };
    await runOpsAlerts(config, NOW, fetchFn);
    assert.equal(saved.length, 0, "no rows without transitions or heartbeat");
    await runOpsAlerts({ ...config, recordRunnerHeartbeat: true }, NOW, fetchFn);
    assert.deepEqual(
      saved.map((row) => (row as { alert_key: string }).alert_key),
      ["runner_heartbeat:edge"],
    );
  });
});

describe("runWatchdog", () => {
  it("never evaluates or posts the health alerts", async () => {
    const requested: string[] = [];
    const posted: string[] = [];
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      requested.push(url);
      if (url.startsWith("https://hooks.slack.com/")) {
        posted.push(String(init?.body));
        return new Response("ok", { status: 200 });
      }
      if (url.includes("/rest/v1/ops_alert_state") && (init?.method ?? "GET") === "GET") {
        // Edge runner healthy, and a stale heartbeat alert stored by it.
        return new Response(
          JSON.stringify([
            { alert_key: EDGE_RUNNER_HEARTBEAT_KEY, active: false, since: new Date(NOW - 5 * 60_000).toISOString(), last_notified_at: null },
            { alert_key: "heartbeat_stale", active: true, since: new Date(NOW - 86_400_000).toISOString(), last_notified_at: null },
          ]),
          { status: 200 },
        );
      }
      if (url.includes("/rest/v1/ops_alert_state") && init?.method === "POST") return new Response(null, { status: 201 });
      throw new Error(`unexpected request ${url}`);
    }) as typeof fetch;
    const config = { supabaseUrl: "https://x.supabase.co", serviceRoleKey: "k", webhookUrl: "https://hooks.slack.com/services/T/B/X" };
    const result = await runWatchdog(config, NOW, fetchFn);
    assert.deepEqual(result, { checks: 1, active: 0, notified: 0, testSent: false });
    assert.ok(!requested.some((u) => u.includes("/sensors") || u.includes("ops_database_size_bytes")));
    assert.equal(posted.length, 0, "no reminder for the Edge runner's heartbeat_stale alert");
    const withTest = await runWatchdog({ ...config, sendTest: true }, NOW, fetchFn);
    assert.equal(withTest.testSent, true);
    assert.equal(posted.length, 1);
    assert.match(posted[0], /Test message/);
  });
});

describe("runOpsAlerts lease", () => {
  const config = {
    supabaseUrl: "https://x.supabase.co",
    serviceRoleKey: "k",
    webhookUrl: "https://hooks.slack.com/services/T/B/X",
    useLease: true,
  };

  it("skips everything when another run holds the lease", async () => {
    const requested: string[] = [];
    const fetchFn = (async (input: RequestInfo | URL) => {
      const url = String(input);
      requested.push(url);
      if (url.includes("/rpc/ops_alerts_acquire_lease")) return new Response("false", { status: 200 });
      throw new Error(`unexpected request ${url}`);
    }) as typeof fetch;
    const result = await runOpsAlerts(config, NOW, fetchFn);
    assert.equal(result.skipped, true);
    assert.equal(requested.length, 1, "no checks, no Slack, no state writes, no release");
  });

  it("releases the lease after a run, also when the run fails", async () => {
    const calls: string[] = [];
    const fetchFn = (async (input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url.replace("https://x.supabase.co", ""));
      if (url.includes("/rpc/ops_alerts_acquire_lease")) return new Response("true", { status: 200 });
      if (url.includes("/rpc/ops_alerts_release_lease")) return new Response("", { status: 200 });
      if (url.includes("/rest/v1/sensors")) return new Response("boom", { status: 500 });
      return new Response("[]", { status: 200 });
    }) as typeof fetch;
    await assert.rejects(runOpsAlerts(config, NOW, fetchFn), /sensors query failed/);
    assert.ok(calls.some((c) => c.startsWith("/rest/v1/rpc/ops_alerts_release_lease")), "lease released after failure");
  });
});
