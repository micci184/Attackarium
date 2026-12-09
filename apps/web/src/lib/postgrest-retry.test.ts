import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  isStatementTimeout,
  readNewestFirst,
  resolveWindowEventCount,
  retryOnStatementTimeout,
} from "./postgrest-retry.ts";

type Result = { data: number | null; error: { code?: string; message: string } | null };

function sequence(results: Result[]) {
  let calls = 0;
  return {
    run: () => Promise.resolve(results[Math.min(calls++, results.length - 1)]),
    calls: () => calls,
  };
}

const timeout = { code: "57014", message: "canceling statement due to statement timeout" };

describe("isStatementTimeout", () => {
  it("matches the SQLSTATE or the PostgreSQL message, nothing else", () => {
    assert.equal(isStatementTimeout(timeout), true);
    assert.equal(isStatementTimeout({ message: "canceling statement due to statement timeout" }), true);
    assert.equal(isStatementTimeout({ code: "42501", message: "permission denied" }), false);
    assert.equal(isStatementTimeout(null), false);
  });
});

describe("retryOnStatementTimeout", () => {
  it("returns the first result without retrying when it succeeds", async () => {
    const s = sequence([{ data: 1, error: null }]);
    assert.deepEqual(await retryOnStatementTimeout(s.run), { data: 1, error: null });
    assert.equal(s.calls(), 1);
  });

  it("retries once after a statement timeout and returns the second result", async () => {
    const s = sequence([{ data: null, error: timeout }, { data: 2, error: null }]);
    assert.deepEqual(await retryOnStatementTimeout(s.run), { data: 2, error: null });
    assert.equal(s.calls(), 2);
  });

  it("gives up after one retry", async () => {
    const s = sequence([{ data: null, error: timeout }]);
    assert.deepEqual((await retryOnStatementTimeout(s.run)).error, timeout);
    assert.equal(s.calls(), 2);
  });

  it("does not retry other errors", async () => {
    const denied = { code: "42501", message: "permission denied" };
    const s = sequence([{ data: null, error: denied }, { data: 3, error: null }]);
    assert.deepEqual((await retryOnStatementTimeout(s.run)).error, denied);
    assert.equal(s.calls(), 1);
  });
});

describe("readNewestFirst", () => {
  const nowMs = Date.parse("2026-12-07T07:40:00Z");
  type Rows = { data: string[] | null; error: { code?: string; message: string } | null };

  function recorder(rowsFor: (since: string | null) => Rows) {
    const calls: Array<string | null> = [];
    return {
      run: (since: string | null) => {
        calls.push(since);
        return Promise.resolve(rowsFor(since));
      },
      calls,
    };
  }

  it("stops at the first hour-aligned window with enough rows", async () => {
    const r = recorder((since) => ({ data: since === "2026-12-07T01:00:00.000Z" ? ["a", "b"] : [], error: null }));
    const res = await readNewestFirst({ run: r.run, floorMs: null, nowMs, needed: 2 });
    assert.deepEqual(res.data, ["a", "b"]);
    assert.deepEqual(r.calls, ["2026-12-07T01:00:00.000Z"]);
  });

  it("widens the window, then reads the full period when rows are short", async () => {
    const r = recorder((since) => ({ data: since === null ? ["a"] : [], error: null }));
    const res = await readNewestFirst({ run: r.run, floorMs: null, nowMs, needed: 2 });
    assert.deepEqual(res.data, ["a"]);
    assert.deepEqual(r.calls, [
      "2026-12-07T01:00:00.000Z",
      "2026-12-05T07:00:00.000Z",
      "2026-11-30T07:00:00.000Z",
      null,
    ]);
  });

  it("never reads before the floor and skips windows that reach it", async () => {
    const floorMs = Date.parse("2026-12-06T08:00:00Z");
    const r = recorder(() => ({ data: [], error: null }));
    await readNewestFirst({ run: r.run, floorMs, nowMs, needed: 1 });
    assert.deepEqual(r.calls, ["2026-12-07T01:00:00.000Z", "2026-12-06T08:00:00.000Z"]);
  });

  it("returns an error at once and retries a timeout within the window", async () => {
    let n = 0;
    const res = await readNewestFirst({
      run: () => Promise.resolve(n++ === 0 ? { data: null, error: timeout } : { data: null, error: { message: "boom" } }),
      floorMs: null,
      nowMs,
      needed: 1,
    });
    assert.equal(res.error?.message, "boom");
    assert.equal(n, 2);
  });
});

describe("resolveWindowEventCount", () => {
  const label = "public_events trends count";

  it("uses the aggregate total when no count was read", () => {
    assert.equal(resolveWindowEventCount({ countRes: null, aggregateTotal: 154306, sampledEvents: 500, label }), 154306);
  });

  it("falls back to the aggregate total when the count timed out", () => {
    assert.equal(
      resolveWindowEventCount({
        countRes: { count: null, error: timeout },
        aggregateTotal: 21000,
        sampledEvents: 500,
        label,
      }),
      21000,
    );
  });

  it("never reports fewer events than were sampled", () => {
    assert.equal(resolveWindowEventCount({ countRes: null, aggregateTotal: 3, sampledEvents: 5, label }), 5);
  });

  it("uses the exact count when it succeeded", () => {
    assert.equal(
      resolveWindowEventCount({ countRes: { count: 21042, error: null }, aggregateTotal: 21000, sampledEvents: 500, label }),
      21042,
    );
  });

  it("keeps the sampled floor when a successful count read fewer rows", () => {
    assert.equal(
      resolveWindowEventCount({ countRes: { count: 3, error: null }, aggregateTotal: 0, sampledEvents: 5, label }),
      5,
    );
  });

  it("throws other count errors with the label", () => {
    assert.throws(
      () =>
        resolveWindowEventCount({
          countRes: { count: null, error: { code: "42501", message: "permission denied" } },
          aggregateTotal: 0,
          sampledEvents: 0,
          label,
        }),
      /public_events trends count failed: permission denied/,
    );
  });
});
