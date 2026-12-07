import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isStatementTimeout, retryOnStatementTimeout } from "./postgrest-retry.ts";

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
