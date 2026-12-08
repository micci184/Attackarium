import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createPageDataReader, type CacheFn } from "./page-data-cache.ts";

/**
 * Minimal stand-in for Next.js `unstable_cache`: a miss runs the read and
 * stores a fulfilled result (a rejection is not stored); a stale hit returns
 * the stored value and refreshes in the background, keeping the old entry
 * when that refresh rejects. Values are JSON round-tripped like the real cache.
 */
function fakeNextCache(clock: { ms: number }, revalidateMs: number) {
  const store = new Map<string, { value: string; at: number }>();
  const pending: Promise<unknown>[] = [];
  const cache: CacheFn = (read, keyParts) => async (...args) => {
    const key = `${keyParts.join("/")}:${JSON.stringify(args)}`;
    const hit = store.get(key);
    if (!hit) {
      const value = await read(...args);
      store.set(key, { value: JSON.stringify(value), at: clock.ms });
      return value;
    }
    if (clock.ms - hit.at > revalidateMs) {
      pending.push(
        read(...args).then(
          (value) => store.set(key, { value: JSON.stringify(value), at: clock.ms }),
          () => undefined,
        ),
      );
    }
    return JSON.parse(hit.value);
  };
  return { cache, store, settle: () => Promise.all(pending.splice(0)) };
}

type Page = { total: number; panel: string[] | "unavailable" };

function setup() {
  const clock = { ms: 0 };
  const next = fakeNextCache(clock, 300_000);
  const state = { total: 1, panelFails: false, coreFails: false, reads: 0 };
  const read = async (period: string): Promise<Page> => {
    state.reads += 1;
    if (state.coreFails) throw new Error(`core read failed for ${period}`);
    return { total: state.total, panel: state.panelFails ? "unavailable" : [] };
  };
  const reader = createPageDataReader({
    read,
    key: "page-v1",
    cache: next.cache,
    maxStaleMs: 600_000,
    isDegraded: (page) => page.panel === "unavailable",
    now: () => clock.ms,
  });
  return { clock, next, state, reader };
}

describe("createPageDataReader", () => {
  it("reuses a healthy result, and keeps a successful empty list cacheable", async () => {
    const { state, reader, next } = setup();
    assert.deepEqual(await reader("7d"), { total: 1, panel: [] });
    state.total = 2;
    assert.deepEqual(await reader("7d"), { total: 1, panel: [] });
    assert.equal(state.reads, 1);
    assert.equal(next.store.size, 1);
  });

  it("cold cache: returns a degraded result without storing it, then retries", async () => {
    const { state, reader, next } = setup();
    state.panelFails = true;
    assert.deepEqual(await reader("7d"), { total: 1, panel: "unavailable" });
    assert.equal(next.store.size, 0);

    state.panelFails = false;
    state.total = 5;
    assert.deepEqual(await reader("7d"), { total: 5, panel: [] });
    assert.equal(state.reads, 2);
    assert.equal(next.store.size, 1);
  });

  it("warm cache: core numbers keep updating while an optional read keeps failing", async () => {
    const { clock, state, reader, next } = setup();
    await reader("7d"); // stored: total 1
    state.panelFails = true;
    state.total = 7;

    clock.ms = 400_000; // stale: background refresh is degraded and not stored
    assert.equal((await reader("7d")).total, 1);
    await next.settle();

    clock.ms = 700_000; // past the bound: live data, core is current
    assert.deepEqual(await reader("7d"), { total: 7, panel: "unavailable" });
  });

  it("propagates a failed required read and does not store it", async () => {
    const { state, reader, next } = setup();
    state.coreFails = true;
    await assert.rejects(reader("7d"), /core read failed/);
    assert.equal(next.store.size, 0);
  });

  it("recovers: once the optional read works again the fresh result is stored", async () => {
    const { clock, state, reader, next } = setup();
    state.panelFails = true;
    await reader("7d");
    state.panelFails = false;
    state.total = 3;
    clock.ms = 10_000;
    assert.deepEqual(await reader("7d"), { total: 3, panel: [] });
    state.total = 4;
    assert.deepEqual(await reader("7d"), { total: 3, panel: [] });
    assert.equal(next.store.size, 1);
  });

  it("keys entries by arguments", async () => {
    const { reader, next } = setup();
    await reader("7d");
    await reader("30d");
    assert.equal(next.store.size, 2);
  });
});
