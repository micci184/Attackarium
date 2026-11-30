import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildSourceContextPayload,
  SOURCE_CONTEXT_ATTRIBUTION,
} from "./mcp-tools.ts";
import { buildSourceContext, emptySourceContext } from "./source-context.ts";

function row(
  dimension: string,
  key: string,
  sources: number,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    window_days: 7,
    window_start: "2026-11-23",
    window_end: "2026-11-30",
    dimension,
    dimension_key: key,
    as_org: null,
    event_count: sources * 10,
    unique_source_count: sources,
    ...extra,
  };
}

describe("buildSourceContextPayload", () => {
  it("names only keys with at least 3 sources and keeps other / unlabeled separate", () => {
    const ctx = buildSourceContext(
      [
        row("country", "US", 5),
        row("country", "JP", 2), // below k: must never be named
        row("country", "other", 4),
        row("country", "unknown", 3),
        row("country", "total", 12),
        row("asn", "AS64496", 3, { as_org: "Example Net" }),
        row("asn", "total", 12),
        row("network_type", "hosting", 6),
        row("network_type", "total", 12),
      ],
      7,
    );
    const payload = buildSourceContextPayload(ctx);
    assert.equal(payload.status, "ok");
    assert.equal(payload.minDistinctSources, 3);
    assert.deepEqual(payload.window, {
      days: 7,
      startDate: "2026-11-23",
      endDateExclusive: "2026-11-30",
      label: "Last 7 complete UTC days (2026-11-23 – 2026-11-29)",
    });
    assert.deepEqual(payload.countries?.top, [
      { code: "US", name: "United States", distinctSources: 5, eventCount: 50, sharePercent: 41.7 },
    ]);
    assert.equal(payload.countries?.totalDistinctSources, 12);
    assert.deepEqual(payload.countries?.other, { distinctSources: 4, eventCount: 40, sharePercent: 33.3 });
    assert.equal(payload.countries?.unlabeled?.distinctSources, 3);
    assert.deepEqual(payload.asns?.top[0], {
      asn: "AS64496",
      organization: "Example Net",
      distinctSources: 3,
      eventCount: 30,
      sharePercent: 25,
    });
    assert.equal(payload.networkTypes?.top[0]?.label, "VPS / hosting provider");
    assert.deepEqual(payload.attribution, SOURCE_CONTEXT_ATTRIBUTION);
    assert.ok(!JSON.stringify(payload).includes('"JP"'));
  });

  it("limits the named list but reports how many named values exist", () => {
    const rows = Array.from({ length: 8 }, (_, i) =>
      row("country", `A${String.fromCharCode(65 + i)}`, 3 + i),
    );
    const payload = buildSourceContextPayload(buildSourceContext(rows, 7), 5);
    assert.equal(payload.countries?.top.length, 5);
    assert.equal(payload.countries?.namedValueCount, 8);
    assert.equal(payload.countries?.top[0]?.distinctSources, 10);
  });

  it("reports a failed read as unavailable, not as zero sources", () => {
    const payload = buildSourceContextPayload(emptySourceContext(1, "unavailable"));
    assert.equal(payload.status, "unavailable");
    assert.equal(payload.countries, null);
    assert.equal(payload.asns, null);
    assert.equal(payload.networkTypes, null);
  });

  it("returns empty lists for a window where nothing reached k", () => {
    const payload = buildSourceContextPayload(
      buildSourceContext([row("country", "unknown", 147, { window_days: 1 }), row("country", "total", 147, { window_days: 1 })], 1),
    );
    assert.equal(payload.status, "ok");
    assert.deepEqual(payload.countries?.top, []);
    assert.equal(payload.countries?.unlabeled?.sharePercent, 100);
    assert.equal(payload.countries?.other, null);
  });
});
