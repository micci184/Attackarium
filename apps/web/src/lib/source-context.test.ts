import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildSourceContext,
  countryName,
  emptySourceContext,
  hasMappableCountries,
  hasSourceContext,
  networkTypeLabel,
  sourceContextMapTotals,
  sourceContextWindowLabel,
  topEntries,
  windowDaysForPeriod,
} from "./source-context.ts";

function row(
  dimension: string,
  key: string,
  sources: number,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    window_days: 7,
    window_start: "2026-11-22",
    window_end: "2026-11-29",
    dimension,
    dimension_key: key,
    as_org: null,
    event_count: sources * 10,
    unique_source_count: sources,
    ...extra,
  };
}

describe("buildSourceContext", () => {
  it("ranks by distinct sources and separates other and unknown", () => {
    const ctx = buildSourceContext(
      [
        row("country", "US", 5),
        row("country", "CN", 9),
        row("country", "other", 2),
        row("country", "unknown", 4),
        row("country", "total", 18),
        row("asn", "AS16509", 3, { as_org: "Amazon.com, Inc." }),
        row("network_type", "cloud", 3),
      ],
      7,
    );
    assert.deepEqual(
      ctx.countries.entries.map((e) => e.key),
      ["CN", "US"],
    );
    assert.equal(ctx.countries.other?.uniqueSourceCount, 2);
    assert.equal(ctx.countries.unknown?.uniqueSourceCount, 4);
    // The distinct total comes from the "total" row, not the sum of rows (20):
    // a source with two labels counts once.
    assert.equal(ctx.countries.totalSources, 18);
    assert.equal(ctx.status, "ok");
    assert.equal(ctx.asns.entries[0]?.asOrg, "Amazon.com, Inc.");
    assert.equal(ctx.windowStart, "2026-11-22");
    assert.equal(ctx.windowEnd, "2026-11-29");
    assert.ok(hasSourceContext(ctx));
    assert.deepEqual(sourceContextMapTotals(ctx), [
      { country: "CN", count: 9 },
      { country: "US", count: 5 },
    ]);
  });

  it("ignores other windows, malformed keys, and named keys below k", () => {
    const ctx = buildSourceContext(
      [
        row("country", "US", 5, { window_days: 30 }),
        row("country", "us", 5),
        row("country", "<script>", 5),
        row("asn", "16509", 5),
        row("network_type", "residential", 5),
        row("country", "JP", 2),
        row("asn", "AS1", 4, { event_count: -1 }),
        { nonsense: true },
      ],
      7,
    );
    assert.equal(ctx.countries.entries.length, 0);
    assert.equal(ctx.asns.entries.length, 0);
    assert.equal(ctx.networkTypes.entries.length, 0);
    assert.equal(hasSourceContext(ctx), false);
    assert.equal(ctx.windowStart, null);
  });

  it("drops unsafe AS organization labels and labels on non-ASN rows", () => {
    const ctx = buildSourceContext(
      [
        row("asn", "AS1", 3, { as_org: "Evil\u0007Org" }),
        row("asn", "AS2", 3, { as_org: "x".repeat(129) }),
        row("asn", "AS3", 3, { as_org: "  Example Net  " }),
        row("country", "US", 3, { as_org: "Should not show" }),
      ],
      7,
    );
    const orgs = Object.fromEntries(ctx.asns.entries.map((e) => [e.key, e.asOrg]));
    assert.deepEqual(orgs, { AS1: null, AS2: null, AS3: "Example Net" });
    assert.equal(ctx.countries.entries[0]?.asOrg, null);
  });

  it("caps lists at 10 entries but keeps every country for the map", () => {
    const rows = Array.from({ length: 15 }, (_, i) => row("country", `A${String.fromCharCode(65 + i)}`, 3 + i));
    const ctx = buildSourceContext(rows, 7);
    assert.equal(ctx.countries.entries.length, 15);
    assert.equal(topEntries(ctx.countries).length, 10);
    assert.equal(topEntries(ctx.countries)[0]?.uniqueSourceCount, 17);
    assert.equal(sourceContextMapTotals(ctx).length, 15);
  });

  it("never reports shares above 100% without a total row", () => {
    const ctx = buildSourceContext([row("asn", "AS1", 5)], 7);
    assert.equal(ctx.asns.totalSources, 5);
  });

  it("treats bucket-only windows as data, but not as a map", () => {
    const ctx = buildSourceContext([row("country", "other", 2), row("country", "total", 2)], 7);
    assert.equal(hasSourceContext(ctx), true);
    assert.equal(hasMappableCountries(ctx), false);
    assert.equal(ctx.countries.other?.uniqueSourceCount, 2);
  });

  it("keeps a failed read distinct from an empty window", () => {
    assert.equal(emptySourceContext(7, "unavailable").status, "unavailable");
    assert.equal(buildSourceContext([], 7).status, "ok");
  });
});

describe("source context labels", () => {
  it("maps dashboard periods to windows", () => {
    assert.equal(windowDaysForPeriod("24h"), 1);
    assert.equal(windowDaysForPeriod("7d"), 7);
    assert.equal(windowDaysForPeriod("30d"), 30);
  });

  it("describes the window with inclusive days", () => {
    const week = buildSourceContext([row("country", "US", 3)], 7);
    assert.equal(sourceContextWindowLabel(week), "Last 7 complete UTC days (2026-11-22 – 2026-11-28)");
    const day = buildSourceContext(
      [row("country", "US", 3, { window_days: 1, window_start: "2026-11-28" })],
      1,
    );
    assert.equal(sourceContextWindowLabel(day), "Last complete UTC day (2026-11-28)");
    assert.equal(sourceContextWindowLabel(buildSourceContext([], 30)), "Last 30 complete UTC days");
  });

  it("names countries and network types", () => {
    assert.equal(countryName("JP"), "Japan");
    assert.equal(countryName("zz!"), "zz!");
    assert.equal(networkTypeLabel("hosting"), "VPS / hosting provider");
    assert.equal(networkTypeLabel("unknown"), "unknown");
  });
});
