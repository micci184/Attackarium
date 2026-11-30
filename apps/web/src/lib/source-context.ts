// Public source-context aggregates (#113 Phase A5).
//
// Rows come from public_source_context: distinct sources by country, ASN, and
// network type over the last 1, 7, or 30 complete UTC days. Keys shared by
// fewer than 3 distinct sources are already merged into "other" by the view.
// Every row is re-validated here, so a malformed row is dropped instead of
// being rendered.

import { z } from "zod";
import type { TrendPeriod } from "./types.ts";

export const SOURCE_CONTEXT_MIN_SOURCES = 3;
export const SOURCE_CONTEXT_LIST_LIMIT = 10;
export const DBIP_ATTRIBUTION_URL = "https://db-ip.com";

export type SourceContextWindowDays = 1 | 7 | 30;
export type SourceDimension = "country" | "asn" | "network_type";
export type NetworkTypeKey = "cloud" | "hosting" | "unclassified";

export interface SourceContextEntry {
  key: string;
  /** AS organization for ASN rows (DB-IP label); null otherwise. */
  asOrg: string | null;
  eventCount: number;
  uniqueSourceCount: number;
}

export interface SourceContextDimension {
  /** Named keys with at least SOURCE_CONTEXT_MIN_SOURCES sources, most sources first. */
  entries: SourceContextEntry[];
  /** Keys below the threshold, merged by the view. */
  other: SourceContextEntry | null;
  /** Events without a label (no database on the sensor, or no match). */
  unknown: SourceContextEntry | null;
  /** Sum of distinct sources across every row (labels are per source, so this is the total). */
  totalSources: number;
}

export interface SourceContext {
  windowDays: SourceContextWindowDays;
  /** Inclusive first UTC day (YYYY-MM-DD), or null when there are no rows. */
  windowStart: string | null;
  /** Exclusive end UTC day (YYYY-MM-DD), or null when there are no rows. */
  windowEnd: string | null;
  countries: SourceContextDimension;
  asns: SourceContextDimension;
  networkTypes: SourceContextDimension;
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const COUNTRY_RE = /^[A-Z]{2}$/;
const ASN_RE = /^AS\d{1,10}$/;
const NETWORK_TYPES: ReadonlySet<string> = new Set(["cloud", "hosting", "unclassified"]);
// Same rule as ingest and the column check: no control characters, at most 128.
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;

export const SourceContextRowSchema = z.object({
  window_days: z.coerce.number().int(),
  window_start: z.string().regex(DATE_RE),
  window_end: z.string().regex(DATE_RE),
  dimension: z.enum(["country", "asn", "network_type"]),
  dimension_key: z.string().min(1).max(16),
  as_org: z.string().nullable(),
  event_count: z.coerce.number().int().nonnegative(),
  unique_source_count: z.coerce.number().int().nonnegative(),
});

export type SourceContextRow = z.infer<typeof SourceContextRowSchema>;

export function windowDaysForPeriod(period: TrendPeriod): SourceContextWindowDays {
  if (period === "24h") return 1;
  if (period === "7d") return 7;
  return 30;
}

function isValidKey(dimension: SourceDimension, key: string): boolean {
  if (key === "other" || key === "unknown") return true;
  if (dimension === "country") return COUNTRY_RE.test(key);
  if (dimension === "asn") return ASN_RE.test(key);
  return NETWORK_TYPES.has(key);
}

function safeAsOrg(dimension: SourceDimension, key: string, value: string | null): string | null {
  if (dimension !== "asn" || key === "other" || key === "unknown" || value === null) return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128 || CONTROL_RE.test(trimmed)) return null;
  return trimmed;
}

function emptyDimension(): SourceContextDimension {
  return { entries: [], other: null, unknown: null, totalSources: 0 };
}

export function emptySourceContext(windowDays: SourceContextWindowDays): SourceContext {
  return {
    windowDays,
    windowStart: null,
    windowEnd: null,
    countries: emptyDimension(),
    asns: emptyDimension(),
    networkTypes: emptyDimension(),
  };
}

/**
 * Build the per-window view model from raw view rows. Rows for other windows,
 * invalid keys, and named keys below the threshold (defense in depth) are
 * ignored.
 */
export function buildSourceContext(
  rawRows: unknown[],
  windowDays: SourceContextWindowDays,
): SourceContext {
  const result = emptySourceContext(windowDays);
  const byDimension: Record<SourceDimension, SourceContextDimension> = {
    country: result.countries,
    asn: result.asns,
    network_type: result.networkTypes,
  };

  for (const raw of rawRows) {
    const parsed = SourceContextRowSchema.safeParse(raw);
    if (!parsed.success) continue;
    const row = parsed.data;
    if (row.window_days !== windowDays) continue;
    if (!isValidKey(row.dimension, row.dimension_key)) continue;

    const entry: SourceContextEntry = {
      key: row.dimension_key,
      asOrg: safeAsOrg(row.dimension, row.dimension_key, row.as_org),
      eventCount: row.event_count,
      uniqueSourceCount: row.unique_source_count,
    };
    const target = byDimension[row.dimension];

    if (row.dimension_key === "other") {
      target.other = entry;
    } else {
      if (entry.uniqueSourceCount < SOURCE_CONTEXT_MIN_SOURCES) continue;
      if (row.dimension_key === "unknown") {
        target.unknown = entry;
      } else {
        target.entries.push(entry);
      }
    }
    target.totalSources += entry.uniqueSourceCount;
    result.windowStart ??= row.window_start;
    result.windowEnd ??= row.window_end;
  }

  for (const dimension of Object.values(byDimension)) {
    dimension.entries = dimension.entries
      .toSorted(
        (a, b) =>
          b.uniqueSourceCount - a.uniqueSourceCount ||
          b.eventCount - a.eventCount ||
          a.key.localeCompare(b.key),
      )
      .slice(0, SOURCE_CONTEXT_LIST_LIMIT);
  }

  return result;
}

/** Country rows for the world map (named countries only). */
export function sourceContextMapTotals(
  context: SourceContext,
): Array<{ country: string; count: number }> {
  return context.countries.entries.map((entry) => ({
    country: entry.key,
    count: entry.uniqueSourceCount,
  }));
}

export function hasSourceContext(context: SourceContext): boolean {
  return (
    context.countries.entries.length > 0 ||
    context.asns.entries.length > 0 ||
    context.networkTypes.entries.length > 0
  );
}

let regionNames: Intl.DisplayNames | null | undefined;

/** English country name for an ISO 3166-1 alpha-2 code, or the code itself. */
export function countryName(code: string): string {
  if (regionNames === undefined) {
    try {
      regionNames = new Intl.DisplayNames(["en"], { type: "region" });
    } catch {
      regionNames = null;
    }
  }
  if (!regionNames || !COUNTRY_RE.test(code)) return code;
  try {
    return regionNames.of(code) ?? code;
  } catch {
    return code;
  }
}

export const NETWORK_TYPE_LABELS: Record<NetworkTypeKey, string> = {
  cloud: "Large public cloud",
  hosting: "VPS / hosting provider",
  unclassified: "Other networks (not classified)",
};

export function networkTypeLabel(key: string): string {
  return NETWORK_TYPES.has(key) ? NETWORK_TYPE_LABELS[key as NetworkTypeKey] : key;
}

/** "the last complete UTC day (2026-11-29)" / "the last 7 complete UTC days (…–…)". */
export function sourceContextWindowLabel(context: SourceContext): string {
  const span =
    context.windowDays === 1 ? "Last complete UTC day" : `Last ${context.windowDays} complete UTC days`;
  if (!context.windowStart || !context.windowEnd) return span;
  const lastDay = new Date(Date.parse(`${context.windowEnd}T00:00:00Z`) - 86_400_000)
    .toISOString()
    .slice(0, 10);
  return context.windowStart === lastDay
    ? `${span} (${lastDay})`
    : `${span} (${context.windowStart} – ${lastDay})`;
}
