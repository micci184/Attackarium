import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import {
  isStatementTimeout,
  readNewestFirst,
  resolveWindowEventCount,
  retryOnStatementTimeout,
} from "./postgrest-retry.ts";
import {
  MOCK_CVE_MATCHES,
  MOCK_DAILY_STATS,
  MOCK_DETECTIONS,
  MOCK_EVENTS,
  MOCK_REFERENCE_NOW_MS,
  MOCK_SENSORS,
  MOCK_SENSOR_STATUS_EVENTS,
  MOCK_SOURCE_CONTEXT_ROWS,
  MOCK_VULNERABILITIES,
} from "./mock-data.ts";
import {
  annotateSeriesCoverage,
  annotateSeriesPreHistory,
  buildDailySeries,
  buildHourlySeries,
  buildUtcHourlySeries,
  collectPages,
  eventsFilterHref,
  countEventsInWindow,
  dailyWindowStartDate,
  earliestTimestamp,
  eventMatchesExplorerFilters,
  eventsToDailyRows,
  filterCoverageGapsInWindow,
  isCoverageGapStatus,
  latestTimestamp,
  parseEventCategory,
  parseEventPeriod,
  periodDayCount,
  periodLengthMs,
  selectNoteworthyObservations,
  sumTrendBuckets,
  rankPublicHttpPaths,
  topHttpPaths,
  topPatterns,
  topPatternsFromCounts,
  utcDateString,
  utcHourBucketStart,
} from "./dashboard-metrics.ts";
import { matchStrengthRank, parseCveId } from "./format.ts";
import {
  buildSourceContext,
  emptySourceContext,
  type SourceContext,
  type SourceContextWindowDays,
  windowDaysForPeriod,
} from "./source-context.ts";
import {
  AttackCategorySchema,
  type EnrichedEventCveMatch,
  type EventDetailData,
  type HttpPathTotal,
  type OverviewData,
  type OverviewSensor,
  type PaginatedEventsResult,
  type PatternCveContext,
  type Protocol,
  ProtocolSchema,
  PublicDailyStatSchema,
  type PublicDetection,
  PublicDetectionSchema,
  type PublicEventCveMatch,
  PublicEventCveMatchSchema,
  PublicEventSchema,
  type PublicSensor,
  PublicSensorSchema,
  type PublicSensorStatusEvent,
  PublicSensorStatusEventSchema,
  type PublicVulnerability,
  PublicVulnerabilitySchema,
  type SensorHealthStatus,
  type SensorsPageData,
  type TrendPeriod,
  type TrendsData,
} from "./types.ts";

export const HEARTBEAT_STALE_THRESHOLD_MS = 15 * 60 * 1000;
export function evaluateSensorHealth(
  sensor: Pick<PublicSensor, "is_active" | "last_heartbeat_at"> & { heartbeat_stale?: boolean | null },
  nowMs: number,
  staleThresholdMs: number = HEARTBEAT_STALE_THRESHOLD_MS,
): SensorHealthStatus {
  if (!sensor.is_active) {
    return "inactive";
  }
  // Prefer the view's flag: it uses the unrounded heartbeat (#88).
  if (typeof sensor.heartbeat_stale === "boolean") {
    return sensor.heartbeat_stale ? "stale" : "healthy";
  }
  if (!sensor.last_heartbeat_at) {
    return "stale";
  }
  const hbMs = Date.parse(sensor.last_heartbeat_at);
  if (Number.isNaN(hbMs) || nowMs - hbMs > staleThresholdMs) {
    return "stale";
  }
  return "healthy";
}

const SAMPLE_EVENT_LIMIT = 1000;
const CVE_MATCH_WINDOW_LIMIT = 500;
const VULNERABILITY_CONTEXT_LIMIT = 100;

/**
 * Combines event-level candidate CVE matches with detection provenance and
 * cached vulnerability metadata. Drops any match whose backing detection is
 * missing so ungrounded CVEs are never displayed.
 */
export function enrichEventCveMatches(
  matches: readonly PublicEventCveMatch[],
  detections: readonly PublicDetection[],
  vulnerabilities: readonly PublicVulnerability[],
): EnrichedEventCveMatch[] {
  const detectionIds = new Set(detections.map((d) => d.id));
  const vulnById = new Map(vulnerabilities.map((v) => [v.cve_id, v]));

  return matches
    .filter(
      (match) =>
        detectionIds.has(match.detection_id) &&
        match.rule_id.length > 0 &&
        match.rule_version.length > 0,
    )
    .map((match) => {
      const vuln = vulnById.get(match.cve_id);
      return {
        ...match,
        description: vuln?.description ?? null,
        vendor: vuln?.vendor ?? null,
        product: vuln?.product ?? null,
        published_at: vuln?.published_at ?? null,
        cvss_score: vuln?.cvss_score ?? null,
        cvss_vector: vuln?.cvss_vector ?? null,
        kev_added_at: vuln?.kev_added_at ?? null,
        kev_updated_at: vuln?.kev_updated_at ?? null,
        source_updated_at: vuln?.source_updated_at ?? null,
      };
    })
    .toSorted((a, b) => b.confidence - a.confidence || a.cve_id.localeCompare(b.cve_id));
}

/**
 * Summarizes evidence-backed candidate CVEs observed in a time window for
 * inline display on Observed Patterns. Vulnerabilities without an observed
 * match in `matches` are intentionally excluded.
 */
export function buildPatternCveContext(
  matches: readonly PublicEventCveMatch[],
  vulnerabilities: readonly PublicVulnerability[],
  limit = 8,
): PatternCveContext[] {
  const vulnById = new Map(vulnerabilities.map((v) => [v.cve_id, v]));
  const grouped = new Map<
    string,
    {
      eventIds: Set<string>;
      best: PublicEventCveMatch;
      lastObservedAt: string;
    }
  >();

  for (const match of matches) {
    if (!match.rule_id || !match.rule_version) continue;
    // Time series follow the observation, never the matcher's write time.
    const observedAt = match.observed_at ?? match.created_at;
    const existing = grouped.get(match.cve_id);
    if (!existing) {
      grouped.set(match.cve_id, {
        eventIds: new Set([match.event_id]),
        best: match,
        lastObservedAt: observedAt,
      });
      continue;
    }
    existing.eventIds.add(match.event_id);
    if (observedAt > existing.lastObservedAt) {
      existing.lastObservedAt = observedAt;
    }
    const strengthDelta =
      matchStrengthRank(match.match_strength) - matchStrengthRank(existing.best.match_strength);
    if (
      strengthDelta > 0 ||
      (strengthDelta === 0 && match.confidence > existing.best.confidence) ||
      (strengthDelta === 0 &&
        match.confidence === existing.best.confidence &&
        (match.observed_at ?? match.created_at) > (existing.best.observed_at ?? existing.best.created_at))
    ) {
      existing.best = match;
    }
  }

  return Array.from(grouped.entries())
    .map(([cveId, entry]) => {
      const vuln = vulnById.get(cveId);
      return {
        cveId,
        ruleId: entry.best.rule_id,
        ruleVersion: entry.best.rule_version,
        matchStrength: entry.best.match_strength ?? null,
        indicator: entry.best.indicator ?? null,
        matchedLocation: entry.best.matched_location ?? null,
        maxConfidence: entry.best.confidence,
        matchedEventCount: entry.eventIds.size,
        lastObservedAt: entry.lastObservedAt,
        kevPresent: vuln?.kev_present ?? entry.best.kev_present,
        kevAddedAt: vuln?.kev_added_at ?? null,
        kevUpdatedAt: vuln?.kev_updated_at ?? null,
        epssScore: vuln?.epss_score ?? entry.best.epss_score,
        epssPercentile: vuln?.epss_percentile ?? entry.best.epss_percentile,
        epssDate: vuln?.epss_date ?? entry.best.epss_date,
        cvssScore: vuln?.cvss_score ?? null,
        vendor: vuln?.vendor ?? null,
        product: vuln?.product ?? null,
        description: vuln?.description ?? null,
        reason: entry.best.reason,
        eventsHref: `/events?cve=${encodeURIComponent(cveId)}`,
      };
    })
    .toSorted(
      (a, b) =>
        b.matchedEventCount - a.matchedEventCount ||
        matchStrengthRank(b.matchStrength) - matchStrengthRank(a.matchStrength) ||
        b.maxConfidence - a.maxConfidence ||
        a.cveId.localeCompare(b.cveId),
    )
    .slice(0, limit);
}

function protocolShare(
  rows: Iterable<{ protocol: Protocol; eventCount: number }>,
): Array<{ protocol: Protocol; count: number; sharePct: number }> {
  const counts = new Map<Protocol, number>();
  let total = 0;
  for (const row of rows) {
    counts.set(row.protocol, (counts.get(row.protocol) ?? 0) + row.eventCount);
    total += row.eventCount;
  }
  return Array.from(counts, ([protocol, count]) => ({
    protocol,
    count,
    sharePct: total === 0 ? 0 : Math.round((count / total) * 1000) / 10,
  })).toSorted((a, b) => b.count - a.count || a.protocol.localeCompare(b.protocol));
}
const HOUR_MS = 60 * 60 * 1000;

/**
 * The newest hour public_events can expose at request time (exclusive): the
 * view publishes events before the start of the previous UTC hour, judged by
 * the database clock of each statement. Split reads (a page and its count)
 * pass this one bound so both see the same hours even when a read runs after
 * an hour boundary.
 */
function publicationCutoffIso(nowMs: number): string {
  return new Date(utcHourBucketStart(nowMs) - HOUR_MS).toISOString();
}

// Exact counts on public_events are GET reads with limit(1), not HEAD: a HEAD
// response has no body, so a statement timeout arrives without its SQLSTATE
// and retryOnStatementTimeout() could not recognize it.

/** The filter methods the event explorer applies to a PostgREST read. */
type EventCountQuery = ReturnType<
  ReturnType<NonNullable<ReturnType<typeof getPublicSupabaseClient>>["from"]>["select"]
>;
type EventFilterBuilder<Q> = {
  eq(column: string, value: string): Q;
  is(column: string, value: null): Q;
  gte(column: string, value: string): Q;
  lt(column: string, value: string): Q;
};

const HourAggregateSchema = z.object({
  bucket_start: z.string(),
  protocol: ProtocolSchema,
  attack_category: AttackCategorySchema,
  event_count: z.coerce.number().int().nonnegative(),
  updated_at: z.string(),
});

function mockModeRequested(): boolean {
  return process.env.USE_MOCK === "true";
}

function assertMockAllowed(): void {
  if (!mockModeRequested()) return;
  if (process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production") {
    throw new Error(
      "USE_MOCK is set in production. Refusing to show synthetic observations.",
    );
  }
}

export function getPublicSupabaseClient(): SupabaseClient | null {
  assertMockAllowed();
  if (mockModeRequested()) return null;
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (!url || !anonKey) {
    throw new Error(
      "Supabase public configuration is missing. Synthetic observations are shown only when USE_MOCK=true in development or tests.",
    );
  }
  return createClient(url, anonKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

async function fetchAllRows<T>(
  fetchPage: (from: number, to: number) => PromiseLike<{ data: T[] | null; error: { message: string } | null }>,
  label: string,
): Promise<{ rows: T[]; complete: boolean }> {
  const collected = await collectPages(async (from, to) => {
    const { data, error } = await fetchPage(from, to);
    if (error) throw new Error(`${label} query failed: ${error.message}`);
    return data ?? [];
  });
  return collected;
}

/**
 * First observed UTC hour, without an oldest-first scan of every retained
 * event: the first day comes from the daily rollup (which counts every event),
 * then the earliest retained event inside that day, truncated to its UTC hour.
 * The first hourly aggregate (classified events only) narrows that event read
 * further. Falls back to the start of the day when its events are gone. Null
 * when nothing was observed.
 */
async function fetchFirstObservedHour(client: SupabaseClient): Promise<string | null> {
  const dayRes = await client
    .from("public_daily_stats")
    .select("date_utc")
    .order("date_utc", { ascending: true })
    .limit(1);
  if (dayRes.error) throw new Error(`public_daily_stats earliest query failed: ${dayRes.error.message}`);
  const firstDay = z
    .array(z.object({ date_utc: z.string().regex(/^\d{4}-\d{2}-\d{2}$/) }))
    .parse(dayRes.data ?? [])[0];
  if (!firstDay) return null;

  const dayStart = `${firstDay.date_utc}T00:00:00.000Z`;
  const dayStartMs = Date.parse(dayStart);
  const nextDay = new Date(dayStartMs + 24 * HOUR_MS).toISOString();
  const hourRes = await client
    .from("public_event_aggregates")
    .select("bucket_start")
    .eq("granularity", "hour")
    .gte("bucket_start", dayStart)
    .lt("bucket_start", nextDay)
    .order("bucket_start", { ascending: true })
    .limit(1);
  if (hourRes.error) throw new Error(`public_event_aggregates earliest query failed: ${hourRes.error.message}`);
  const firstClassified = z.array(z.object({ bucket_start: z.string() })).parse(hourRes.data ?? [])[0];
  // An unclassified event can come before the first classified hour.
  const eventsUntil = firstClassified
    ? new Date(Date.parse(firstClassified.bucket_start) + HOUR_MS).toISOString()
    : nextDay;

  const eventRes = await retryOnStatementTimeout(() =>
    client
      .from("public_events")
      .select("observed_at")
      .gte("observed_at", dayStart)
      .lt("observed_at", eventsUntil)
      .order("observed_at", { ascending: true })
      .limit(1),
  );
  if (eventRes.error) throw new Error(`public_events earliest query failed: ${eventRes.error.message}`);
  const firstEvent = z.array(z.object({ observed_at: z.string() })).parse(eventRes.data ?? [])[0];
  const firstEventMs = firstEvent ? Date.parse(firstEvent.observed_at) : Number.NaN;
  if (!Number.isNaN(firstEventMs)) return new Date(utcHourBucketStart(firstEventMs)).toISOString();
  return firstClassified ? new Date(utcHourBucketStart(Date.parse(firstClassified.bucket_start))).toISOString() : dayStart;
}

function summarize24hRows(rows: Array<{ protocol: Protocol }>): {
  protocolBreakdown: Array<{ protocol: Protocol; count: number; sharePct: number }>;
} {
  const protocolCounts = new Map<Protocol, number>();

  for (const row of rows) {
    protocolCounts.set(row.protocol, (protocolCounts.get(row.protocol) ?? 0) + 1);
  }

  const total = rows.length || 1;
  const protocolBreakdown = Array.from(protocolCounts.entries())
    .map(([protocol, count]) => ({
      protocol,
      count,
      sharePct: Math.round((count / total) * 1000) / 10,
    }))
    .toSorted((a, b) => b.count - a.count);

  return { protocolBreakdown };
}

const SOURCE_CONTEXT_COLUMNS =
  "window_days, window_start, window_end, dimension, dimension_key, as_org, event_count, unique_source_count";
/** Named ASNs fetched per window; the panel shows the top 10. */
const SOURCE_CONTEXT_ASN_LIMIT = 100;

/**
 * Thresholded source country / ASN / network type for one complete-day window
 * (public_source_context). Countries (at most ~250 keys) and network types
 * (a fixed set) are read in full, so ASN rows can never push a country off the
 * map; ASNs are read as a ranked top list plus their "other" / "unknown" /
 * "total" rows. A failed read (for example before the view is deployed) is
 * reported as "unavailable", not as an empty window, and never fails the page.
 */
export async function fetchSourceContext(
  client: SupabaseClient,
  windowDays: SourceContextWindowDays,
): Promise<SourceContext> {
  const view = () =>
    client.from("public_source_context").select(SOURCE_CONTEXT_COLUMNS).eq("window_days", windowDays);
  try {
    const [fixedRes, asnTopRes, asnBucketRes] = await Promise.all([
      view().in("dimension", ["country", "network_type"]).limit(1000),
      view()
        .eq("dimension", "asn")
        .not("dimension_key", "in", "(other,unknown,total)")
        .order("unique_source_count", { ascending: false })
        .order("event_count", { ascending: false })
        .order("dimension_key", { ascending: true })
        .limit(SOURCE_CONTEXT_ASN_LIMIT),
      view().eq("dimension", "asn").in("dimension_key", ["other", "unknown", "total"]),
    ]);
    if (fixedRes.error || asnTopRes.error || asnBucketRes.error) {
      return emptySourceContext(windowDays, "unavailable");
    }
    return buildSourceContext(
      [...(fixedRes.data ?? []), ...(asnTopRes.data ?? []), ...(asnBucketRes.data ?? [])],
      windowDays,
    );
  } catch {
    return emptySourceContext(windowDays, "unavailable");
  }
}

export async function getOverviewData(): Promise<OverviewData> {
  const client = getPublicSupabaseClient();

  if (!client) {
    const recentEvents = MOCK_EVENTS.slice(0, 12);
    const summary = summarize24hRows(MOCK_EVENTS);
    const sensors: OverviewSensor[] = MOCK_SENSORS.map((sensor) => ({
      ...sensor,
      healthStatus: evaluateSensorHealth(sensor, MOCK_REFERENCE_NOW_MS),
    }));
    const windowStart = MOCK_REFERENCE_NOW_MS - 24 * 60 * 60 * 1000;
    const priorStart = windowStart - 24 * 60 * 60 * 1000;
    const coverageGapIn24h =
      filterCoverageGapsInWindow(
        MOCK_SENSOR_STATUS_EVENTS,
        windowStart,
        MOCK_REFERENCE_NOW_MS,
        MOCK_REFERENCE_NOW_MS,
      ).length > 0;
    const coverageGapInPrior24h =
      filterCoverageGapsInWindow(
        MOCK_SENSOR_STATUS_EVENTS,
        priorStart,
        windowStart,
        MOCK_REFERENCE_NOW_MS,
      ).length > 0;
    const activeOutages = MOCK_SENSOR_STATUS_EVENTS.filter(
      (event) => isCoverageGapStatus(event.status) && event.ended_at === null,
    );
    const mockHistoryStartedAt = earliestTimestamp([
      ...MOCK_EVENTS.map((event) => event.observed_at),
      ...MOCK_DAILY_STATS.map((row) => `${row.date_utc}T00:00:00.000Z`),
    ]);
    const mockHasPriorBaseline =
      mockHistoryStartedAt !== null && Date.parse(mockHistoryStartedAt) <= priorStart;
    return {
      sourceMode: "mock",
      totalEvents24h: MOCK_EVENTS.length,
      priorEvents24h: countEventsInWindow(
        MOCK_EVENTS.map((event) => event.observed_at),
        priorStart,
        windowStart,
      ),
      historyStartedAt: mockHistoryStartedAt,
      hasPriorWindowBaseline: mockHasPriorBaseline,
      coverageGapIn24h,
      coverageGapInPrior24h,
      activeOutages,
      sampled24hCount: MOCK_EVENTS.length,
      is24hBreakdownSampled: false,
      aggregateComplete: true,
      rollupPendingEvents24h: 0,
      hourlySeries: annotateSeriesPreHistory(
        annotateSeriesCoverage(
          buildHourlySeries(
            MOCK_EVENTS.map((event) => event.observed_at),
            MOCK_REFERENCE_NOW_MS,
          ),
          MOCK_SENSOR_STATUS_EVENTS,
          MOCK_REFERENCE_NOW_MS,
        ),
        mockHistoryStartedAt,
      ),
      noteworthy: selectNoteworthyObservations({
        current: MOCK_EVENTS.flatMap((event) =>
          event.attack_category
            ? [{ protocol: event.protocol, attack_category: event.attack_category, eventCount: 1 }]
            : [],
        ),
        prior: [],
        comparisonReliable: true,
        hasPriorWindowBaseline: mockHasPriorBaseline,
      }),
      activeSensorCount: sensors.filter((s) => s.is_active).length,
      healthySensorCount: sensors.filter((s) => s.healthStatus === "healthy").length,
      sensors,
      protocolBreakdown: summary.protocolBreakdown,
      sourceContext1d: buildSourceContext(MOCK_SOURCE_CONTEXT_ROWS, 1),
      patterns24h: topPatterns(MOCK_EVENTS).map((pattern) => ({
        ...pattern,
        eventsHref: eventsFilterHref(pattern.protocol, pattern.key.split(":")[1]),
      })),
      patternCveContext24h: buildPatternCveContext(
        MOCK_CVE_MATCHES.filter(
          (match) => Date.parse(match.observed_at ?? match.created_at) >= windowStart,
        ),
        MOCK_VULNERABILITIES,
      ),
      httpPaths24h: topHttpPaths(MOCK_EVENTS),
      dataUpdatedAt: latestTimestamp(MOCK_EVENTS.map((event) => event.received_at)),
      recentEvents,
    };
  }

  const nowMs = Date.now();
  const currentHourMs = utcHourBucketStart(nowMs);
  const window24hStartMs = currentHourMs - 23 * HOUR_MS;
  const window48hStartMs = window24hStartMs - 24 * HOUR_MS;
  const since24h = new Date(window24hStartMs).toISOString();
  const since48h = new Date(window48hStartMs).toISOString();
  const untilHour = new Date(currentHourMs).toISOString();
  const sampleCutoff = publicationCutoffIso(nowMs);

  const [
    sensorsRes,
    recentRes,
    statusRes,
    firstSeenRes,
    sampleRes,
    sampleCountRes,
    aggregatePage,
    cveMatchesRes,
    vulnsRes,
    firstObservedHour,
    sourceContext1d,
  ] = await Promise.all([
    client.from("public_sensors").select("*").order("created_at", { ascending: true }),
    readNewestFirst({
      run: (since) =>
        client
          .from("public_events")
          .select("*")
          .gte("observed_at", since ?? since48h)
          .order("observed_at", { ascending: false })
          .limit(12),
      floorMs: window48hStartMs,
      nowMs,
      needed: 12,
    }),
    client
      .from("public_sensor_status_events")
      .select("id, sensor_id, status, started_at, ended_at")
      .or(`ended_at.is.null,ended_at.gte.${since48h}`)
      .order("started_at", { ascending: false })
      .limit(100),
    client
      .from("public_observed_patterns")
      .select("pattern_type, pattern_key, protocol, first_seen_at, total_count")
      .gte("first_seen_at", since24h)
      .order("total_count", { ascending: false })
      .limit(20),
    readNewestFirst({
      run: (since) =>
        client
          .from("public_events")
          .select("protocol, http_method, http_path_redacted, received_at")
          .gte("observed_at", since ?? since24h)
          .lt("observed_at", sampleCutoff)
          .order("observed_at", { ascending: false })
          .limit(SAMPLE_EVENT_LIMIT),
      floorMs: window24hStartMs,
      nowMs,
      needed: SAMPLE_EVENT_LIMIT,
    }),
    retryOnStatementTimeout(() =>
      client
        .from("public_events")
        .select("id", { count: "exact" })
        .gte("observed_at", since24h)
        .lt("observed_at", sampleCutoff)
        .limit(1),
    ),
    fetchAllRows(
      (from, to) =>
        client
          .from("public_event_aggregates")
          .select("bucket_start, protocol, attack_category, event_count, updated_at")
          .eq("granularity", "hour")
          .gte("bucket_start", since48h)
          .lte("bucket_start", untilHour)
          .order("bucket_start", { ascending: true })
          .order("sensor_id", { ascending: true })
          .order("protocol", { ascending: true })
          .order("attack_category", { ascending: true })
          .range(from, to),
      "public_event_aggregates",
    ),
    client
      .from("public_event_cve_matches")
      .select("*")
      .gte("observed_at", since24h)
      .order("observed_at", { ascending: false })
      .limit(CVE_MATCH_WINDOW_LIMIT),
    client
      .from("public_vulnerabilities")
      .select("*")
      .order("matched_event_count", { ascending: false })
      .limit(VULNERABILITY_CONTEXT_LIMIT),
    fetchFirstObservedHour(client),
    fetchSourceContext(client, 1),
  ]);

  if (sensorsRes.error) throw new Error(`public_sensors query failed: ${sensorsRes.error.message}`);
  if (recentRes.error) throw new Error(`public_events recent query failed: ${recentRes.error.message}`);
  if (statusRes.error) throw new Error(`public_sensor_status_events query failed: ${statusRes.error.message}`);
  if (sampleRes.error) throw new Error(`public_events sample query failed: ${sampleRes.error.message}`);
  if (firstSeenRes.error) throw new Error(`public_observed_patterns query failed: ${firstSeenRes.error.message}`);
  if (cveMatchesRes.error) throw new Error(`public_event_cve_matches query failed: ${cveMatchesRes.error.message}`);
  if (vulnsRes.error) throw new Error(`public_vulnerabilities query failed: ${vulnsRes.error.message}`);

  const parsedSensors = z.array(PublicSensorSchema).parse(sensorsRes.data ?? []);
  const statusEvents = z.array(PublicSensorStatusEventSchema).parse(statusRes.data ?? []);
  const sensors: OverviewSensor[] = parsedSensors.map((sensor) => ({
    ...sensor,
    healthStatus: evaluateSensorHealth(sensor, nowMs),
  }));
  const recentEvents = z.array(PublicEventSchema).parse(recentRes.data ?? []);
  const sampleRows = z
    .array(
      z.object({
        protocol: ProtocolSchema,
        http_method: z.string().nullable(),
        http_path_redacted: z.string().nullable(),
        received_at: z.string(),
      }),
    )
    .parse(sampleRes.data ?? []);
  const firstSeen = z
    .array(
      z.object({
        pattern_type: z.string(),
        pattern_key: z.string(),
        protocol: ProtocolSchema,
        first_seen_at: z.string(),
        total_count: z.coerce.number().int().nonnegative(),
      }),
    )
    .parse(firstSeenRes.data ?? []);
  const hourRows = z.array(HourAggregateSchema).parse(aggregatePage.rows);
  const currentRows = hourRows.filter((row) => Date.parse(row.bucket_start) >= window24hStartMs);
  const priorRows = hourRows.filter((row) => Date.parse(row.bucket_start) < window24hStartMs);
  const currentSeries = buildUtcHourlySeries(
    currentRows.map((row) => ({ bucketStart: row.bucket_start, eventCount: row.event_count })),
    nowMs,
  );

  const coverageGapIn24h =
    filterCoverageGapsInWindow(statusEvents, window24hStartMs, currentHourMs + HOUR_MS, nowMs).length > 0;
  const coverageGapInPrior24h =
    filterCoverageGapsInWindow(statusEvents, window48hStartMs, window24hStartMs, nowMs).length > 0;
  const activeOutages = statusEvents.filter(
    (event) => isCoverageGapStatus(event.status) && event.ended_at === null,
  );

  const totalEvents24h = sumTrendBuckets(currentSeries);
  // A timed-out exact count falls back to the hour rollup total (no pending
  // events reported) instead of failing the page; other errors still throw.
  const sampleCount = resolveWindowEventCount({
    countRes: sampleCountRes,
    aggregateTotal: totalEvents24h,
    sampledEvents: sampleRows.length,
    label: "public_events sample count",
  });
  const rollupPendingEvents24h = Math.max(0, sampleCount - totalEvents24h);
  const comparisonReliable =
    aggregatePage.complete && !coverageGapIn24h && !coverageGapInPrior24h;
  const patternRows = currentRows.map((row) => ({
    protocol: row.protocol,
    attack_category: row.attack_category,
    eventCount: row.event_count,
  }));
  const priorPatternRows = priorRows.map((row) => ({
    protocol: row.protocol,
    attack_category: row.attack_category,
    eventCount: row.event_count,
  }));

  const historyStartedAt = earliestTimestamp([
    firstObservedHour,
    ...hourRows.map((row) => row.bucket_start),
  ]);
  const hasPriorWindowBaseline =
    historyStartedAt !== null && Date.parse(historyStartedAt) <= window48hStartMs;

  return {
    sourceMode: "supabase",
    totalEvents24h,
    priorEvents24h: priorRows.reduce((sum, row) => sum + row.event_count, 0),
    historyStartedAt,
    hasPriorWindowBaseline,
    coverageGapIn24h,
    coverageGapInPrior24h,
    activeOutages,
    sampled24hCount: sampleRows.length,
    is24hBreakdownSampled: sampleCount > sampleRows.length,
    aggregateComplete: aggregatePage.complete,
    rollupPendingEvents24h,
    hourlySeries: annotateSeriesPreHistory(
      annotateSeriesCoverage(currentSeries, statusEvents, nowMs),
      historyStartedAt,
    ),
    noteworthy: selectNoteworthyObservations({
      current: patternRows,
      prior: priorPatternRows,
      firstSeen: firstSeen.map((row) => ({
        patternType: row.pattern_type,
        patternKey: row.pattern_key,
        protocol: row.protocol,
        totalCount: row.total_count,
      })),
      comparisonReliable,
      hasPriorWindowBaseline,
    }),
    activeSensorCount: sensors.filter((s) => s.is_active).length,
    healthySensorCount: sensors.filter((s) => s.healthStatus === "healthy").length,
    sensors,
    protocolBreakdown: protocolShare(
      currentRows.map((row) => ({ protocol: row.protocol, eventCount: row.event_count })),
    ),
    sourceContext1d,
    patterns24h: topPatternsFromCounts(patternRows).map((pattern) => ({
      ...pattern,
      eventsHref: eventsFilterHref(pattern.protocol, pattern.key.split(":")[1]),
    })),
    patternCveContext24h: buildPatternCveContext(
      z.array(PublicEventCveMatchSchema).parse(cveMatchesRes.data ?? []),
      z.array(PublicVulnerabilitySchema).parse(vulnsRes.data ?? []),
    ),
    httpPaths24h: await fetchTopHttpPaths(client, since24h),
    dataUpdatedAt: latestTimestamp([
      ...hourRows.map((row) => row.updated_at),
      ...sampleRows.map((row) => row.received_at),
    ]),
    recentEvents,
  };
}

/**
 * Top public HTTP paths seen since `sinceIso` (#88 L5), ranked by distinct
 * sources. On a read error the list is empty: never fall back to event counts.
 */
/**
 * Fallback lists returned when an optional read failed. Callers render them
 * as empty, but the page-data cache must not keep them (cached-observatory.ts).
 */
export const failedOptionalReads = new WeakSet<object>();

function failedOptionalRead<T extends object>(fallback: T): T {
  failedOptionalReads.add(fallback);
  return fallback;
}

async function fetchTopHttpPaths(
  client: NonNullable<ReturnType<typeof getPublicSupabaseClient>>,
  sinceIso: string,
): Promise<HttpPathTotal[]> {
  const { data, error } = await client
    .from("public_observed_patterns")
    .select("pattern_key, total_count, unique_source_count")
    .eq("pattern_type", "http_path")
    .gte("last_seen_at", sinceIso)
    .order("unique_source_count", { ascending: false })
    .order("total_count", { ascending: false })
    .limit(50);
  if (error || !Array.isArray(data)) return failedOptionalRead([]);
  const rows = z
    .array(
      z.object({
        pattern_key: z.string(),
        total_count: z.coerce.number().int().nonnegative(),
        unique_source_count: z.coerce.number().int().nonnegative().nullable(),
      }),
    )
    .safeParse(data);
  return rows.success ? rankPublicHttpPaths(rows.data) : failedOptionalRead([]);
}

export async function getTrendsData(period: TrendPeriod = "7d"): Promise<TrendsData> {
  const client = getPublicSupabaseClient();
  const nowMs = client ? Date.now() : MOCK_REFERENCE_NOW_MS;
  const windowStartMs = nowMs - periodLengthMs(period);

  const days = periodDayCount(period);
  const sinceDate = dailyWindowStartDate(nowMs, days);
  const endDate = utcDateString(nowMs);
  const hourWindowStartMs = utcHourBucketStart(nowMs) - 23 * HOUR_MS;
  const hourWindowEndMs = utcHourBucketStart(nowMs);
  const seriesStartMs =
    period === "24h"
      ? client
        ? hourWindowStartMs
        : windowStartMs
      : Date.parse(`${sinceDate}T00:00:00.000Z`);

  let dailyStats = MOCK_DAILY_STATS;
  let recentEvents = MOCK_EVENTS;
  let statusEvents: PublicSensorStatusEvent[] = MOCK_SENSOR_STATUS_EVENTS;
  let registeredSensorCount = MOCK_SENSORS.length;
  let historyStartedAt = earliestTimestamp([
    ...MOCK_EVENTS.map((event) => event.observed_at),
    ...MOCK_DAILY_STATS.map((row) => `${row.date_utc}T00:00:00.000Z`),
  ]);
  let eventMatchCount = MOCK_EVENTS.length;
  let sourceMode: "mock" | "supabase" = "mock";
  let aggregateComplete = true;
  let hourAggregates: Array<z.infer<typeof HourAggregateSchema>> = [];
  let cveMatches: PublicEventCveMatch[] = MOCK_CVE_MATCHES.filter(
    (match) => {
      const observedMs = Date.parse(match.observed_at ?? match.created_at);
      return observedMs >= windowStartMs && observedMs <= nowMs;
    },
  );
  let vulnerabilities: PublicVulnerability[] = MOCK_VULNERABILITIES;

  if (client) {
    sourceMode = "supabase";
    const sinceIso = new Date(seriesStartMs).toISOString();
    const cutoffIso = publicationCutoffIso(nowMs);
    const statusSinceIso = new Date(seriesStartMs).toISOString();
    const hourStart = new Date(hourWindowStartMs).toISOString();
    const hourEnd = new Date(hourWindowEndMs).toISOString();
    const [
      statsPage,
      hourPage,
      eventsRes,
      eventsCountRes,
      sensorsRes,
      firstObservedHour,
      statusRes,
      cveMatchesRes,
      vulnsRes,
    ] = await Promise.all([
      period === "24h"
        ? Promise.resolve({ rows: [] as Array<z.infer<typeof PublicDailyStatSchema>>, complete: true })
        : fetchAllRows(
            (from, to) =>
              client
                .from("public_daily_stats")
                .select("date_utc, sensor_id, protocol, event_type, event_count, unique_source_count")
                .gte("date_utc", sinceDate)
                .lte("date_utc", endDate)
                .order("date_utc", { ascending: true })
                .order("sensor_id", { ascending: true })
                .order("protocol", { ascending: true })
                .order("event_type", { ascending: true })
                .range(from, to),
            "public_daily_stats",
          ),
      period === "24h"
        ? fetchAllRows(
            (from, to) =>
              client
                .from("public_event_aggregates")
                .select("bucket_start, protocol, attack_category, event_count, updated_at")
                .eq("granularity", "hour")
                .gte("bucket_start", hourStart)
                .lte("bucket_start", hourEnd)
                .order("bucket_start", { ascending: true })
                .order("sensor_id", { ascending: true })
                .order("protocol", { ascending: true })
                .order("attack_category", { ascending: true })
                .range(from, to),
            "public_event_aggregates",
          )
        : Promise.resolve({ rows: [] as Array<z.infer<typeof HourAggregateSchema>>, complete: true }),
      readNewestFirst({
        run: (since) =>
          client
            .from("public_events")
            .select("*")
            .gte("observed_at", since ?? sinceIso)
            .lt("observed_at", cutoffIso)
            .order("observed_at", { ascending: false })
            .limit(SAMPLE_EVENT_LIMIT),
        floorMs: seriesStartMs,
        nowMs,
        needed: SAMPLE_EVENT_LIMIT,
      }),
      // 7d/30d take the event total from daily_stats: an exact count over
      // public_events scans every row in the window and can pass the anon
      // statement timeout. 24h keeps the exact count to report rollup lag.
      period === "24h"
        ? retryOnStatementTimeout(() =>
            client
              .from("public_events")
              .select("id", { count: "exact" })
              .gte("observed_at", sinceIso)
              .lt("observed_at", cutoffIso)
              .limit(1),
          )
        : Promise.resolve(null),
      client.from("public_sensors").select("id", { count: "exact", head: true }),
      fetchFirstObservedHour(client),
      client
        .from("public_sensor_status_events")
        .select("id, sensor_id, status, started_at, ended_at")
        .or(`ended_at.is.null,ended_at.gte.${statusSinceIso}`)
        .order("started_at", { ascending: false })
        .limit(200),
      client
        .from("public_event_cve_matches")
        .select("*")
        .gte("observed_at", sinceIso)
        .order("observed_at", { ascending: false })
        .limit(CVE_MATCH_WINDOW_LIMIT),
      client
        .from("public_vulnerabilities")
        .select("*")
        .order("matched_event_count", { ascending: false })
        .limit(VULNERABILITY_CONTEXT_LIMIT),
    ]);

    if (eventsRes.error) throw new Error(`public_events trends query failed: ${eventsRes.error.message}`);
    if (sensorsRes.error) throw new Error(`public_sensors count failed: ${sensorsRes.error.message}`);
    if (statusRes.error) throw new Error(`public_sensor_status_events query failed: ${statusRes.error.message}`);
    if (cveMatchesRes.error) throw new Error(`public_event_cve_matches trends query failed: ${cveMatchesRes.error.message}`);
    if (vulnsRes.error) throw new Error(`public_vulnerabilities trends query failed: ${vulnsRes.error.message}`);

    dailyStats = z.array(PublicDailyStatSchema).parse(statsPage.rows);
    hourAggregates = z.array(HourAggregateSchema).parse(hourPage.rows);
    aggregateComplete = statsPage.complete && hourPage.complete;
    recentEvents = z.array(PublicEventSchema).parse(eventsRes.data ?? []);
    statusEvents = z.array(PublicSensorStatusEventSchema).parse(statusRes.data ?? []);
    cveMatches = z.array(PublicEventCveMatchSchema).parse(cveMatchesRes.data ?? []);
    vulnerabilities = z.array(PublicVulnerabilitySchema).parse(vulnsRes.data ?? []);
    registeredSensorCount = sensorsRes.count ?? 0;
    eventMatchCount = resolveWindowEventCount({
      countRes: eventsCountRes,
      aggregateTotal:
        period === "24h"
          ? hourAggregates.reduce((sum, row) => sum + row.event_count, 0)
          : dailyStats.reduce((sum, row) => sum + row.event_count, 0),
      sampledEvents: recentEvents.length,
      label: "public_events trends count",
    });
    historyStartedAt = earliestTimestamp([
      firstObservedHour,
      dailyStats[0] ? `${dailyStats[0].date_utc}T00:00:00.000Z` : null,
    ]);
  }

  const windowEvents =
    sourceMode === "mock"
      ? recentEvents.filter((event) => {
          const ms = Date.parse(event.observed_at);
          return ms >= windowStartMs && ms <= nowMs;
        })
      : recentEvents;
  const windowStats = dailyStats.filter((row) => row.date_utc >= sinceDate && row.date_utc <= endDate);
  const useAggregateSeries = sourceMode === "supabase";
  const series = useAggregateSeries
    ? period === "24h"
      ? buildUtcHourlySeries(
          hourAggregates.map((row) => ({ bucketStart: row.bucket_start, eventCount: row.event_count })),
          nowMs,
        )
      : buildDailySeries(
          windowStats.map((row) => ({ dateUtc: row.date_utc, eventCount: row.event_count })),
          nowMs,
          days,
        )
    : period === "24h"
      ? buildHourlySeries(
          windowEvents.map((event) => event.observed_at),
          nowMs,
        )
      : buildDailySeries(
          windowStats.length > 0
            ? windowStats.map((row) => ({ dateUtc: row.date_utc, eventCount: row.event_count }))
            : eventsToDailyRows(
                windowEvents.map((event) => event.observed_at),
                windowStartMs,
                nowMs,
              ),
          nowMs,
          days,
        );

  const protocolMap = new Map<Protocol, number>();
  if (useAggregateSeries && period === "24h") {
    for (const row of hourAggregates) {
      protocolMap.set(row.protocol, (protocolMap.get(row.protocol) ?? 0) + row.event_count);
    }
  } else if (useAggregateSeries || (period !== "24h" && windowStats.length > 0 && sourceMode === "mock")) {
    for (const row of windowStats) {
      protocolMap.set(row.protocol, (protocolMap.get(row.protocol) ?? 0) + row.event_count);
    }
  } else {
    for (const event of windowEvents) {
      protocolMap.set(event.protocol, (protocolMap.get(event.protocol) ?? 0) + 1);
    }
  }

  // unique_source_count is not additive across daily_stats buckets, so the series
  // sums event_count only.
  const portMap = new Map<string, { dstPort: number; protocol: Protocol; count: number }>();

  for (const ev of windowEvents) {
    const portKey = `${ev.protocol}:${ev.dst_port}`;
    const portEntry = portMap.get(portKey) ?? {
      dstPort: ev.dst_port,
      protocol: ev.protocol,
      count: 0,
    };
    portEntry.count += 1;
    portMap.set(portKey, portEntry);
  }

  const coverageGaps = filterCoverageGapsInWindow(statusEvents, seriesStartMs, nowMs, nowMs);
  const annotatedSeries = annotateSeriesPreHistory(
    annotateSeriesCoverage(series, coverageGaps, nowMs),
    historyStartedAt,
  );

  return {
    sourceMode,
    period,
    series: annotatedSeries,
    seriesSource: useAggregateSeries
      ? period === "24h"
        ? "event_aggregates"
        : "daily_stats"
      : period === "24h" || windowStats.length === 0
        ? "events"
        : "daily_stats",
    aggregateComplete,
    rollupPendingEvents:
      useAggregateSeries && period === "24h"
        ? Math.max(0, eventMatchCount - sumTrendBuckets(annotatedSeries))
        : 0,
    historyStartedAt,
    dataUpdatedAt: latestTimestamp([
      ...hourAggregates.map((row) => row.updated_at),
      ...windowEvents.map((event) => event.received_at),
    ]),
    registeredSensorCount,
    // A full sample page may omit rows even when the total (an aggregate
    // estimate for 7d/30d) lags behind it, so a capped read always counts.
    isEventSampled: eventMatchCount > windowEvents.length || recentEvents.length >= SAMPLE_EVENT_LIMIT,
    coverageGaps,
    protocolTotals: Array.from(protocolMap.entries())
      .map(([protocol, count]) => ({ protocol, count }))
      .toSorted((a, b) => b.count - a.count),
    portTotals: Array.from(portMap.values())
      .toSorted((a, b) => b.count - a.count)
      .slice(0, 10),
    sourceContext: client
      ? await fetchSourceContext(client, windowDaysForPeriod(period))
      : buildSourceContext(MOCK_SOURCE_CONTEXT_ROWS, windowDaysForPeriod(period)),
    patterns:
      useAggregateSeries && period === "24h"
        ? topPatternsFromCounts(
            hourAggregates.map((row) => ({
              protocol: row.protocol,
              attack_category: row.attack_category,
              eventCount: row.event_count,
            })),
          )
        : topPatterns(windowEvents),
    patternCveContext: buildPatternCveContext(cveMatches, vulnerabilities),
    httpPaths: client
      ? await fetchTopHttpPaths(client, new Date(seriesStartMs).toISOString())
      : topHttpPaths(windowEvents),
  };
}

export async function getPaginatedEvents(options: {
  page?: number;
  pageSize?: number;
  protocol?: string;
  period?: string;
  category?: string;
  /** Candidate CVE id; events are those with an evidence-backed candidate match. */
  cve?: string;
}): Promise<PaginatedEventsResult> {
  const pageSize = Math.min(Math.max(options.pageSize ?? 12, 1), 50);
  const requestedPage = Math.max(options.page ?? 1, 1);
  const parsedProtocol = ProtocolSchema.safeParse(options.protocol);
  const protocolFilter: Protocol | "all" = parsedProtocol.success ? parsedProtocol.data : "all";
  const periodFilter = parseEventPeriod(options.period);
  const categoryFilter = parseEventCategory(options.category);
  const cveFilter = parseCveId(options.cve);

  const client = getPublicSupabaseClient();
  const nowMs = client ? Date.now() : MOCK_REFERENCE_NOW_MS;

  if (!client) {
    const cveEventIds = cveFilter
      ? new Set(MOCK_CVE_MATCHES.filter((m) => m.cve_id === cveFilter).map((m) => m.event_id))
      : null;
    const filtered = MOCK_EVENTS.filter(
      (event) =>
        (protocolFilter === "all" || event.protocol === protocolFilter) &&
        (cveEventIds === null || cveEventIds.has(event.id)) &&
        eventMatchesExplorerFilters(event, periodFilter, categoryFilter, nowMs),
    );
    const totalCount = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    const page = Math.min(requestedPage, totalPages);
    const offset = (page - 1) * pageSize;

    return {
      sourceMode: "mock",
      items: filtered.slice(offset, offset + pageSize),
      page,
      pageSize,
      totalCount,
      totalPages,
      protocolFilter,
      periodFilter,
      categoryFilter,
      cveFilter,
    };
  }

  const offset = (requestedPage - 1) * pageSize;
  // public_cve_events = public_events + cve_id (one row per event and CVE),
  // so every existing filter and the pagination work unchanged.
  const table = cveFilter ? "public_cve_events" : "public_events";
  const periodFloorMs = periodFilter !== "all" ? nowMs - periodLengthMs(periodFilter) : null;
  const cutoffIso = publicationCutoffIso(nowMs);
  const applyFilters = <Q extends EventFilterBuilder<Q>>(query: Q, since: string | null): Q => {
    let q = query;
    if (protocolFilter !== "all") q = q.eq("protocol", protocolFilter);
    if (since !== null) q = q.gte("observed_at", since);
    q = q.lt("observed_at", cutoffIso);
    if (categoryFilter === "unclassified") q = q.is("attack_category", null);
    else if (categoryFilter !== "all") q = q.eq("attack_category", categoryFilter);
    if (cveFilter) q = q.eq("cve_id", cveFilter);
    return q;
  };

  const periodFloorIso = periodFloorMs === null ? null : new Date(periodFloorMs).toISOString();
  const countQuery = applyFilters<EventCountQuery>(
    client.from(table).select("id", { count: "exact" }),
    periodFloorIso,
  ).limit(1);
  const [pageRes, countRes] = await Promise.all([
    readNewestFirst({
      run: (since) =>
        applyFilters(
          client
            .from(table)
            .select("*")
            .order("observed_at", { ascending: false })
            // Public times are hour-precision (#88), so many rows tie: a unique
            // secondary key keeps offset pagination stable across pages.
            .order("id", { ascending: false })
            .range(offset, offset + pageSize - 1),
          since,
        ),
      floorMs: periodFloorMs,
      nowMs,
      // A full page means the window held every row up to this page.
      needed: pageSize,
    }),
    retryOnStatementTimeout(() => countQuery),
  ]);
  if (pageRes.error) throw new Error(`public_events paginated query failed: ${pageRes.error.message}`);
  // The exact count scans every matching row and can pass the anon statement
  // timeout on a slow database. The page rows are still valid, so show them
  // with an unknown total instead of failing the page.
  if (countRes.error && !isStatementTimeout(countRes.error)) {
    throw new Error(`public_events paginated count failed: ${countRes.error.message}`);
  }
  const items = z.array(PublicEventSchema).parse(pageRes.data ?? []);
  // Rows on this page prove at least offset + rows matches; an empty
  // (out-of-range) page proves nothing, so keep the exact count.
  const totalCount = countRes.error
    ? null
    : items.length > 0
      ? Math.max(countRes.count ?? 0, offset + items.length)
      : (countRes.count ?? 0);
  const totalPages = totalCount === null ? null : Math.max(1, Math.ceil(totalCount / pageSize));

  return {
    sourceMode: "supabase",
    items,
    page: totalPages === null ? requestedPage : Math.min(requestedPage, totalPages),
    pageSize,
    totalCount,
    totalPages,
    protocolFilter,
    periodFilter,
    categoryFilter,
    cveFilter,
  };
}

const UUID_CHECK = z.uuid();

export async function getEventDetail(id: string): Promise<EventDetailData> {
  const client = getPublicSupabaseClient();

  if (!UUID_CHECK.safeParse(id).success) {
    return {
      sourceMode: client ? "supabase" : "mock",
      event: null,
      detections: [],
      cveMatches: [],
    };
  }

  if (!client) {
    const event = MOCK_EVENTS.find((e) => e.id === id) ?? null;
    if (!event) {
      return { sourceMode: "mock", event: null, detections: [], cveMatches: [] };
    }
    const detections = MOCK_DETECTIONS.filter((d) => d.event_id === id);
    const rawMatches = MOCK_CVE_MATCHES.filter((m) => m.event_id === id);
    return {
      sourceMode: "mock",
      event,
      detections,
      cveMatches: enrichEventCveMatches(rawMatches, detections, MOCK_VULNERABILITIES),
    };
  }

  const [eventRes, detectionsRes, matchesRes] = await Promise.all([
    client.from("public_events").select("*").eq("id", id).maybeSingle(),
    client.from("public_detections").select("*").eq("event_id", id),
    client.from("public_event_cve_matches").select("*").eq("event_id", id),
  ]);

  if (eventRes.error) throw new Error(`public_events detail failed: ${eventRes.error.message}`);
  if (detectionsRes.error) throw new Error(`public_detections query failed: ${detectionsRes.error.message}`);
  if (matchesRes.error) throw new Error(`public_event_cve_matches query failed: ${matchesRes.error.message}`);

  if (!eventRes.data) {
    return { sourceMode: "supabase", event: null, detections: [], cveMatches: [] };
  }

  const detections = z.array(PublicDetectionSchema).parse(detectionsRes.data ?? []);
  const rawMatches = z.array(PublicEventCveMatchSchema).parse(matchesRes.data ?? []);
  const matchedCveIds = Array.from(new Set(rawMatches.map((m) => m.cve_id)));
  let vulnerabilities: PublicVulnerability[] = [];

  if (matchedCveIds.length > 0) {
    const vulnsRes = await client
      .from("public_vulnerabilities")
      .select("*")
      .in("cve_id", matchedCveIds);
    if (vulnsRes.error) {
      throw new Error(`public_vulnerabilities detail failed: ${vulnsRes.error.message}`);
    }
    vulnerabilities = z.array(PublicVulnerabilitySchema).parse(vulnsRes.data ?? []);
  }

  return {
    sourceMode: "supabase",
    event: PublicEventSchema.parse(eventRes.data),
    detections,
    cveMatches: enrichEventCveMatches(rawMatches, detections, vulnerabilities),
  };
}

export async function getSensorsData(): Promise<SensorsPageData> {
  const client = getPublicSupabaseClient();
  const nowMs = client ? Date.now() : MOCK_REFERENCE_NOW_MS;

  if (!client) {
    const sensors: OverviewSensor[] = MOCK_SENSORS.map((sensor) => ({
      ...sensor,
      healthStatus: evaluateSensorHealth(sensor, nowMs),
    }));
    const activeOutages = MOCK_SENSOR_STATUS_EVENTS.filter(
      (event) => isCoverageGapStatus(event.status) && event.ended_at === null,
    );
    const hasAnyGap = MOCK_SENSOR_STATUS_EVENTS.some((event) => isCoverageGapStatus(event.status));
    return {
      sourceMode: "mock",
      evaluatedAt: new Date(nowMs).toISOString(),
      sensors,
      statusEvents: MOCK_SENSOR_STATUS_EVENTS,
      activeOutages,
      hasAnyGap,
    };
  }

  const since30d = new Date(nowMs - 30 * 24 * 60 * 60 * 1000).toISOString();
  const [sensorsRes, statusRes] = await Promise.all([
    client.from("public_sensors").select("*").order("created_at", { ascending: true }),
    client
      .from("public_sensor_status_events")
      .select("id, sensor_id, status, started_at, ended_at")
      .or(`ended_at.is.null,ended_at.gte.${since30d}`)
      .order("started_at", { ascending: false })
      .limit(100),
  ]);

  if (sensorsRes.error) throw new Error(`public_sensors query failed: ${sensorsRes.error.message}`);
  if (statusRes.error) throw new Error(`public_sensor_status_events query failed: ${statusRes.error.message}`);

  const parsedSensors = z.array(PublicSensorSchema).parse(sensorsRes.data ?? []);
  const sensors: OverviewSensor[] = parsedSensors.map((sensor) => ({
    ...sensor,
    healthStatus: evaluateSensorHealth(sensor, nowMs),
  }));
  const statusEvents = z.array(PublicSensorStatusEventSchema).parse(statusRes.data ?? []);
  const activeOutages = statusEvents.filter(
    (event) => isCoverageGapStatus(event.status) && event.ended_at === null,
  );
  const hasAnyGap = statusEvents.some((event) => isCoverageGapStatus(event.status));

  return {
    sourceMode: "supabase",
    evaluatedAt: new Date(nowMs).toISOString(),
    sensors,
    statusEvents,
    activeOutages,
    hasAnyGap,
  };
}
