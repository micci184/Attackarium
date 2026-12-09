import { unstable_cache } from "next/cache";

import {
  failedOptionalReads,
  getEventDetail,
  getOverviewData,
  getPaginatedEvents,
  getSensorsData,
  getTrendsData,
} from "./observatory.ts";
import { createPageDataReader, type CacheFn } from "./page-data-cache.ts";
import type { OverviewData, TrendsData } from "./types.ts";

/**
 * Seconds a public page's data is reused across requests. Public events are
 * published by the hour, event counts refresh every 15 minutes, and the
 * publication-bound rollups once per hour, so a five-minute
 * reuse changes nothing a viewer can see for long while removing repeated
 * reads of the same windows. A stale entry is served while it refreshes in
 * the background; failed reads and failed optional panels are never stored.
 */
export const PUBLIC_DATA_REVALIDATE_SECONDS = 300;

/** Past this age a stored entry is not reused (see page-data-cache.ts). */
const MAX_STALE_MS = 2 * PUBLIC_DATA_REVALIDATE_SECONDS * 1000;

const nextCache: CacheFn = (read, keyParts) =>
  unstable_cache(read, keyParts, {
    revalidate: PUBLIC_DATA_REVALIDATE_SECONDS,
    tags: ["public-observations"],
  });

function reader<A extends unknown[], T>(
  read: (...args: A) => Promise<T>,
  key: string,
  isDegraded?: (data: T) => boolean,
) {
  return createPageDataReader({ read, key, cache: nextCache, maxStaleMs: MAX_STALE_MS, isDegraded });
}

// Results are plain JSON (strings, numbers, arrays, objects), which the cache
// stores and returns unchanged. Arguments are part of each cache key.
export const getCachedOverviewData = reader(
  getOverviewData,
  "public-overview-v1",
  (data: OverviewData) =>
    data.sourceContext1d.status === "unavailable" || failedOptionalReads.has(data.httpPaths24h),
);
export const getCachedTrendsData = reader(
  getTrendsData,
  "public-trends-v1",
  (data: TrendsData) =>
    data.sourceContext.status === "unavailable" || failedOptionalReads.has(data.httpPaths),
);
// An unknown total (count timed out) is shown but not stored, so the next
// request tries the exact count again.
export const getCachedPaginatedEvents = reader(
  getPaginatedEvents,
  "public-events-v1",
  (data) => data.totalCount === null,
);
export const getCachedEventDetail = reader(getEventDetail, "public-event-detail-v1");
export const getCachedSensorsData = reader(getSensorsData, "public-sensors-v1");
