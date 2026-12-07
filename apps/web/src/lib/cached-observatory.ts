import { unstable_cache } from "next/cache";

import {
  failedOptionalReads,
  getEventDetail,
  getOverviewData,
  getPaginatedEvents,
  getSensorsData,
  getTrendsData,
} from "./observatory.ts";
import type { OverviewData, TrendsData } from "./types.ts";

/**
 * Seconds a public page's data is reused across requests. Public events are
 * published by the hour and the rollups run every 15 minutes, so a five-minute
 * reuse changes nothing a viewer can see for long while removing repeated
 * reads of the same windows. A stale entry is served while it refreshes in
 * the background; a failed read is never cached.
 */
export const PUBLIC_DATA_REVALIDATE_SECONDS = 300;

const options = { revalidate: PUBLIC_DATA_REVALIDATE_SECONDS, tags: ["public-observations"] };

/**
 * A page result built with a non-fatal fallback (source context unavailable,
 * top paths empty after an error). Thrown inside the cache so it is not
 * stored, then returned to the caller so the page still renders.
 */
class DegradedPageData<T> extends Error {
  constructor(readonly data: T) {
    super("page data built from a failed optional read");
  }
}

function overviewDegraded(data: OverviewData): boolean {
  return data.sourceContext1d.status === "unavailable" || failedOptionalReads.has(data.httpPaths24h);
}

function trendsDegraded(data: TrendsData): boolean {
  return data.sourceContext.status === "unavailable" || failedOptionalReads.has(data.httpPaths);
}

async function unlessDegraded<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (error) {
    if (error instanceof DegradedPageData) return error.data as T;
    throw error;
  }
}

const cachedOverview = unstable_cache(
  async () => {
    const data = await getOverviewData();
    if (overviewDegraded(data)) throw new DegradedPageData(data);
    return data;
  },
  ["public-overview-v1"],
  options,
);

const cachedTrends = unstable_cache(
  async (...args: Parameters<typeof getTrendsData>) => {
    const data = await getTrendsData(...args);
    if (trendsDegraded(data)) throw new DegradedPageData(data);
    return data;
  },
  ["public-trends-v1"],
  options,
);

// The results are plain JSON (strings, numbers, arrays, objects), which the
// cache stores and returns unchanged. Arguments are part of each cache key.
export const getCachedOverviewData = (): Promise<OverviewData> => unlessDegraded(() => cachedOverview());
export const getCachedTrendsData = (...args: Parameters<typeof getTrendsData>): Promise<TrendsData> =>
  unlessDegraded(() => cachedTrends(...args));
export const getCachedPaginatedEvents = unstable_cache(getPaginatedEvents, ["public-events-v1"], options);
export const getCachedEventDetail = unstable_cache(getEventDetail, ["public-event-detail-v1"], options);
export const getCachedSensorsData = unstable_cache(getSensorsData, ["public-sensors-v1"], options);
