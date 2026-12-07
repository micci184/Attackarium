import { unstable_cache } from "next/cache";

import {
  getEventDetail,
  getOverviewData,
  getPaginatedEvents,
  getSensorsData,
  getTrendsData,
} from "./observatory.ts";

/**
 * Seconds a public page's data is reused across requests. Public events are
 * published by the hour and the rollups run every 15 minutes, so a five-minute
 * reuse changes nothing a viewer can see for long while removing repeated
 * reads of the same windows. A stale entry is served while it refreshes in
 * the background; a failed read is never cached.
 */
export const PUBLIC_DATA_REVALIDATE_SECONDS = 300;

const options = { revalidate: PUBLIC_DATA_REVALIDATE_SECONDS, tags: ["public-observations"] };

// The results are plain JSON (strings, numbers, arrays, objects), which the
// cache stores and returns unchanged. Arguments are part of each cache key.
export const getCachedOverviewData = unstable_cache(getOverviewData, ["public-overview-v1"], options);
export const getCachedTrendsData = unstable_cache(getTrendsData, ["public-trends-v1"], options);
export const getCachedPaginatedEvents = unstable_cache(getPaginatedEvents, ["public-events-v1"], options);
export const getCachedEventDetail = unstable_cache(getEventDetail, ["public-event-detail-v1"], options);
export const getCachedSensorsData = unstable_cache(getSensorsData, ["public-sensors-v1"], options);
