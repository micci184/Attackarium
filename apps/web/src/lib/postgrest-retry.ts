// Retry for reads that hit the anon statement timeout (PostgREST).

type PostgrestLikeResult = { error: { code?: string; message: string } | null };

/** PostgreSQL statement_timeout (SQLSTATE 57014), which PostgREST returns as-is. */
export function isStatementTimeout(error: { code?: string; message: string } | null): boolean {
  return error !== null && (error.code === "57014" || /statement timeout/i.test(error.message));
}

/**
 * Runs a read once more when the first attempt hit the anon statement timeout.
 * A cold cache or a concurrent maintenance run can push an otherwise fast read
 * past the limit; any other error is returned unchanged.
 */
export async function retryOnStatementTimeout<T extends PostgrestLikeResult>(
  run: () => PromiseLike<T>,
): Promise<T> {
  const first = await run();
  return isStatementTimeout(first.error) ? await run() : first;
}

type PostgrestRowsResult = PostgrestLikeResult & { data: unknown[] | null };

const HOUR_MS = 60 * 60 * 1000;

/** Hour-aligned lower bounds tried before the full period, newest first. */
export const NEWEST_FIRST_WINDOW_HOURS = [6, 48, 168] as const;

/**
 * Newest-first read through a security-barrier view (public_events), which
 * always sorts every row that matches its lower bound: the outer ORDER BY
 * cannot use the hour index inside the view. Tries short, hour-aligned windows
 * ending now before the full period, and stops at the first one that returns
 * `needed` rows. Published times are whole hours, so every row outside a
 * window is older than every row inside it and the result equals a read of
 * the full period.
 *
 * `run(since)` must build the same filtered, newest-first, limited read with
 * `observed_at >= since` (or no lower bound for `null`). Counts must come from
 * a separate full-period read: each attempt only sees its window.
 */
export async function readNewestFirst<T extends PostgrestRowsResult>(options: {
  run: (sinceIso: string | null) => PromiseLike<T>;
  /** Start of the full period, or null for no lower bound. */
  floorMs: number | null;
  nowMs: number;
  /** Rows the full read would return when enough rows exist. */
  needed: number;
  windowHours?: readonly number[];
}): Promise<T> {
  const { run, floorMs, nowMs, needed } = options;
  const currentHourMs = Math.floor(nowMs / HOUR_MS) * HOUR_MS;
  for (const hours of options.windowHours ?? NEWEST_FIRST_WINDOW_HOURS) {
    const startMs = currentHourMs - hours * HOUR_MS;
    if (floorMs !== null && startMs <= floorMs) break;
    const sinceIso = new Date(startMs).toISOString();
    const res = await retryOnStatementTimeout(() => run(sinceIso));
    if (res.error || (res.data?.length ?? 0) >= needed) return res;
  }
  const floorIso = floorMs === null ? null : new Date(floorMs).toISOString();
  return retryOnStatementTimeout(() => run(floorIso));
}

type PostgrestCountResult = PostgrestLikeResult & { count: number | null };

/**
 * Events in a trends window. Exact counts over public_events scan every row in
 * the window and can pass the anon statement timeout on a slow database, so:
 * - without a count read (7d/30d), the aggregate total is the count;
 * - a count read that timed out (even after its retry) falls back to the
 *   aggregate total instead of failing the page;
 * - any other count error is thrown.
 * The result never drops below the number of sampled events already read.
 */
export function resolveWindowEventCount(options: {
  countRes: PostgrestCountResult | null;
  aggregateTotal: number;
  sampledEvents: number;
  label: string;
}): number {
  const { countRes, aggregateTotal, sampledEvents, label } = options;
  if (countRes === null || isStatementTimeout(countRes.error)) {
    return Math.max(aggregateTotal, sampledEvents);
  }
  if (countRes.error) throw new Error(`${label} failed: ${countRes.error.message}`);
  return Math.max(countRes.count ?? sampledEvents, sampledEvents);
}
