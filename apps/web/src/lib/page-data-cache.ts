// Page-data reuse across requests, with two guarantees the plain Next.js
// data cache does not give on its own:
//
// 1. A result built from a failed optional read (a non-fatal fallback such as
//    "source context unavailable") is returned to the page but never stored,
//    so the next request retries it.
// 2. A stored result is reused for at most `maxStaleMs`. Next.js keeps a stale
//    entry when a background refresh fails (including the case above), so
//    without a bound the core numbers could stay frozen while an optional
//    read keeps failing. Past the bound the page reads live data instead.

/** The subset of `unstable_cache` this module needs (injectable for tests). */
export type CacheFn = <A extends unknown[], R>(
  read: (...args: A) => Promise<R>,
  keyParts: string[],
) => (...args: A) => Promise<R>;

interface Entry<T> {
  data: T;
  storedAt: number;
}

class DegradedPageData<T> extends Error {
  readonly data: T;

  constructor(data: T) {
    super("page data built from a failed optional read");
    this.data = data;
  }
}

export function createPageDataReader<A extends unknown[], T>(options: {
  read: (...args: A) => Promise<T>;
  key: string;
  cache: CacheFn;
  maxStaleMs: number;
  /** True when `data` contains a non-fatal fallback from a failed read. */
  isDegraded?: (data: T) => boolean;
  now?: () => number;
}): (...args: A) => Promise<T> {
  const { read, key, cache, maxStaleMs, isDegraded } = options;
  const now = options.now ?? Date.now;

  const cached = cache(async (...args: A): Promise<Entry<T>> => {
    const data = await read(...args);
    // Throwing keeps the result out of the cache; the reader below returns it.
    if (isDegraded?.(data)) throw new DegradedPageData(data);
    return { data, storedAt: now() };
  }, [key]);

  return async (...args: A): Promise<T> => {
    let entry: Entry<T>;
    try {
      entry = await cached(...args);
    } catch (error) {
      if (error instanceof DegradedPageData) return error.data as T;
      throw error;
    }
    if (now() - entry.storedAt > maxStaleMs) return read(...args);
    return entry.data;
  };
}
