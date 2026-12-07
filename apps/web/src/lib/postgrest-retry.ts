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
