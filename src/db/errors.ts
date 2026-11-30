import { DrizzleQueryError } from 'drizzle-orm';

/** Drizzle wraps driver errors; pg also emits connection and timeout errors without a code. */
export function databaseErrorCode(error: unknown): string | undefined {
  if (!error || typeof error !== 'object') return undefined;
  if (error instanceof Error) {
    if (error.message === 'Query read timeout') return 'QUERY_TIMEOUT';
    if (error.message === 'Connection terminated unexpectedly')
      return 'CONNECTION_LOST';
    if (
      error.message === 'timeout exceeded when trying to connect' ||
      error.message === 'Connection terminated due to connection timeout'
    )
      return 'CONNECTION_TIMEOUT';
  }
  if ('code' in error && typeof error.code === 'string') return error.code;
  return 'cause' in error ? databaseErrorCode(error.cause) : undefined;
}

/** Query error messages contain SQL and bound values, including raw reports. */
export function failureMessage(error: unknown): string {
  if (error instanceof DrizzleQueryError) {
    const code = databaseErrorCode(error);
    return `Database operation failed${code ? ` (${code})` : ''}`;
  }
  return error instanceof Error ? error.message : 'Unknown failure';
}
