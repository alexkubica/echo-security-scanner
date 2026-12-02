import { drizzle } from 'drizzle-orm/node-postgres';
import pg from 'pg';
import * as schema from './schema.js';

export function connectDatabase(
  connectionString: string,
  queryTimeoutMs = 30_000,
) {
  const pool = new pg.Pool({
    connectionString,
    max: 5,
    connectionTimeoutMillis: 5000,
    statement_timeout: queryTimeoutMs,
    lock_timeout: Math.min(5000, queryTimeoutMs),
    // Let PostgreSQL cancel the statement before the client's fallback deadline.
    query_timeout: queryTimeoutMs + 5000,
  });
  const db = drizzle(pool, { schema });
  return { db, pool };
}

export type Database = ReturnType<typeof connectDatabase>['db'];
export type Transaction = Parameters<Parameters<Database['transaction']>[0]>[0];
export type DatabaseSession = Database | Transaction;
