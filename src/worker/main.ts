import { setTimeout as delay } from 'node:timers/promises';
import pino from 'pino';
import type { PoolClient } from 'pg';
import { loadConfig } from '../config.js';
import { connectDatabase } from '../db/client.js';
import { pruneScanHistory, recoverInterruptedScans } from '../db/scans.js';
import { runCycle } from './cycle.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const { db, pool } = connectDatabase(
  config.databaseUrl,
  config.databaseQueryTimeoutMs,
);
const controller = new AbortController();
const stopForDatabaseError = (error: Error & { code?: string }) => {
  if (controller.signal.aborted) return;
  logger.error({ code: error.code }, 'Worker database connection failed');
  process.exitCode = 1;
  controller.abort();
};
pool.on('error', stopForDatabaseError);
for (const signal of ['SIGINT', 'SIGTERM'])
  process.once(signal, () => controller.abort());

// A dedicated session owns the lock until shutdown. A second worker exits safely.
let lock: PoolClient | undefined;
try {
  lock = await pool.connect();
  lock.on('error', stopForDatabaseError);
  controller.signal.throwIfAborted();
  const result = await lock.query<{ locked: boolean }>(
    'SELECT pg_try_advisory_lock(762013) AS locked',
  );
  if (!result.rows[0]?.locked)
    throw new Error('Another worker already owns the scanner lock');
  await recoverInterruptedScans(db);
  await pruneScanHistory(db, config.scanHistoryLimit);
  do {
    const cycle = await runCycle(db, config, logger, controller.signal);
    if (cycle.succeeded + cycle.failed > 0)
      await pruneScanHistory(db, config.scanHistoryLimit);
    if (process.argv.includes('--once')) {
      if (cycle.failed > 0) process.exitCode = 1;
      break;
    }
    await delay(1000, undefined, { signal: controller.signal });
  } while (!controller.signal.aborted);
} catch (error) {
  if (!controller.signal.aborted) {
    logger.error(
      {
        message:
          error instanceof Error ? error.message : 'Unknown worker failure',
      },
      'Worker stopped',
    );
    process.exitCode = 1;
  }
} finally {
  // Closing the dedicated session releases its advisory lock, even after errors.
  lock?.release(true);
  await pool.end();
}
