import { setTimeout as delay } from 'node:timers/promises';
import pino from 'pino';
import { loadConfig } from '../config.js';
import { connectDatabase } from '../db/client.js';
import { recoverInterruptedScans } from '../db/scans.js';
import { runCycle } from './cycle.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const { db, pool } = connectDatabase(config.databaseUrl);
const controller = new AbortController();
pool.on('error', () => controller.abort());
for (const signal of ['SIGINT', 'SIGTERM'])
  process.once(signal, () => controller.abort());

// A dedicated session owns the lock until shutdown. A second worker exits safely.
const lock = await pool.connect();
lock.on('error', () => controller.abort());
try {
  const result = await lock.query<{ locked: boolean }>(
    'SELECT pg_try_advisory_lock(762013) AS locked',
  );
  if (!result.rows[0]?.locked)
    throw new Error('Another worker already owns the scanner lock');
  await recoverInterruptedScans(db);
  do {
    await runCycle(db, config, logger, controller.signal);
    if (process.argv.includes('--once')) break;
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
  await lock.query('SELECT pg_advisory_unlock(762013)').catch(() => undefined);
  lock.release();
  await pool.end();
}
