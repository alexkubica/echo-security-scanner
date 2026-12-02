import { hostname } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import pino from 'pino';
import { loadConfig } from '../config.js';
import { connectDatabase } from '../db/client.js';
import { failureMessage } from '../db/errors.js';
import { pruneScanHistory, seedImages } from '../db/scans.js';
import {
  configureQueues,
  createQueue,
  dispatchQueue,
  maintenanceQueue,
  registerSchedules,
  scanQueue,
  type ScanJob,
} from './queue.js';
import { enqueueDueTargets, reconcileAttempts } from './scheduler.js';
import { LostClaimError, processScanJob } from './scan-job.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const { db, pool } = connectDatabase(
  config.databaseUrl,
  config.databaseQueryTimeoutMs,
);
const boss = createQueue(config);
const controller = new AbortController();
const once = process.argv.includes('--once');
const stopForError = (error: unknown) => {
  if (controller.signal.aborted) return;
  logger.error(
    { error: failureMessage(error) },
    'Worker database or queue failed',
  );
  process.exitCode = 1;
  controller.abort();
};
pool.on('error', stopForError);
boss.on('error', stopForError);
for (const signal of ['SIGINT', 'SIGTERM'])
  process.once(signal, () => controller.abort());

try {
  await boss.start();
  await configureQueues(boss, config);
  await seedImages(db, config.scanPlatforms);
  await reconcileAttempts(db, boss);
  // --once dispatches currently due targets and waits for those jobs, including
  // retries. It does not install or consume the recurring dispatcher schedule.
  const ids = await enqueueDueTargets(db, boss, config);
  if (!once) {
    await registerSchedules(boss);
    await boss.work(dispatchQueue, { pollingIntervalSeconds: 1 }, async () => {
      await enqueueDueTargets(db, boss, config);
    });
    await boss.work(
      maintenanceQueue,
      { pollingIntervalSeconds: 1 },
      async () => {
        await reconcileAttempts(db, boss);
        await pruneScanHistory(db, config.scanHistoryLimit);
      },
    );
  }
  for (
    let slot = 0;
    slot < (once && ids.length === 0 ? 0 : config.scanConcurrency);
    slot++
  ) {
    const slotConfig = {
      ...config,
      trivyCacheDir: join(
        config.trivyCacheDir,
        hostname(),
        String(process.pid),
        String(slot),
      ),
    };
    await boss.work<ScanJob>(
      scanQueue,
      { pollingIntervalSeconds: 1 },
      async ([job]) => {
        if (!job) return;
        try {
          await processScanJob(
            db,
            boss,
            slotConfig,
            logger,
            job,
            controller.signal,
          );
        } catch (error) {
          // A reclaimed attempt may finish late; only its current owner can publish.
          if (error instanceof LostClaimError) {
            logger.warn({ jobId: job.id }, error.message);
            return;
          }
          throw new Error(failureMessage(error));
        }
      },
    );
  }
  logger.info(
    { concurrency: config.scanConcurrency, platforms: config.scanPlatforms },
    'Worker ready',
  );
  if (once) {
    while (!controller.signal.aborted && ids.length) {
      const jobs = (
        await Promise.all(ids.map((id) => boss.findJobs(scanQueue, { id })))
      ).flat();
      if (jobs.length !== ids.length)
        throw new Error('A tracked scan job disappeared before completion');
      if (
        jobs.every((job) =>
          ['completed', 'failed', 'cancelled'].includes(job.state),
        )
      ) {
        if (jobs.some((job) => job.state !== 'completed')) process.exitCode = 1;
        break;
      }
      await delay(250, undefined, { signal: controller.signal });
    }
    await reconcileAttempts(db, boss);
    await pruneScanHistory(db, config.scanHistoryLimit);
  } else if (!controller.signal.aborted) {
    await new Promise<void>((resolve) =>
      controller.signal.addEventListener('abort', () => resolve(), {
        once: true,
      }),
    );
  }
} catch (error) {
  if (!controller.signal.aborted) {
    logger.error({ error: failureMessage(error) }, 'Worker stopped');
    process.exitCode = 1;
  }
} finally {
  controller.abort();
  await boss.stop({ graceful: true, timeout: 5000 });
  await pool.end();
}
