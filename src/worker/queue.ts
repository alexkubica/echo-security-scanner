import { PgBoss } from 'pg-boss';
import type { Config } from '../config.js';

export const scanQueue = 'image-scan';
export const dispatchQueue = 'scan-dispatch';
export const maintenanceQueue = 'scan-maintenance';
export type ScanJob = { targetId: string };

export function createQueue(config: Config) {
  return new PgBoss({
    connectionString: config.databaseUrl,
    application_name: 'echo-scan-queue',
    max: 5,
    connectionTimeoutMillis: 5000,
    options: `-c statement_timeout=${config.databaseQueryTimeoutMs} -c lock_timeout=${Math.min(5000, config.databaseQueryTimeoutMs)}`,
    superviseIntervalSeconds: 5,
    cronMonitorIntervalSeconds: 5,
    monitorIntervalSeconds: 5,
  });
}

export async function configureQueues(boss: PgBoss, config: Config) {
  const scanOptions = {
    retryLimit: config.scanRetryLimit,
    retryDelay: config.scanRetryDelaySeconds,
    retryBackoff: true,
    retryDelayMax: 300,
    heartbeatSeconds: 30,
    expireInSeconds: config.scanTimeoutSeconds + 60,
    retentionSeconds: 86_400,
    deleteAfterSeconds: 86_400,
  };
  // One queued, retrying, or active job per target across every worker process.
  await boss.createQueue(scanQueue, { policy: 'exclusive', ...scanOptions });
  await boss.updateQueue(scanQueue, scanOptions);
  await boss.createQueue(dispatchQueue, {
    policy: 'exclusive',
    retryLimit: 2,
    expireInSeconds: 30,
  });
  await boss.createQueue(maintenanceQueue, {
    policy: 'exclusive',
    retryLimit: 2,
    expireInSeconds: 60,
  });
}

export async function registerSchedules(boss: PgBoss) {
  // Upserts are safe on every worker startup. Missed ticks coalesce into one job.
  await boss.schedule(dispatchQueue, '*/5 * * * * *', null, {
    precision: 'second',
    missed: 'once',
  });
  await boss.schedule(maintenanceQueue, '* * * * *', null, { missed: 'once' });
}
