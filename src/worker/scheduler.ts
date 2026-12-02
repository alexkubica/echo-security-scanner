import { and, asc, eq, getTableColumns, inArray, lte, sql } from 'drizzle-orm';
import { fromDrizzle, type PgBoss } from 'pg-boss';
import type { Config } from '../config.js';
import type { Database } from '../db/client.js';
import { scanTargets, scanRuns } from '../db/schema.js';
import { failScan } from '../db/scans.js';
import { scanQueue } from './queue.js';

export async function enqueueDueTargets(
  db: Database,
  boss: PgBoss,
  config: Config,
) {
  return db.transaction(async (tx) => {
    // A database clock keeps scheduling consistent across hosts.
    const due = await tx
      .select({
        ...getTableColumns(scanTargets),
        now: sql<Date>`statement_timestamp()`.mapWith(
          (value) => new Date(value),
        ),
      })
      .from(scanTargets)
      .where(
        and(
          lte(scanTargets.nextScanAt, sql`statement_timestamp()`),
          inArray(scanTargets.platform, config.scanPlatforms),
        ),
      )
      .orderBy(asc(scanTargets.nextScanAt), asc(scanTargets.id))
      .for('update', { skipLocked: true });
    const jobs: string[] = [];
    for (const target of due) {
      const { now } = target;
      const id = await boss.send(
        scanQueue,
        { targetId: target.id },
        { singletonKey: target.id, db: fromDrizzle(tx, sql) },
      );
      if (id) jobs.push(id);
      const interval = config.scanIntervalSeconds * 1000;
      // Keep the original cadence; after downtime skip old occurrences. A busy
      // target coalesces this occurrence rather than accumulating redundant work.
      const periods =
        Math.floor((now.getTime() - target.nextScanAt.getTime()) / interval) +
        1;
      await tx
        .update(scanTargets)
        .set({
          nextScanAt: new Date(
            target.nextScanAt.getTime() + periods * interval,
          ),
        })
        .where(eq(scanTargets.id, target.id));
    }
    return jobs;
  });
}

export async function reconcileAttempts(db: Database, boss: PgBoss) {
  const running = await db
    .select()
    .from(scanRuns)
    .where(eq(scanRuns.status, 'running'));
  for (const attempt of running) {
    if (!attempt.jobId) continue;
    const [job] = await boss.findJobs(scanQueue, { id: attempt.jobId });
    if (
      !job ||
      job.state === 'failed' ||
      job.state === 'cancelled' ||
      job.retryCount > attempt.jobAttempt!
    ) {
      await failScan(
        db,
        attempt.id,
        'Queue ownership expired before this attempt completed',
      );
    }
  }
}
