import { join } from 'node:path';
import { and, eq, sql } from 'drizzle-orm';
import { fromDrizzle, type Job, type PgBoss } from 'pg-boss';
import type { Logger } from 'pino';
import type { Config } from '../config.js';
import type { Database } from '../db/client.js';
import { databaseErrorCode, failureMessage } from '../db/errors.js';
import { images, scanTargets, scanRuns } from '../db/schema.js';
import { beginScan, completeScan, failScan } from '../db/scans.js';
import { ScanError, scanImage } from '../scanner/trivy.js';
import { scanQueue, type ScanJob } from './queue.js';

export class LostClaimError extends Error {
  constructor() {
    super('Scan job is no longer owned by this attempt');
  }
}

export function retryable(error: unknown) {
  const code = databaseErrorCode(error);
  if (code)
    return (
      code.startsWith('08') ||
      [
        '40001',
        '40P01',
        '55P03',
        '57014',
        '57P01',
        '57P02',
        '57P03',
        '53300',
        'QUERY_TIMEOUT',
        'CONNECTION_LOST',
        'CONNECTION_TIMEOUT',
        'ECONNRESET',
        'ECONNREFUSED',
        'ETIMEDOUT',
        'EAI_AGAIN',
        'ENETUNREACH',
      ].includes(code)
    );
  const message = error instanceof Error ? error.message : '';
  const transientMessage =
    /timeout|timed out|ECONN|ENET|EAI_AGAIN|too many requests|connection|temporar|TLS handshake|cancelled during worker shutdown/i;
  // Status codes need HTTP context: a digest or image tag may contain 429/5xx.
  const transientStatus =
    /\b(?:HTTP(?:\/\d(?:\.\d)?)?|status(?: code)?)\s*[:=]?\s*(?:429|5\d{2})\b/i;
  return transientMessage.test(message) || transientStatus.test(message);
}

export async function processScanJob(
  db: Database,
  boss: PgBoss,
  config: Config,
  logger: Logger,
  job: Job<ScanJob>,
  shutdown: AbortSignal,
  scanner = scanImage,
) {
  // work() supplies a claim signal; direct fetch() consumers own their lifecycle.
  const signal = job.signal
    ? AbortSignal.any([shutdown, job.signal])
    : shutdown;
  signal.throwIfAborted();
  const attempt = await db.transaction(async (tx) => {
    if (
      !(await boss.touch(scanQueue, job, { db: fromDrizzle(tx, sql) })).affected
    )
      throw new LostClaimError();
    const [target] = await tx
      .select({
        id: scanTargets.id,
        imageId: images.id,
        name: images.name,
        tag: images.tag,
        platform: scanTargets.platform,
      })
      .from(scanTargets)
      .innerJoin(images, eq(images.id, scanTargets.imageId))
      .where(eq(scanTargets.id, job.data.targetId));
    if (!target) throw new Error('Scan target not found');
    // Only a currently owned queue attempt may replace an interrupted attempt.
    await tx
      .update(scanRuns)
      .set({
        status: 'failed',
        finishedAt: new Date(),
        error: 'Superseded by a recovered queue attempt',
      })
      .where(
        and(
          eq(scanRuns.imageId, target.imageId),
          eq(scanRuns.platform, target.platform),
          eq(scanRuns.status, 'running'),
        ),
      );
    return {
      target,
      scan: await beginScan(tx, target.imageId, target.platform, job),
    };
  });
  const { target, scan } = attempt;
  const reference = `${target.name}:${target.tag}`;
  logger.info(
    {
      image: reference,
      platform: target.platform,
      scanId: scan.id,
      jobId: job.id,
      attempt: job.retryCount,
    },
    'Scan started',
  );
  let rawReport: string | undefined;
  try {
    const result = await scanner(
      reference,
      {
        ...config,
        scanPlatform: target.platform,
        // Trivy's embedded cache database is exclusive. Each local execution slot
        // uses its own cache directory (the caller supplies the slot root).
        trivyCacheDir: join(
          config.trivyCacheDir,
          target.platform.replaceAll('/', '-'),
        ),
      },
      signal,
      logger,
    );
    rawReport = result.rawReport;
    signal.throwIfAborted();
    await db.transaction(async (tx) => {
      // Queue acknowledgement and publication commit together. retryCount fences
      // late workers after another attempt has reclaimed the same job.
      if (
        !(
          await boss.complete(
            scanQueue,
            job,
            { scanId: scan.id },
            { db: fromDrizzle(tx, sql) },
          )
        ).affected
      )
        throw new LostClaimError();
      await completeScan(tx, scan.id, result);
    });
    logger.info(
      { scanId: scan.id, findings: result.findings.length },
      'Scan succeeded',
    );
    return { succeeded: 1, failed: 0 };
  } catch (error) {
    const message = failureMessage(error);
    if (error instanceof LostClaimError) throw error;
    await db.transaction(async (tx) => {
      if (
        !(await boss.touch(scanQueue, job, { db: fromDrizzle(tx, sql) }))
          .affected
      )
        throw new LostClaimError();
      await failScan(
        tx,
        scan.id,
        message,
        error instanceof ScanError ? error.rawReport : rawReport,
      );
      if (retryable(error) || shutdown.aborted) {
        await boss.fail(
          scanQueue,
          job,
          { error: message },
          { db: fromDrizzle(tx, sql) },
        );
      } else {
        // Cancel is terminal, preserving diagnostics without pointless retries.
        await boss.cancel(scanQueue, job, { db: fromDrizzle(tx, sql) });
      }
    });
    logger.error({ scanId: scan.id, error: message }, 'Scan failed');
    return { succeeded: 0, failed: 1 };
  }
}
