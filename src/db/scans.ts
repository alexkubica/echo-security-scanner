import {
  and,
  desc,
  eq,
  gt,
  inArray,
  ne,
  notExists,
  notInArray,
  sql,
} from 'drizzle-orm';
import { assignedImages, type ScanResult } from '../domain.js';
import type { DatabaseSession } from './client.js';
import {
  cves,
  findings,
  images,
  scanTargets,
  scanReports,
  scanRuns,
} from './schema.js';

export async function seedImages(
  db: DatabaseSession,
  platforms = ['linux/amd64'],
) {
  await db.insert(images).values(assignedImages).onConflictDoNothing();
  const allImages = await db.select({ id: images.id }).from(images);
  await db
    .insert(scanTargets)
    .values(
      allImages.flatMap(({ id }) =>
        platforms.map((platform) => ({ imageId: id, platform })),
      ),
    )
    .onConflictDoNothing();
}

export async function beginScan(
  db: DatabaseSession,
  imageId: string,
  platform: string,
  job?: { id: string; retryCount: number },
) {
  const [scan] = await db
    .insert(scanRuns)
    .values({
      imageId,
      platform,
      jobId: job?.id ?? null,
      jobAttempt: job?.retryCount ?? null,
    })
    .returning();
  if (!scan) throw new Error('Could not create scan attempt');
  return scan;
}

export async function completeScan(
  db: DatabaseSession,
  scanId: string,
  result: ScanResult,
) {
  await db.transaction(async (tx) => {
    const [scan] = await tx
      .select()
      .from(scanRuns)
      .where(eq(scanRuns.id, scanId))
      .for('update');
    if (!scan || scan.status !== 'running')
      throw new Error('Scan is not running');

    if (result.rawReport !== undefined)
      await tx
        .insert(scanReports)
        .values({ scanId, content: result.rawReport });

    const byCve = new Map<string, typeof cves.$inferInsert>();
    for (const finding of result.findings) {
      const previous = byCve.get(finding.cveId);
      byCve.set(finding.cveId, {
        id: finding.cveId,
        title: finding.title || previous?.title || '',
        description: finding.description || previous?.description || '',
      });
    }
    // Consistent lock order avoids deadlocks when workers upsert shared CVEs.
    const uniqueCves = [...byCve.values()].sort((a, b) =>
      a.id.localeCompare(b.id),
    );

    // Bound each statement's parameter count for large reports.
    for (let offset = 0; offset < uniqueCves.length; offset += 500) {
      await tx
        .insert(cves)
        .values(uniqueCves.slice(offset, offset + 500))
        .onConflictDoUpdate({
          target: cves.id,
          set: {
            title: sql`COALESCE(NULLIF(excluded.title, ''), ${cves.title})`,
            description: sql`COALESCE(NULLIF(excluded.description, ''), ${cves.description})`,
          },
        });
    }
    for (let offset = 0; offset < result.findings.length; offset += 500) {
      const rows = result.findings
        .slice(offset, offset + 500)
        .map(({ title: _title, description: _description, ...finding }) => ({
          ...finding,
          scanId,
        }));
      await tx.insert(findings).values(rows);
    }
    await tx
      .update(scanRuns)
      .set({
        status: 'succeeded',
        finishedAt: new Date(),
        imageDigest: result.imageDigest,
      })
      .where(eq(scanRuns.id, scanId));
  });
}

export async function failScan(
  db: DatabaseSession,
  scanId: string,
  error: string,
  rawReport?: string,
) {
  // PostgreSQL text rejects NUL. Corrupt output must not prevent recording failure.
  const nul = String.fromCharCode(0);
  const omitReport = rawReport?.includes(nul) ?? false;
  const reason = error.replaceAll(nul, '[NUL]');
  const message = omitReport
    ? `Raw report not retained: contains NUL bytes. ${reason}`
    : reason;
  await db.transaction(async (tx) => {
    const changed = await tx
      .update(scanRuns)
      .set({
        status: 'failed',
        finishedAt: new Date(),
        error: message.slice(0, 2000),
      })
      .where(and(eq(scanRuns.id, scanId), eq(scanRuns.status, 'running')))
      .returning({ id: scanRuns.id });
    if (changed.length && rawReport !== undefined && !omitReport)
      await tx.insert(scanReports).values({ scanId, content: rawReport });
  });
}

/** Preserve each platform's current snapshot and all running attempts. */
export async function pruneScanHistory(db: DatabaseSession, keep: number) {
  await db.transaction(async (tx) => {
    const ranked = tx.$with('ranked').as(
      tx
        .select({
          id: scanRuns.id,
          position:
            sql<number>`row_number() over (partition by ${scanRuns.imageId}, ${scanRuns.platform} order by ${scanRuns.startedAt} desc, ${scanRuns.id} desc)`.as(
              'position',
            ),
        })
        .from(scanRuns)
        .where(ne(scanRuns.status, 'running')),
    );
    const current = tx.$with('current_scans').as(
      tx
        .selectDistinctOn([scanRuns.imageId, scanRuns.platform], {
          id: scanRuns.id,
        })
        .from(scanRuns)
        .where(eq(scanRuns.status, 'succeeded'))
        .orderBy(
          scanRuns.imageId,
          scanRuns.platform,
          desc(scanRuns.startedAt),
          desc(scanRuns.id),
        ),
    );
    await tx
      .with(ranked, current)
      .delete(scanRuns)
      .where(
        and(
          inArray(
            scanRuns.id,
            tx
              .select({ id: ranked.id })
              .from(ranked)
              .where(gt(ranked.position, keep)),
          ),
          notInArray(scanRuns.id, tx.select({ id: current.id }).from(current)),
        ),
      );
    await tx
      .delete(cves)
      .where(
        notExists(
          tx
            .select({ id: findings.id })
            .from(findings)
            .where(eq(findings.cveId, cves.id)),
        ),
      );
  });
}
