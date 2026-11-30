import { and, asc, eq, lte, sql } from 'drizzle-orm';
import { assignedImages, type ScanResult } from '../domain.js';
import type { Database } from './client.js';
import { cves, findings, images, scanReports, scanRuns } from './schema.js';

export async function seedImages(db: Database) {
  await db.insert(images).values(assignedImages).onConflictDoNothing();
}

export async function dueImages(db: Database, now = new Date()) {
  return db
    .select()
    .from(images)
    .where(lte(images.nextScanAt, now))
    .orderBy(asc(images.nextScanAt), asc(images.name));
}

export async function beginScan(
  db: Database,
  imageId: string,
  platform: string,
  intervalSeconds: number,
) {
  return db.transaction(async (tx) => {
    const [scan] = await tx
      .insert(scanRuns)
      .values({ imageId, platform })
      .returning();
    if (!scan) throw new Error('Could not create scan attempt');
    await tx
      .update(images)
      .set({
        nextScanAt: new Date(scan.startedAt.getTime() + intervalSeconds * 1000),
      })
      .where(eq(images.id, imageId));
    return scan;
  });
}

export async function completeScan(
  db: Database,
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
    const uniqueCves = [...byCve.values()];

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
  db: Database,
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

/** Call under the single-worker lock. Always retain current results and running work. */
export async function pruneScanHistory(db: Database, keep: number) {
  await db.transaction(async (tx) => {
    await tx.execute(sql`
      WITH ranked AS (
        SELECT id, row_number() OVER (
          PARTITION BY image_id ORDER BY started_at DESC, id DESC
        ) AS position FROM scan_runs WHERE status <> 'running'
      ), current_scans AS (
        SELECT DISTINCT ON (image_id) id FROM scan_runs WHERE status = 'succeeded'
        ORDER BY image_id, started_at DESC, id DESC
      )
      DELETE FROM scan_runs WHERE id IN (
        SELECT id FROM ranked WHERE position > ${keep}
      ) AND id NOT IN (SELECT id FROM current_scans)
    `);
    await tx.execute(sql`
      DELETE FROM cves c WHERE NOT EXISTS (
        SELECT 1 FROM findings f WHERE f.cve_id = c.id
      )
    `);
  });
}

/** Call only after obtaining the single-worker lock. */
export async function recoverInterruptedScans(db: Database) {
  await db.transaction(async (tx) => {
    const interrupted = await tx
      .update(scanRuns)
      .set({
        status: 'failed',
        finishedAt: new Date(),
        error: 'Worker stopped before this scan completed',
      })
      .where(eq(scanRuns.status, 'running'))
      .returning({ imageId: scanRuns.imageId });
    for (const { imageId } of interrupted) {
      await tx
        .update(images)
        .set({ nextScanAt: new Date() })
        .where(eq(images.id, imageId));
    }
  });
}
