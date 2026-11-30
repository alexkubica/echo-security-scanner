import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import {
  beginScan,
  completeScan,
  dueImages,
  failScan,
  recoverInterruptedScans,
  seedImages,
  pruneScanHistory,
} from '../../src/db/scans.js';
import {
  cves,
  findings,
  images,
  scanReports,
  scanRuns,
} from '../../src/db/schema.js';
import { db, fixture } from './database.js';

async function start() {
  const [image] = await db
    .select()
    .from(images)
    .where(eq(images.name, 'nginx'));
  if (!image) throw new Error('Missing seeded image');
  return beginScan(db, image.id, 'linux/amd64', 900);
}

describe('scan persistence in PostgreSQL', () => {
  it('preserves known CVE text when later package findings or scans omit it', async () => {
    const first = await start();
    const base = fixture.findings[0]!;
    await completeScan(db, first.id, {
      ...fixture,
      findings: [
        { ...base, title: 'Known title', description: 'Known description' },
        { ...base, packageIdentity: 'second', title: '', description: '' },
      ],
    });
    expect((await db.select().from(cves))[0]).toMatchObject({
      title: 'Known title',
      description: 'Known description',
    });
    const second = await beginScan(db, first.imageId, 'linux/amd64', 900);
    await completeScan(db, second.id, {
      ...fixture,
      findings: [{ ...base, title: '', description: 'Updated description' }],
    });
    expect((await db.select().from(cves))[0]).toMatchObject({
      title: 'Known title',
      description: 'Updated description',
    });
  });

  it('seeds ten images idempotently and makes them immediately due', async () => {
    await seedImages(db);
    expect(await dueImages(db)).toHaveLength(10);
  });

  it('persists a complete report and schedules the next attempt from its start', async () => {
    const scan = await start();
    await completeScan(db, scan.id, fixture);
    expect(await db.select().from(findings)).toHaveLength(1);
    expect((await db.select().from(scanRuns))[0]).toMatchObject({
      status: 'succeeded',
      imageDigest: fixture.imageDigest,
    });
    expect(await dueImages(db)).toHaveLength(9);
    expect(
      await dueImages(db, new Date(scan.startedAt.getTime() + 901_000)),
    ).toHaveLength(10);
  });

  it('records failure without deleting a prior successful scan', async () => {
    const first = await start();
    await completeScan(db, first.id, fixture);
    const second = await beginScan(db, first.imageId, 'linux/amd64', 900);
    await failScan(db, second.id, 'timeout');
    expect(await db.select().from(findings)).toHaveLength(1);
    expect(
      (await db.select().from(scanRuns)).map((run) => run.status).sort(),
    ).toEqual(['failed', 'succeeded']);
  });

  it('rolls back CVEs and findings if any row cannot be saved', async () => {
    const scan = await start();
    await expect(
      completeScan(db, scan.id, {
        ...fixture,
        findings: [...fixture.findings, ...fixture.findings],
        rawReport: '{invalid duplicate rows}',
      }),
    ).rejects.toThrow();
    expect(await db.select().from(cves)).toHaveLength(0);
    expect(await db.select().from(scanReports)).toHaveLength(0);
    expect(await db.select().from(findings)).toHaveLength(0);
    expect((await db.select().from(scanRuns))[0]?.status).toBe('running');
  });

  it('prevents overlapping scans for one image', async () => {
    const scan = await start();
    await expect(
      beginScan(db, scan.imageId, 'linux/amd64', 900),
    ).rejects.toThrow();
    expect(await db.select().from(scanRuns)).toHaveLength(1);
  });

  it('recovers interrupted attempts and makes their images immediately due', async () => {
    await start();
    await recoverInterruptedScans(db);
    expect((await db.select().from(scanRuns))[0]).toMatchObject({
      status: 'failed',
      error: 'Worker stopped before this scan completed',
    });
    expect(await dueImages(db)).toHaveLength(10);
  });

  it('accepts an empty successful scan but refuses to complete it twice', async () => {
    const scan = await start();
    await completeScan(db, scan.id, { imageDigest: null, findings: [] });
    expect((await db.select().from(scanRuns))[0]?.status).toBe('succeeded');
    await expect(completeScan(db, scan.id, fixture)).rejects.toThrow(
      'Scan is not running',
    );
  });
});

describe('raw reports and bounded history', () => {
  it('stores successful and failed reports separately without overwriting completed attempts', async () => {
    const first = await start();
    await completeScan(db, first.id, {
      ...fixture,
      rawReport: '{"original":true}',
    });
    await failScan(db, first.id, 'late failure', 'must not overwrite');
    const second = await start();
    await failScan(db, second.id, 'parse failure', '{oops');
    const reports = await db.select().from(scanReports);
    expect(reports).toEqual(
      expect.arrayContaining([
        { scanId: first.id, content: '{"original":true}' },
        { scanId: second.id, content: '{oops' },
      ]),
    );
    expect(reports).toHaveLength(2);
  });

  it('prunes old attempts and orphan CVEs but preserves latest success through repeated failures', async () => {
    let sequence = 0;
    const attempt = async () => {
      const run = await start();
      await db
        .update(scanRuns)
        .set({ startedAt: new Date(Date.UTC(2026, 0, 1, 0, sequence++)) })
        .where(eq(scanRuns.id, run.id));
      return run;
    };
    const old = await attempt();
    await completeScan(db, old.id, {
      ...fixture,
      rawReport: 'old',
      findings: fixture.findings.map((f) => ({ ...f, cveId: 'CVE-2000-9999' })),
    });
    const current = await attempt();
    await completeScan(db, current.id, { ...fixture, rawReport: 'current' });
    const failures = [];
    for (let i = 0; i < 4; i++) {
      const failed = await attempt();
      failures.push(failed.id);
      await failScan(db, failed.id, 'timeout', 'partial');
    }
    const running = await attempt();
    await pruneScanHistory(db, 2);
    const retained = (await db.select().from(scanRuns)).map((r) => r.id).sort();
    expect(retained).toEqual(
      [current.id, ...failures.slice(-2), running.id].sort(),
    );
    expect(
      (await db.select().from(scanReports)).map((r) => r.scanId).sort(),
    ).toEqual([current.id, ...failures.slice(-2)].sort());
    expect((await db.select().from(findings)).map((f) => f.scanId)).toEqual([
      current.id,
    ]);
    expect((await db.select().from(cves)).map((c) => c.id)).toEqual([
      fixture.findings[0]!.cveId,
    ]);
    await pruneScanHistory(db, 2);
    expect(await db.select().from(scanRuns)).toHaveLength(4);
  });
});
