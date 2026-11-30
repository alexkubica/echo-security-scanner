import { readFileSync } from 'node:fs';
import { sql } from 'drizzle-orm';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { connectDatabase } from '../../src/db/client.js';
import {
  beginScan,
  completeScan,
  dueImages,
  failScan,
  recoverInterruptedScans,
  seedImages,
} from '../../src/db/scans.js';
import { cves, findings, images, scanRuns } from '../../src/db/schema.js';
import { parseReport } from '../../src/scanner/parse-report.js';

const url = process.env.TEST_DATABASE_URL;
if (!url || !new URL(url).pathname.endsWith('_test')) {
  throw new Error(
    'Set TEST_DATABASE_URL to a dedicated database whose name ends in _test',
  );
}
const { db, pool } = connectDatabase(url);
const fixture = parseReport(
  JSON.parse(
    readFileSync(
      new URL('../fixtures/alpine-3.12.json', import.meta.url),
      'utf8',
    ),
  ),
);

beforeAll(async () => {
  await migrate(db, { migrationsFolder: './drizzle' });
});
beforeEach(async () => {
  await db.execute(sql`TRUNCATE findings, cves, scan_runs, images CASCADE`);
  await seedImages(db);
});
afterAll(async () => {
  await pool.end();
});

async function start() {
  const [image] = await db.select().from(images);
  if (!image) throw new Error('Missing seeded image');
  return beginScan(db, image.id, 'linux/amd64', 900);
}

describe('scan persistence in PostgreSQL', () => {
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
      }),
    ).rejects.toThrow();
    expect(await db.select().from(cves)).toHaveLength(0);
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
