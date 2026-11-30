import { eq } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../../src/api/app.js';
import { connectDatabase } from '../../src/db/client.js';
import { beginScan, completeScan, failScan } from '../../src/db/scans.js';
import { images } from '../../src/db/schema.js';
import { db, fixture } from './database.js';

let app: ReturnType<typeof createApp>;
beforeEach(() => {
  app = createApp(db, 'silent');
});
afterEach(async () => {
  await app.close();
});

async function scan(name = 'nginx', result = fixture) {
  const [image] = await db.select().from(images).where(eq(images.name, name));
  if (!image) throw new Error('Missing image');
  const attempt = await beginScan(db, image.id, 'linux/amd64', 900);
  await completeScan(db, attempt.id, result);
  return attempt;
}

describe('REST API with PostgreSQL', () => {
  it.each([
    { payload: '{oops', status: 400 },
    { payload: JSON.stringify('x'.repeat(1_048_576)), status: 413 },
  ])('preserves client error status $status', async ({ payload, status }) => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/images',
      headers: { 'content-type': 'application/json' },
      payload,
    });
    expect(response.statusCode).toBe(status);
    expect(response.json()).toEqual({ error: 'Invalid request' });
  });

  it('returns 503 when the database is unavailable', async () => {
    const unavailable = connectDatabase(
      'postgresql://scanner:scanner@127.0.0.1:1/scanner_test',
    );
    const offlineApp = createApp(unavailable.db, 'silent');
    try {
      expect((await offlineApp.inject('/health')).statusCode).toBe(503);
      expect((await offlineApp.inject('/api/images')).statusCode).toBe(503);
    } finally {
      await offlineApp.close();
      await unavailable.pool.end();
    }
  });
  it('reports health and unknown counts before the first scan', async () => {
    expect((await app.inject('/health')).json()).toEqual({
      status: 'ok',
      database: 'up',
    });
    const response = await app.inject('/api/images');
    expect(response.statusCode).toBe(200);
    expect(response.json().images).toHaveLength(10);
    expect(response.json().images[0]).toMatchObject({
      scan: null,
      counts: null,
      totalCves: null,
    });
    expect(
      (await app.inject('/api/images/nginx/1.19/cves')).json(),
    ).toMatchObject({ scan: null, cves: [] });
  });

  it('counts a repeated CVE once, filters its highest severity, and retains packages', async () => {
    const base = fixture.findings[0]!;
    await scan('nginx', {
      ...fixture,
      findings: [
        { ...base, severity: 'HIGH' },
        {
          ...base,
          packageIdentity: 'second',
          packageName: 'second-package',
          severity: 'LOW',
        },
      ],
    });
    const summary = (await app.inject('/api/images'))
      .json()
      .images.find((i: { name: string }) => i.name === 'nginx');
    expect(summary).toMatchObject({
      totalCves: 1,
      counts: { HIGH: 1, LOW: 0 },
    });
    const high = await app.inject('/api/images/nginx/1.19/cves?severity=HIGH');
    expect(high.statusCode).toBe(200);
    expect(high.json().cves).toHaveLength(1);
    expect(high.json().cves[0].packages).toHaveLength(2);
    expect(
      (await app.inject('/api/images/nginx/1.19/cves?severity=LOW')).json()
        .cves,
    ).toEqual([]);
    const reverse = await app.inject(`/api/cves/${base.cveId}/images`);
    expect(reverse.statusCode).toBe(200);
    expect(reverse.json().images[0].packages).toHaveLength(2);
  });

  it('aggregates unique CVEs and affected images across current scans', async () => {
    await scan('nginx');
    await scan('alpine', {
      ...fixture,
      findings: fixture.findings.map((f) => ({ ...f, severity: 'LOW' })),
    });
    const result = await app.inject('/api/cves?severity=CRITICAL');
    expect(result.statusCode).toBe(200);
    expect(result.json().cves).toHaveLength(1);
    expect(result.json().cves[0]).toMatchObject({
      severity: 'CRITICAL',
      affectedImages: 2,
    });
    expect((await app.inject('/api/cves?severity=LOW')).json().cves).toEqual(
      [],
    );
  });

  it('retains a failed rescan snapshot and replaces it with an empty successful scan', async () => {
    const first = await scan();
    const failure = await beginScan(db, first.imageId, 'linux/amd64', 900);
    await failScan(db, failure.id, 'test timeout');
    const summary = (await app.inject('/api/images'))
      .json()
      .images.find((i: { name: string }) => i.name === 'nginx');
    expect(summary).toMatchObject({
      totalCves: 1,
      latestAttempt: { status: 'failed' },
      scan: { id: first.id },
    });
    await scan('nginx', { imageDigest: null, findings: [] });
    expect((await app.inject('/api/cves')).json().cves).toEqual([]);
    const empty = (await app.inject('/api/images'))
      .json()
      .images.find((i: { name: string }) => i.name === 'nginx');
    expect(empty).toMatchObject({
      totalCves: 0,
      counts: { UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
    });
    expect(
      (await app.inject(`/api/cves/${fixture.findings[0]!.cveId}/images`))
        .statusCode,
    ).toBe(404);
  });

  it.each([
    '/api/cves?severity=invalid',
    '/api/images/nginx/1.19/cves?severity=high',
    '/api/cves/not-a-cve/images',
    '/api/cves?unexpected=true',
  ])('rejects invalid inputs: %s', async (url) => {
    expect((await app.inject(url)).statusCode).toBe(400);
  });

  it('returns 404 for unknown resources', async () => {
    expect(
      (await app.inject('/api/images/absent/latest/cves')).statusCode,
    ).toBe(404);
    expect(
      (await app.inject('/api/cves/CVE-2000-0001/images')).statusCode,
    ).toBe(404);
  });
});
