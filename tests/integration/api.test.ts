import { eq } from 'drizzle-orm';
import { createServer, type AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../../src/api/app.js';
import { connectDatabase } from '../../src/db/client.js';
import { beginScan, completeScan, failScan } from '../../src/db/scans.js';
import { images } from '../../src/db/schema.js';
import { db, fixture, pool } from './database.js';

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
  it('returns 503 when the database disconnects during connection startup', async () => {
    const server = createServer((socket) => {
      socket.resume();
      socket.end();
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    const { port } = server.address() as AddressInfo;
    const unavailable = connectDatabase(
      `postgresql://scanner:scanner@127.0.0.1:${port}/scanner_test`,
    );
    const offlineApp = createApp(unavailable.db, 'silent');
    try {
      const response = await offlineApp.inject('/api/images');
      expect(response.statusCode).toBe(503);
      expect(response.json()).toEqual({ error: 'Database unavailable' });
    } finally {
      await offlineApp.close();
      await unavailable.pool.end();
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      );
    }
  });

  it('returns 503 when all database connections remain occupied', async () => {
    const saturated = connectDatabase(process.env.TEST_DATABASE_URL!);
    saturated.pool.options.connectionTimeoutMillis = 100;
    const clients = await Promise.all(
      Array.from({ length: 5 }, () => saturated.pool.connect()),
    );
    const busyApp = createApp(saturated.db, 'silent');
    try {
      const response = await busyApp.inject('/api/images');
      expect(response.statusCode).toBe(503);
      expect(response.json()).toEqual({ error: 'Database unavailable' });
    } finally {
      clients.forEach((client) => client.release());
      await busyApp.close();
      await saturated.pool.end();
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
    '/api/cves?limit=0',
    '/api/cves?limit=501',
    '/api/cves?offset=-1',
    '/api/cves?offset=1000001',
    '/api/cves?limit=1.5',
    '/api/images/nginx/1.19/cves?limit=nope',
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

describe('pagination and API discovery', () => {
  it('pages distinct CVEs after severity aggregation and keeps each CVE package list intact', async () => {
    const base = fixture.findings[0]!;
    await scan('nginx', {
      ...fixture,
      findings: [
        { ...base, cveId: 'CVE-2026-0003', severity: 'HIGH' },
        { ...base, cveId: 'CVE-2026-0001', severity: 'HIGH' },
        {
          ...base,
          cveId: 'CVE-2026-0001',
          packageIdentity: 'second',
          severity: 'LOW',
        },
        { ...base, cveId: 'CVE-2026-0002', severity: 'LOW' },
      ],
    });
    for (const route of ['/api/cves', '/api/images/nginx/1.19/cves']) {
      const first = (await app.inject(`${route}?severity=HIGH&limit=1`)).json();
      expect(first.cves.map((c: { id: string }) => c.id)).toEqual([
        'CVE-2026-0001',
      ]);
      expect(first.pagination).toEqual({
        limit: 1,
        offset: 0,
        total: 2,
        nextOffset: 1,
      });
      if (route.includes('/images/'))
        expect(first.cves[0].packages).toHaveLength(2);
      const second = (
        await app.inject(`${route}?severity=HIGH&limit=1&offset=1`)
      ).json();
      expect(second.cves.map((c: { id: string }) => c.id)).toEqual([
        'CVE-2026-0003',
      ]);
      expect(second.pagination).toEqual({
        limit: 1,
        offset: 1,
        total: 2,
        nextOffset: null,
      });
      const beyond = (
        await app.inject(`${route}?severity=HIGH&limit=1&offset=20`)
      ).json();
      expect(beyond).toMatchObject({
        cves: [],
        pagination: { total: 2, nextOffset: null },
      });
    }
  });

  it('returns explicit empty pagination for unscanned and clean images', async () => {
    const page = { limit: 100, offset: 0, total: 0, nextOffset: null };
    expect((await app.inject('/api/cves')).json()).toEqual({
      cves: [],
      pagination: page,
    });
    expect(
      (await app.inject('/api/images/nginx/1.19/cves')).json(),
    ).toMatchObject({ scan: null, cves: [], pagination: page });
    await scan('nginx', { imageDigest: null, findings: [] });
    expect(
      (await app.inject('/api/images/nginx/1.19/cves')).json(),
    ).toMatchObject({ cves: [], pagination: page });
  });

  it('serves Swagger and a generated OpenAPI document covering all five endpoints', async () => {
    const response = await app.inject('/docs/json');
    expect(response.statusCode).toBe(200);
    const spec = response.json();
    expect(spec.openapi).toBe('3.0.3');
    expect(Object.keys(spec.paths).sort()).toEqual(
      [
        '/health',
        '/api/images',
        '/api/cves',
        '/api/images/{image_name}/{tag}/cves',
        '/api/cves/{cve_id}/images',
      ].sort(),
    );
    for (const path of Object.values(spec.paths) as {
      get: { responses: Record<string, unknown> };
    }[]) {
      expect(path.get.responses['200']).toBeDefined();
      expect(path.get.responses['503']).toBeDefined();
    }
    expect(
      spec.paths['/api/cves'].get.parameters.map(
        (p: { name: string }) => p.name,
      ),
    ).toEqual(expect.arrayContaining(['severity', 'limit', 'offset']));
    expect((await app.inject('/docs/')).body).toContain('swagger-ui');
  });

  it('cancels slow database statements and returns 503 for lock timeouts', async () => {
    const limited = connectDatabase(process.env.TEST_DATABASE_URL!, 100);
    const limitedApp = createApp(limited.db, 'silent');
    const blocker = await pool.connect();
    try {
      await expect(
        limited.pool.query('SELECT pg_sleep(1)'),
      ).rejects.toMatchObject({ code: '57014' });
      expect((await limited.pool.query('SELECT 1 AS ok')).rows[0].ok).toBe(1);
      await blocker.query('BEGIN');
      await blocker.query('LOCK TABLE images IN ACCESS EXCLUSIVE MODE');
      const response = await limitedApp.inject('/api/images');
      expect(response.statusCode).toBe(503);
      expect(response.json()).toEqual({ error: 'Database unavailable' });
    } finally {
      await blocker.query('ROLLBACK');
      blocker.release();
      await limitedApp.close();
      await limited.pool.end();
    }
  });
});
