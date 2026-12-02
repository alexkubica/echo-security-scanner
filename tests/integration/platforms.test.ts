import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { createApp } from '../../src/api/app.js';
import {
  beginScan,
  completeScan,
  failScan,
  pruneScanHistory,
  seedImages,
} from '../../src/db/scans.js';
import { images, scanRuns, scanTargets } from '../../src/db/schema.js';
import { db, fixture } from './database.js';

describe('independent platform snapshots', () => {
  it('allows simultaneous platform attempts and isolates every API query and retention', async () => {
    await seedImages(db, ['linux/amd64', 'linux/arm64']);
    await seedImages(db, ['linux/amd64', 'linux/arm64']);
    expect(await db.select().from(scanTargets)).toHaveLength(20);
    const [image] = await db
      .select()
      .from(images)
      .where(eq(images.name, 'alpine'));
    const amd = await beginScan(db, image!.id, 'linux/amd64');
    const arm = await beginScan(db, image!.id, 'linux/arm64');
    await completeScan(db, amd.id, {
      ...fixture,
      imageDigest: 'amd-digest',
      findings: fixture.findings.map((f) => ({
        ...f,
        severity: 'HIGH',
        cveId: 'CVE-2026-10001',
      })),
    });
    await completeScan(db, arm.id, {
      ...fixture,
      imageDigest: 'arm-digest',
      findings: fixture.findings.map((f) => ({
        ...f,
        severity: 'LOW',
        cveId: 'CVE-2026-10002',
      })),
    });
    for (let i = 0; i < 3; i++) {
      const failed = await beginScan(db, image!.id, 'linux/arm64');
      await failScan(db, failed.id, 'Registry unavailable');
    }
    await pruneScanHistory(db, 1);
    const app = createApp(db, 'silent');
    try {
      for (const [platform, id, digest, severity] of [
        ['linux/amd64', 'CVE-2026-10001', 'amd-digest', 'HIGH'],
        ['linux/arm64', 'CVE-2026-10002', 'arm-digest', 'LOW'],
      ] as const) {
        const query = `?platform=${platform}`;
        const summary = (await app.inject(`/api/images${query}`)).json().images;
        expect(summary).toHaveLength(10);
        expect(
          summary.find((row: { name: string }) => row.name === 'alpine'),
        ).toMatchObject({
          platform,
          totalCves: 1,
          scan: { imageDigest: digest },
        });
        const all = (await app.inject(`/api/cves${query}`)).json().cves;
        expect(all.map((row: { id: string }) => row.id)).toEqual([id]);
        const detail = (
          await app.inject(
            `/api/images/alpine/3.12/cves${query}&severity=${severity}`,
          )
        ).json();
        expect(detail.image.platform).toBe(platform);
        expect(detail.cves.map((row: { id: string }) => row.id)).toEqual([id]);
        const reverse = (
          await app.inject(`/api/cves/${id}/images${query}`)
        ).json();
        expect(reverse.images).toHaveLength(1);
        expect(reverse.images[0].scan.platform).toBe(platform);
        expect(
          (
            await app.inject(
              `/api/cves/${id}/images?platform=${platform === 'linux/amd64' ? 'linux/arm64' : 'linux/amd64'}`,
            )
          ).statusCode,
        ).toBe(404);
      }
      expect((await app.inject('/api/cves')).json().cves[0].id).toBe(
        'CVE-2026-10001',
      );
      expect(
        (await app.inject('/api/images/alpine/3.12/cves?platform=linux/s390x'))
          .statusCode,
      ).toBe(404);
      expect(
        (await app.inject('/api/images?platform=invalid')).statusCode,
      ).toBe(400);
      expect(
        await db
          .select()
          .from(scanRuns)
          .where(eq(scanRuns.status, 'succeeded')),
      ).toHaveLength(2);
    } finally {
      await app.close();
    }
  });
});
