import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { and, eq } from 'drizzle-orm';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';
import pino from 'pino';
import { loadConfig } from '../../src/config.js';
import { scanRuns, scanTargets, findings } from '../../src/db/schema.js';
import {
  configureQueues,
  createQueue,
  dispatchQueue,
  maintenanceQueue,
  registerSchedules,
  scanQueue,
  type ScanJob,
} from '../../src/worker/queue.js';
import {
  enqueueDueTargets,
  reconcileAttempts,
} from '../../src/worker/scheduler.js';
import { LostClaimError, processScanJob } from '../../src/worker/scan-job.js';
import { db, pool, fixture } from './database.js';

const config = loadConfig({
  DATABASE_URL: process.env.TEST_DATABASE_URL,
  SCAN_RETRY_DELAY_SECONDS: '1',
});
const logger = pino({ level: 'silent' });
const boss = createQueue(config);
const signal = new AbortController().signal;
boss.on('error', (error) => {
  throw error;
});
beforeAll(async () => {
  await boss.start();
  await configureQueues(boss, config);
});
beforeEach(async () => {
  await boss.unschedule(dispatchQueue);
  await boss.unschedule(maintenanceQueue);
  await boss.deleteAllJobs();
  await configureQueues(boss, config);
});
afterAll(async () => {
  await boss.stop();
});

async function firstJob() {
  const [target] = await db.select().from(scanTargets).limit(1);
  const id = await boss.send(
    scanQueue,
    { targetId: target!.id },
    { singletonKey: target!.id },
  );
  const [job] = await boss.fetch<ScanJob>(scanQueue, { includeMetadata: true });
  expect(job!.id).toBe(id);
  return job!;
}

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

describe('durable scheduling and ownership', () => {
  it('deduplicates concurrent dispatch and schedule registration; coalesces downtime and overlap', async () => {
    await Promise.all([registerSchedules(boss), registerSchedules(boss)]);
    expect(await boss.getSchedules()).toHaveLength(2);
    const due = new Date(Date.now() - 3_600_000);
    await db.update(scanTargets).set({ nextScanAt: due });
    const batches = await Promise.all([
      enqueueDueTargets(db, boss, config),
      enqueueDueTargets(db, boss, config),
    ]);
    expect(batches.flat()).toHaveLength(10);
    expect(await boss.findJobs(scanQueue)).toHaveLength(10);
    const targets = await db.select().from(scanTargets);
    for (const target of targets) {
      expect(target.nextScanAt.getTime()).toBeGreaterThan(Date.now());
      expect((target.nextScanAt.getTime() - due.getTime()) % 900_000).toBe(0);
    }
    await db.update(scanTargets).set({ nextScanAt: due });
    expect(await enqueueDueTargets(db, boss, config)).toEqual([]);
    expect(await boss.findJobs(scanQueue)).toHaveLength(10);
  });

  it('dispatches through the recurring scheduler without waiting for a scan to finish', async () => {
    await registerSchedules(boss);
    await boss.work(
      dispatchQueue,
      { pollingIntervalSeconds: 0.5 },
      async () => {
        await enqueueDueTargets(db, boss, config);
      },
    );
    try {
      await vi.waitFor(
        async () => expect(await boss.findJobs(scanQueue)).toHaveLength(10),
        { timeout: 12000, interval: 200 },
      );
      expect(await db.select().from(scanRuns)).toHaveLength(0);
    } finally {
      await boss.offWork(dispatchQueue, { wait: true });
    }
  }, 15000);

  it('rolls queue creation and cadence forward together, even when dispatch fails', async () => {
    const original = await db.select().from(scanTargets);
    await boss.deleteQueue(scanQueue);
    await expect(enqueueDueTargets(db, boss, config)).rejects.toThrow();
    expect(await db.select().from(scanTargets)).toEqual(original);
    await configureQueues(boss, config);
  });

  it('lets independent workers claim different targets while a slow scan stays active', async () => {
    const other = createQueue(config);
    other.on('error', (error) => {
      throw error;
    });
    await other.start();
    await enqueueDueTargets(db, boss, config);
    const gate = deferred();
    const started = new Set<string>();
    let active = 0;
    let peak = 0;
    const scanner = vi.fn(async (reference: string) => {
      expect(started.has(reference)).toBe(false);
      started.add(reference);
      active++;
      peak = Math.max(peak, active);
      await gate.promise;
      active--;
      return fixture;
    });
    const handler =
      (owner: typeof boss) =>
      async (jobs: Awaited<ReturnType<typeof boss.fetch<ScanJob>>>) => {
        await processScanJob(
          db,
          owner,
          config,
          logger,
          jobs[0]!,
          signal,
          scanner,
        );
      };
    try {
      await boss.work<ScanJob>(
        scanQueue,
        { localConcurrency: 2, pollingIntervalSeconds: 0.5 },
        handler(boss),
      );
      await other.work<ScanJob>(
        scanQueue,
        { pollingIntervalSeconds: 0.5 },
        handler(other),
      );
      await vi.waitFor(() => expect(started.size).toBe(3));
      expect(
        await db.select().from(scanRuns).where(eq(scanRuns.status, 'running')),
      ).toHaveLength(3);
      // Dispatch still runs while all execution slots are occupied.
      await db.update(scanTargets).set({ nextScanAt: new Date(0) });
      expect(await enqueueDueTargets(db, boss, config)).toEqual([]);
      gate.release();
      await vi.waitFor(
        async () =>
          expect(
            await db
              .select()
              .from(scanRuns)
              .where(eq(scanRuns.status, 'succeeded')),
          ).toHaveLength(10),
        { timeout: 5000 },
      );
      expect(peak).toBe(3);
      expect(scanner).toHaveBeenCalledTimes(10);
    } finally {
      gate.release();
      await boss.offWork(scanQueue, { wait: true });
      await other.stop();
    }
  });

  it('bounds transient retries with backoff and records each failed attempt', async () => {
    let job = await firstJob();
    const scanner = vi.fn(async () => {
      throw new Error('Registry HTTP 503: temporarily unavailable');
    });
    for (let attempt = 0; attempt <= config.scanRetryLimit; attempt++) {
      expect(job.retryCount).toBe(attempt);
      await processScanJob(db, boss, config, logger, job, signal, scanner);
      const [saved] = await boss.findJobs(scanQueue, { id: job.id });
      expect(saved!.state).toBe(
        attempt < config.scanRetryLimit ? 'retry' : 'failed',
      );
      if (attempt < config.scanRetryLimit) {
        expect(new Date(saved!.startAfter).getTime()).toBeGreaterThan(
          Date.now() - 100,
        );
        const [next] = await boss.fetch<ScanJob>(scanQueue, {
          includeMetadata: true,
          ignoreStartAfter: true,
        });
        job = next!;
      }
    }
    expect(scanner).toHaveBeenCalledTimes(3);
    expect((await db.select().from(scanRuns)).map((row) => row.status)).toEqual(
      ['failed', 'failed', 'failed'],
    );
    expect(await boss.fetch(scanQueue)).toEqual([]);
  });

  it('recovers after a process dies following claim and attempt creation', async () => {
    const [target] = await db.select().from(scanTargets).limit(1);
    const id = await boss.send(
      scanQueue,
      { targetId: target!.id },
      { singletonKey: target!.id },
    );
    const child = promisify(execFile)(
      process.execPath,
      [
        '--import',
        'tsx',
        '--input-type=module',
        '-e',
        `
      import { createQueue, scanQueue } from './src/worker/queue.ts';
      import { loadConfig } from './src/config.ts';
      import { connectDatabase } from './src/db/client.ts';
      import { beginScan } from './src/db/scans.ts';
      const config = loadConfig();
      const boss = createQueue(config);
      await boss.start();
      const [job] = await boss.fetch(scanQueue);
      const { db } = connectDatabase(config.databaseUrl);
      await beginScan(db, process.env.IMAGE_ID, 'linux/amd64', job);
      console.log('claimed');
      await new Promise(() => {});
    `,
      ],
      {
        env: {
          ...process.env,
          DATABASE_URL: process.env.TEST_DATABASE_URL,
          IMAGE_ID: target!.imageId,
        },
        timeout: 10000,
      },
    );
    let output = '';
    child.child.stdout?.on('data', (chunk) => {
      output += String(chunk);
    });
    const exited = child.catch(() => undefined);
    try {
      await vi.waitFor(() => expect(output).toContain('claimed'), {
        timeout: 5000,
      });
      child.child.kill('SIGKILL');
      await exited;
      // Advance only this test job's lease, avoiding a 30-second wall-clock wait.
      await pool.query(
        "UPDATE pgboss.job SET heartbeat_on = now() - interval '5 minutes', started_on = now() - interval '1 hour' WHERE id = $1",
        [id],
      );
      await vi.waitFor(
        async () => {
          await boss.supervise(scanQueue);
          expect((await boss.findJobs(scanQueue, { id: id! }))[0]!.state).toBe(
            'retry',
          );
        },
        { timeout: 7000, interval: 100 },
      );
      const [job] = await boss.fetch<ScanJob>(scanQueue, {
        includeMetadata: true,
        ignoreStartAfter: true,
      });
      expect(job!.retryCount).toBe(1);
      await processScanJob(
        db,
        boss,
        config,
        logger,
        job!,
        signal,
        async () => fixture,
      );
      expect(
        (await db.select().from(scanRuns)).map((row) => row.status).sort(),
      ).toEqual(['failed', 'succeeded']);
      expect(await db.select().from(findings)).toHaveLength(
        fixture.findings.length,
      );
    } finally {
      if (child.child.exitCode === null && child.child.signalCode === null)
        child.child.kill('SIGKILL');
      await exited;
    }
  }, 15000);

  it('fences a late worker and makes replay after atomic acknowledgement harmless', async () => {
    const old = await firstJob();
    const gate = deferred();
    const stale = processScanJob(
      db,
      boss,
      config,
      logger,
      old,
      signal,
      async () => {
        await gate.promise;
        return fixture;
      },
    );
    // Install a rejection handler immediately while the competing attempt runs.
    const staleOutcome = stale.catch((error) => error);
    await vi.waitFor(async () =>
      expect(await db.select().from(scanRuns)).toHaveLength(1),
    );
    await boss.fail(scanQueue, old, { error: 'Simulated lost lease' });
    const [current] = await boss.fetch<ScanJob>(scanQueue, {
      ignoreStartAfter: true,
    });
    await processScanJob(
      db,
      boss,
      config,
      logger,
      current!,
      signal,
      async () => ({ ...fixture, imageDigest: 'new-digest' }),
    );
    gate.release();
    expect(await staleOutcome).toBeInstanceOf(LostClaimError);
    const scanner = vi.fn(async () => fixture);
    await expect(
      processScanJob(db, boss, config, logger, current!, signal, scanner),
    ).rejects.toBeInstanceOf(LostClaimError);
    expect(scanner).not.toHaveBeenCalled();
    const runs = await db
      .select()
      .from(scanRuns)
      .where(eq(scanRuns.status, 'succeeded'));
    expect(runs).toHaveLength(1);
    expect(runs[0]!.imageDigest).toBe('new-digest');
    expect(await db.select().from(findings)).toHaveLength(
      fixture.findings.length,
    );
    expect((await boss.findJobs(scanQueue, { id: old.id }))[0]!.state).toBe(
      'completed',
    );
  });

  it('reconciles expired final attempts without failing another active owner', async () => {
    await boss.updateQueue(scanQueue, { retryLimit: 0 });
    await enqueueDueTargets(db, boss, config);
    const jobs = await boss.fetch<ScanJob>(scanQueue, { batchSize: 2 });
    const gates = jobs.map(() => deferred());
    const outcomes = jobs.map((job, i) =>
      processScanJob(db, boss, config, logger, job, signal, async () => {
        await gates[i]!.promise;
        return fixture;
      }).catch((error) => error),
    );
    await vi.waitFor(async () =>
      expect(await db.select().from(scanRuns)).toHaveLength(2),
    );
    await boss.fail(scanQueue, jobs[0]!, { error: 'Expired' });
    await reconcileAttempts(db, boss);
    expect(
      await db
        .select()
        .from(scanRuns)
        .where(
          and(eq(scanRuns.jobId, jobs[1]!.id), eq(scanRuns.status, 'running')),
        ),
    ).toHaveLength(1);
    for (const gate of gates) gate.release();
    expect((await Promise.all(outcomes))[0]).toBeInstanceOf(LostClaimError);
    expect(
      (await db.select().from(scanRuns)).map((row) => row.status).sort(),
    ).toEqual(['failed', 'succeeded']);
  });
});
