import { eq } from 'drizzle-orm';
import { createApp } from '../../src/api/app.js';
import { beginScan, completeScan } from '../../src/db/scans.js';
import { pino } from 'pino';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';
import { loadConfig } from '../../src/config.js';
import {
  images,
  scanReports,
  scanRuns,
  scanTargets,
} from '../../src/db/schema.js';
import { ScanError } from '../../src/scanner/trivy.js';
import {
  configureQueues,
  createQueue,
  scanQueue,
  dispatchQueue,
  maintenanceQueue,
  type ScanJob,
} from '../../src/worker/queue.js';
import { enqueueDueTargets } from '../../src/worker/scheduler.js';
import { processScanJob } from '../../src/worker/scan-job.js';
import { scanImage } from '../../src/scanner/trivy.js';
import { db, pool, fixture } from './database.js';

const config = loadConfig({
  DATABASE_URL: process.env.TEST_DATABASE_URL,
  SCAN_RETRY_LIMIT: '0',
});
const logger = pino({ level: 'silent' });

const boss = createQueue(config);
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
});
afterAll(async () => {
  await boss.stop();
});

async function runBatch(
  database: typeof db,
  settings: typeof config,
  log: typeof logger,
  signal: AbortSignal,
  scanner = scanImage,
) {
  await enqueueDueTargets(database, boss, settings);
  const result = { succeeded: 0, failed: 0 };
  while (!signal.aborted) {
    const [job] = await boss.fetch<ScanJob>(scanQueue);
    if (!job) break;
    const outcome = await processScanJob(
      database,
      boss,
      settings,
      log,
      job,
      signal,
      scanner,
    );
    result.succeeded += outcome.succeeded;
    result.failed += outcome.failed;
  }
  return result;
}

describe('managed worker failure handling', () => {
  it('reports a failed one-shot batch through its exit code', async () => {
    await expect(
      promisify(execFile)(
        process.execPath,
        ['--import', 'tsx', 'src/worker/main.ts', '--once'],
        {
          env: {
            ...process.env,
            DATABASE_URL: process.env.TEST_DATABASE_URL,
            TRIVY_PATH: `/missing-trivy-${randomUUID()}`,
            SCAN_RETRY_LIMIT: '0',
          },
          timeout: 20000,
        },
      ),
    ).rejects.toMatchObject({ code: 1 });
    const attempts = await db.select().from(scanRuns);
    expect(attempts).toHaveLength(10);
    expect(attempts.every((attempt) => attempt.status === 'failed')).toBe(true);
  }, 25000);

  it('runs two worker processes together and shuts down cleanly', async () => {
    await db
      .update(scanTargets)
      .set({ nextScanAt: new Date(Date.now() + 60_000) });
    const workers = [0, 1].map(() =>
      promisify(execFile)(
        process.execPath,
        ['--import', 'tsx', 'src/worker/main.ts'],
        {
          env: { ...process.env, DATABASE_URL: process.env.TEST_DATABASE_URL },
          timeout: 15000,
        },
      ),
    );
    const output = ['', ''];
    workers.forEach((worker, index) =>
      worker.child.stdout?.on('data', (chunk) => {
        output[index] += String(chunk);
      }),
    );
    const outcomes = workers.map((worker) =>
      worker.then(
        (result) => ({ ...result, code: 0 }),
        (error: { code: number; stdout: string }) => error,
      ),
    );
    try {
      await vi.waitFor(
        () => {
          expect(output.every((text) => text.includes('Worker ready'))).toBe(
            true,
          );
        },
        { timeout: 8000 },
      );
      for (const worker of workers) worker.child.kill('SIGTERM');
      for (const outcome of await Promise.all(outcomes))
        expect(outcome.code).toBe(0);
    } finally {
      for (const worker of workers)
        if (worker.child.exitCode === null && worker.child.signalCode === null)
          worker.child.kill('SIGKILL');
      await Promise.all(outcomes);
    }
  }, 20000);
  it('exits with failure after a worker database connection is terminated', async () => {
    await db
      .update(scanTargets)
      .set({ nextScanAt: new Date(Date.now() + 60_000) });
    const url = new URL(process.env.TEST_DATABASE_URL!);
    const application = `worker-loss-${randomUUID()}`;
    url.searchParams.set('application_name', application);
    const worker = promisify(execFile)(
      process.execPath,
      ['--import', 'tsx', 'src/worker/main.ts'],
      {
        env: { ...process.env, DATABASE_URL: url.href },
        timeout: 10000,
      },
    );
    let output = '';
    worker.child.stdout?.on('data', (chunk) => {
      output += String(chunk);
    });
    const outcome = worker.then(
      () => ({ code: 0 }),
      (error: { code: number }) => error,
    );
    try {
      await vi.waitFor(() => expect(output).toContain('Worker ready'), {
        timeout: 5000,
      });
      await pool.query(
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1',
        [application],
      );
      expect((await outcome).code).toBe(1);
      expect(output).toContain('Worker database or queue failed');
    } finally {
      if (worker.child.exitCode === null && worker.child.signalCode === null)
        worker.child.kill('SIGKILL');
      await outcome;
    }
  }, 15000);

  it('isolates failures, records every attempt, and does not rescan images before due', async () => {
    const scanner = vi.fn(async (reference: string) => {
      if (reference === 'nginx:1.19') throw new Error('Image not found');
      return fixture;
    });
    const signal = new AbortController().signal;
    expect(await runBatch(db, config, logger, signal, scanner)).toEqual({
      succeeded: 9,
      failed: 1,
    });
    expect(scanner).toHaveBeenCalledTimes(10);
    expect(await db.select().from(scanRuns)).toHaveLength(10);
    expect(await runBatch(db, config, logger, signal, scanner)).toEqual({
      succeeded: 0,
      failed: 0,
    });
    expect(scanner).toHaveBeenCalledTimes(10);
  });

  it('retains raw reports from both successful scans and parser failures', async () => {
    const scanner = vi.fn(async (reference: string) => {
      if (reference === 'nginx:1.19')
        throw new ScanError('Malformed JSON', '{oops');
      return { ...fixture, rawReport: '{"original":true}' };
    });
    expect(
      await runBatch(db, config, logger, new AbortController().signal, scanner),
    ).toEqual({ succeeded: 9, failed: 1 });
    const reports = await db.select().from(scanReports);
    expect(reports).toHaveLength(10);
    expect(reports.filter((r) => r.content === '{oops')).toHaveLength(1);
  });

  it('keeps SQL and parameter values out of persistence failure status and logs', async () => {
    const [image] = await db
      .select()
      .from(images)
      .where(eq(images.name, 'nginx'));
    const prior = await beginScan(db, image!.id, config.scanPlatform);
    await completeScan(db, prior.id, fixture);
    await db
      .update(scanTargets)
      .set({ nextScanAt: new Date(0) })
      .where(eq(scanTargets.imageId, image!.id));
    const marker = 'package-value-that-must-not-leak';
    const duplicate = { ...fixture.findings[0]!, packageName: marker };
    const scanner = async (reference: string) =>
      reference === 'nginx:1.19'
        ? {
            ...fixture,
            findings: [duplicate, duplicate],
            rawReport: '{"retained":"original"}',
          }
        : fixture;
    let logs = '';
    const recordingLogger = pino(
      { level: 'info' },
      {
        write: (line: string) => {
          logs += line;
        },
      },
    );
    expect(
      await runBatch(
        db,
        config,
        recordingLogger,
        new AbortController().signal,
        scanner,
      ),
    ).toEqual({ succeeded: 9, failed: 1 });
    const app = createApp(db, 'silent');
    try {
      const response = await app.inject('/api/images');
      const summary = response
        .json()
        .images.find((entry: { name: string }) => entry.name === 'nginx');
      expect(summary.scan.id).toBe(prior.id);
      expect(summary.latestAttempt).toMatchObject({
        status: 'failed',
        error: 'Database operation failed (23505)',
      });
      expect(response.body).not.toContain(marker);
      expect(logs).not.toContain(marker);
      expect(logs).not.toContain('insert into');
      const [report] = await db
        .select()
        .from(scanReports)
        .where(eq(scanReports.scanId, summary.latestAttempt.id));
      expect(report?.content).toBe('{"retained":"original"}');
    } finally {
      await app.close();
    }
  });

  it.each(['report', 'diagnostic', 'both'])(
    'continues after NUL bytes in scanner %s',
    async (location) => {
      const nul = String.fromCharCode(0);
      const rawReport = location === 'diagnostic' ? '{oops' : '{' + nul;
      const message =
        location === 'report' ? 'Invalid JSON' : 'Invalid JSON: ' + nul;
      const scanner = async (reference: string) => {
        if (reference === 'nginx:1.19') throw new ScanError(message, rawReport);
        return fixture;
      };
      expect(
        await runBatch(
          db,
          config,
          logger,
          new AbortController().signal,
          scanner,
        ),
      ).toEqual({ succeeded: 9, failed: 1 });
      const attempts = await db.select().from(scanRuns);
      const failure = attempts.find((attempt) => attempt.status === 'failed');
      expect(attempts).toHaveLength(10);
      expect(failure?.error).not.toContain(nul);
      const reports = await db.select().from(scanReports);
      if (location === 'diagnostic') {
        expect(failure?.error).toBe('Invalid JSON: [NUL]');
        expect(reports).toEqual([{ scanId: failure!.id, content: rawReport }]);
      } else {
        expect(failure?.error).toContain(
          'Raw report not retained: contains NUL bytes.',
        );
        expect(reports).toHaveLength(0);
      }
    },
  );

  it('records cancellation and stops starting new images after shutdown', async () => {
    const controller = new AbortController();
    const scanner = vi.fn(async () => {
      controller.abort();
      throw new Error('Cancelled');
    });
    expect(
      await runBatch(db, config, logger, controller.signal, scanner),
    ).toEqual({ succeeded: 0, failed: 1 });
    expect(scanner).toHaveBeenCalledTimes(1);
    expect((await db.select().from(scanRuns))[0]?.status).toBe('failed');
  });
});
