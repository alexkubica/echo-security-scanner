import { pino } from 'pino';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { images, scanReports, scanRuns } from '../../src/db/schema.js';
import { ScanError } from '../../src/scanner/trivy.js';
import { runCycle } from '../../src/worker/cycle.js';
import { db, pool, fixture } from './database.js';

const config = loadConfig({ DATABASE_URL: process.env.TEST_DATABASE_URL });
const logger = pino({ level: 'silent' });

describe('scheduled scan cycle', () => {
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
          },
          timeout: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 1 });
    const attempts = await db.select().from(scanRuns);
    expect(attempts).toHaveLength(10);
    expect(attempts.every((attempt) => attempt.status === 'failed')).toBe(true);
  });

  it.each(['SIGTERM', 'connection loss'] as const)(
    'exits with the correct status after %s',
    async (reason) => {
      await db
        .update(images)
        .set({ nextScanAt: new Date(Date.now() + 60_000) });
      const applicationName = `worker-test-${randomUUID()}`;
      const url = new URL(process.env.TEST_DATABASE_URL!);
      url.searchParams.set('application_name', applicationName);
      const worker = promisify(execFile)(
        process.execPath,
        ['--import', 'tsx', 'src/worker/main.ts'],
        {
          env: { ...process.env, DATABASE_URL: url.href },
          timeout: 8000,
        },
      );
      const exited = worker.then(
        ({ stdout }) => ({ code: 0, stdout }),
        (error: { code: number; stdout: string }) => error,
      );
      try {
        const pid = await vi.waitFor(
          async () => {
            const result = await pool.query<{ pid: number }>(
              `SELECT a.pid FROM pg_stat_activity a JOIN pg_locks l ON l.pid = a.pid
               WHERE a.application_name = $1 AND l.locktype = 'advisory' AND l.granted`,
              [applicationName],
            );
            expect(result.rows).toHaveLength(1);
            return result.rows[0]!.pid;
          },
          { timeout: 3000 },
        );
        if (reason === 'SIGTERM') worker.child.kill('SIGTERM');
        else await pool.query('SELECT pg_terminate_backend($1)', [pid]);

        const result = await exited;
        expect(result.code).toBe(reason === 'SIGTERM' ? 0 : 1);
        if (reason === 'connection loss')
          expect(result.stdout).toContain('Worker database connection failed');
      } finally {
        if (worker.child.exitCode === null && worker.child.signalCode === null)
          worker.child.kill('SIGKILL');
        await exited;
      }
    },
    10_000,
  );

  it('refuses to start a second worker while the session lock is held', async () => {
    const owner = await pool.connect();
    try {
      await owner.query('SELECT pg_advisory_lock(762013)');
      await expect(
        promisify(execFile)(
          process.execPath,
          ['--import', 'tsx', 'src/worker/main.ts', '--once'],
          {
            env: {
              ...process.env,
              DATABASE_URL: process.env.TEST_DATABASE_URL,
            },
            timeout: 5000,
          },
        ),
      ).rejects.toMatchObject({
        code: 1,
        stdout: expect.stringContaining('Another worker already owns'),
      });
    } finally {
      await owner.query('SELECT pg_advisory_unlock(762013)');
      owner.release();
    }
  });
  it('isolates failures, records every attempt, and does not rescan images before due', async () => {
    const scanner = vi.fn(async (reference: string) => {
      if (reference === 'nginx:1.19') throw new Error('Image not found');
      return fixture;
    });
    const signal = new AbortController().signal;
    expect(await runCycle(db, config, logger, signal, scanner)).toEqual({
      succeeded: 9,
      failed: 1,
    });
    expect(scanner).toHaveBeenCalledTimes(10);
    expect(await db.select().from(scanRuns)).toHaveLength(10);
    expect(await runCycle(db, config, logger, signal, scanner)).toEqual({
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
      await runCycle(db, config, logger, new AbortController().signal, scanner),
    ).toEqual({ succeeded: 9, failed: 1 });
    const reports = await db.select().from(scanReports);
    expect(reports).toHaveLength(10);
    expect(reports.filter((r) => r.content === '{oops')).toHaveLength(1);
  });

  it('records cancellation and stops starting new images after shutdown', async () => {
    const controller = new AbortController();
    const scanner = vi.fn(async () => {
      controller.abort();
      throw new Error('Cancelled');
    });
    expect(
      await runCycle(db, config, logger, controller.signal, scanner),
    ).toEqual({ succeeded: 0, failed: 1 });
    expect(scanner).toHaveBeenCalledTimes(1);
    expect((await db.select().from(scanRuns))[0]?.status).toBe('failed');
  });
});
