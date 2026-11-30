import { pino } from 'pino';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { scanRuns } from '../../src/db/schema.js';
import { runCycle } from '../../src/worker/cycle.js';
import { db, pool, fixture } from './database.js';

const config = loadConfig({ DATABASE_URL: process.env.TEST_DATABASE_URL });
const logger = pino({ level: 'silent' });

describe('scheduled scan cycle', () => {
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
