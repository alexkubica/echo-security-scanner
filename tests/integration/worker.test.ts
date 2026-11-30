import { pino } from 'pino';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../src/config.js';
import { scanRuns } from '../../src/db/schema.js';
import { runCycle } from '../../src/worker/cycle.js';
import { db, fixture } from './database.js';

const config = loadConfig({ DATABASE_URL: process.env.TEST_DATABASE_URL });
const logger = pino({ level: 'silent' });

describe('scheduled scan cycle', () => {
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
