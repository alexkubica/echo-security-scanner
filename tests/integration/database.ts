import { readFileSync } from 'node:fs';
import { sql } from 'drizzle-orm';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { afterAll, beforeAll, beforeEach } from 'vitest';
import { connectDatabase } from '../../src/db/client.js';
import { seedImages } from '../../src/db/scans.js';
import { parseReport } from '../../src/scanner/parse-report.js';

const url = process.env.TEST_DATABASE_URL;
if (!url || !new URL(url).pathname.endsWith('_test')) {
  throw new Error(
    'Set TEST_DATABASE_URL to a dedicated database whose name ends in _test',
  );
}
export const { db, pool } = connectDatabase(url);
export const fixture = parseReport(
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
