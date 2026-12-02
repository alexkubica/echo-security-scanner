import { fileURLToPath } from 'node:url';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { loadConfig } from '../config.js';
import { connectDatabase } from './client.js';
import { seedImages } from './scans.js';

const config = loadConfig();
const { db, pool } = connectDatabase(
  config.databaseUrl,
  config.databaseQueryTimeoutMs,
);
try {
  await migrate(db, {
    migrationsFolder: fileURLToPath(new URL('../../drizzle', import.meta.url)),
  });
  await seedImages(db, config.scanPlatforms);
  console.log('Migrations applied and assignment images seeded.');
} finally {
  await pool.end();
}
