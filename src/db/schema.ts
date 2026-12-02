import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  integer,
  pgEnum,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { severities } from '../domain.js';

export const severity = pgEnum('severity', severities);
export const scanStatus = pgEnum('scan_status', [
  'running',
  'succeeded',
  'failed',
]);

export const images = pgTable(
  'images',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    name: text('name').notNull(),
    tag: text('tag').notNull(),
  },
  (table) => [uniqueIndex('images_reference_idx').on(table.name, table.tag)],
);

export const scanTargets = pgTable(
  'scan_targets',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    imageId: uuid('image_id')
      .notNull()
      .references(() => images.id),
    platform: text('platform').notNull(),
    nextScanAt: timestamp('next_scan_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    uniqueIndex('scan_targets_image_platform_idx').on(
      table.imageId,
      table.platform,
    ),
  ],
);

export const scanRuns = pgTable(
  'scan_runs',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    imageId: uuid('image_id')
      .notNull()
      .references(() => images.id),
    status: scanStatus('status').notNull().default('running'),
    startedAt: timestamp('started_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    finishedAt: timestamp('finished_at', { withTimezone: true }),
    error: text('error'),
    imageDigest: text('image_digest'),
    platform: text('platform').notNull(),
    jobId: uuid('job_id'),
    jobAttempt: integer('job_attempt'),
  },
  (table) => [
    foreignKey({
      columns: [table.imageId, table.platform],
      foreignColumns: [scanTargets.imageId, scanTargets.platform],
      name: 'scan_runs_target_fk',
    }),
    index('scan_runs_latest_idx').on(
      table.imageId,
      table.platform,
      table.startedAt,
    ),
    uniqueIndex('scan_runs_job_attempt_idx').on(table.jobId, table.jobAttempt),
    uniqueIndex('scan_runs_one_running_idx')
      .on(table.imageId, table.platform)
      .where(sql`${table.status} = 'running'`),
    check(
      'scan_runs_completion_check',
      sql`(${table.status} = 'running' AND ${table.finishedAt} IS NULL) OR (${table.status} <> 'running' AND ${table.finishedAt} IS NOT NULL)`,
    ),
  ],
);

export const cves = pgTable('cves', {
  id: text('id').primaryKey(),
  title: text('title').notNull(),
  description: text('description').notNull(),
});

// Separate from queryable findings; text preserves even a malformed JSON report.
export const scanReports = pgTable('scan_reports', {
  scanId: uuid('scan_id')
    .primaryKey()
    .references(() => scanRuns.id, { onDelete: 'cascade' }),
  content: text('content').notNull(),
});

export const findings = pgTable(
  'findings',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scanRuns.id, { onDelete: 'cascade' }),
    cveId: text('cve_id')
      .notNull()
      .references(() => cves.id),
    packageName: text('package_name').notNull(),
    installedVersion: text('installed_version').notNull(),
    fixedVersion: text('fixed_version'),
    ecosystem: text('ecosystem').notNull(),
    target: text('target').notNull(),
    packageIdentity: text('package_identity').notNull(),
    severity: severity('severity').notNull(),
    severitySource: text('severity_source'),
  },
  (table) => [
    uniqueIndex('findings_occurrence_idx').on(
      table.scanId,
      table.cveId,
      table.ecosystem,
      table.target,
      table.packageIdentity,
    ),
    index('findings_cve_idx').on(table.cveId),
  ],
);

export type Image = typeof images.$inferSelect;
export type ScanRun = typeof scanRuns.$inferSelect;
