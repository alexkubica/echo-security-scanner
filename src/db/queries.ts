import {
  and,
  asc,
  count,
  countDistinct,
  desc,
  eq,
  getTableColumns,
  inArray,
  max,
  sql,
} from 'drizzle-orm';
import { severities, type Severity } from '../domain.js';
import type { Database, DatabaseSession } from './client.js';
import { cves, findings, images, scanRuns, scanTargets } from './schema.js';

// PostgreSQL expressions stay small; Drizzle owns the query structure and types.
const severityRank = sql<number>`array_position(ARRAY['UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL']::text[], ${findings.severity}::text) - 1`;
function currentResults(db: DatabaseSession, platform: string) {
  const scans = db.$with('current_scans').as(
    db
      .selectDistinctOn([scanRuns.imageId])
      .from(scanRuns)
      .where(
        and(eq(scanRuns.status, 'succeeded'), eq(scanRuns.platform, platform)),
      )
      .orderBy(scanRuns.imageId, desc(scanRuns.startedAt), desc(scanRuns.id)),
  );
  const rows = db.$with('current_findings').as(
    db
      .select({
        ...getTableColumns(findings),
        imageId: scans.imageId,
        rank: severityRank.as('severity_rank'),
      })
      .from(findings)
      .innerJoin(scans, eq(scans.id, findings.scanId)),
  );
  return { scans, rows };
}
const packageFields = {
  packageName: findings.packageName,
  installedVersion: findings.installedVersion,
  fixedVersion: findings.fixedVersion,
  ecosystem: findings.ecosystem,
  target: findings.target,
  severity: findings.severity,
  severitySource: findings.severitySource,
};
const packageOrder = [
  asc(findings.packageName),
  asc(findings.installedVersion),
  asc(findings.target),
  asc(findings.packageIdentity),
  asc(findings.ecosystem),
];
const snapshot = {
  isolationLevel: 'repeatable read',
  accessMode: 'read only',
} as const;
function fromRank(rank: number): Severity {
  return severities[rank] ?? 'UNKNOWN';
}

export async function listImages(db: Database, platform = 'linux/amd64') {
  return db.transaction(async (tx) => {
    const { scans, rows } = currentResults(tx, platform);
    const effective = tx.$with('effective').as(
      tx
        .select({
          imageId: rows.imageId,
          cveId: rows.cveId,
          rank: max(rows.rank).mapWith(Number).as('rank'),
        })
        .from(rows)
        .groupBy(rows.imageId, rows.cveId),
    );
    const latest = tx
      .$with('latest_attempts')
      .as(
        tx
          .selectDistinctOn([scanRuns.imageId])
          .from(scanRuns)
          .where(eq(scanRuns.platform, platform))
          .orderBy(
            scanRuns.imageId,
            desc(scanRuns.startedAt),
            desc(scanRuns.id),
          ),
      );
    const summaries = await tx
      .with(scans, rows, effective)
      .select({
        imageId: effective.imageId,
        rank: effective.rank,
        total: count(),
      })
      .from(effective)
      .groupBy(effective.imageId, effective.rank);
    const result = await tx
      .with(scans, latest)
      .select({
        id: images.id,
        name: images.name,
        tag: images.tag,
        platform: scanTargets.platform,
        nextScanAt: scanTargets.nextScanAt,
        scan: {
          id: scans.id,
          finishedAt: scans.finishedAt,
          imageDigest: scans.imageDigest,
          platform: scans.platform,
        },
        latestAttempt: {
          id: latest.id,
          status: latest.status,
          startedAt: latest.startedAt,
          finishedAt: latest.finishedAt,
          error: latest.error,
        },
      })
      .from(images)
      .innerJoin(
        scanTargets,
        and(
          eq(scanTargets.imageId, images.id),
          eq(scanTargets.platform, platform),
        ),
      )
      .leftJoin(scans, eq(scans.imageId, images.id))
      .leftJoin(latest, eq(latest.imageId, images.id))
      .orderBy(images.name, images.tag);
    return result.map(({ id, ...row }) => {
      if (!row.scan) return { ...row, totalCves: null, counts: null };
      const counts: Record<Severity, number> = {
        UNKNOWN: 0,
        LOW: 0,
        MEDIUM: 0,
        HIGH: 0,
        CRITICAL: 0,
      };
      for (const summary of summaries)
        if (summary.imageId === id)
          counts[fromRank(summary.rank)] = summary.total;
      return {
        ...row,
        counts,
        totalCves: Object.values(counts).reduce((a, b) => a + b, 0),
      };
    });
  }, snapshot);
}

export type Page = { limit: number; offset: number };
export const defaultPage: Page = { limit: 100, offset: 0 };
function pagination(page: Page, total: number) {
  const next = page.offset + page.limit;
  return {
    limit: page.limit,
    offset: page.offset,
    total,
    nextOffset: next < total ? next : null,
  };
}

export async function listCves(
  db: Database,
  severity?: Severity,
  page = defaultPage,
  platform = 'linux/amd64',
) {
  return db.transaction(async (tx) => {
    const { scans, rows } = currentResults(tx, platform);
    const rank = max(rows.rank).mapWith(Number);
    const aggregated = tx.$with('aggregated').as(
      tx
        .select({
          id: cves.id,
          title: cves.title,
          description: cves.description,
          rank: rank.as('rank'),
          affectedImages: countDistinct(rows.imageId).as('affected_images'),
        })
        .from(rows)
        .innerJoin(cves, eq(cves.id, rows.cveId))
        .groupBy(cves.id)
        .having(
          severity === undefined
            ? undefined
            : eq(rank, severities.indexOf(severity)),
        ),
    );
    const [total] = await tx
      .with(scans, rows, aggregated)
      .select({ value: count() })
      .from(aggregated);
    const result = await tx
      .with(scans, rows, aggregated)
      .select()
      .from(aggregated)
      .orderBy(aggregated.id)
      .limit(page.limit)
      .offset(page.offset);
    return {
      cves: result.map(({ rank, ...row }) => ({
        ...row,
        severity: fromRank(rank),
      })),
      pagination: pagination(page, total!.value),
    };
  }, snapshot);
}

export async function imageCves(
  db: Database,
  name: string,
  tag: string,
  severity?: Severity,
  page = defaultPage,
  platform = 'linux/amd64',
) {
  return db.transaction(async (tx) => {
    const [image] = await tx
      .select({ id: images.id })
      .from(images)
      .innerJoin(
        scanTargets,
        and(
          eq(scanTargets.imageId, images.id),
          eq(scanTargets.platform, platform),
        ),
      )
      .where(and(eq(images.name, name), eq(images.tag, tag)));
    if (!image) return null;
    const [scan] = await tx
      .select()
      .from(scanRuns)
      .where(
        and(
          eq(scanRuns.imageId, image.id),
          eq(scanRuns.platform, platform),
          eq(scanRuns.status, 'succeeded'),
        ),
      )
      .orderBy(desc(scanRuns.startedAt), desc(scanRuns.id))
      .limit(1);
    if (!scan)
      return {
        image: { name, tag, platform },
        scan: null,
        cves: [],
        pagination: pagination(page, 0),
      };
    const rank = max(severityRank).mapWith(Number);
    const matching = tx.$with('matching').as(
      tx
        .select({ id: findings.cveId })
        .from(findings)
        .where(eq(findings.scanId, scan.id))
        .groupBy(findings.cveId)
        .having(
          severity === undefined
            ? undefined
            : eq(rank, severities.indexOf(severity)),
        ),
    );
    const [total] = await tx
      .with(matching)
      .select({ value: count() })
      .from(matching);
    const selected = await tx
      .with(matching)
      .select()
      .from(matching)
      .orderBy(matching.id)
      .limit(page.limit)
      .offset(page.offset);
    const rows = await tx
      .select({
        id: cves.id,
        title: cves.title,
        description: cves.description,
        ...packageFields,
      })
      .from(findings)
      .innerJoin(cves, eq(cves.id, findings.cveId))
      .where(
        and(
          eq(findings.scanId, scan.id),
          inArray(
            findings.cveId,
            selected.map((row) => row.id),
          ),
        ),
      )
      .orderBy(cves.id, ...packageOrder);
    type Entry = {
      id: string;
      title: string;
      description: string;
      severity: Severity;
      packages: Omit<(typeof rows)[number], 'id' | 'title' | 'description'>[];
    };
    const grouped = new Map<string, Entry>();
    for (const { id, title, description, ...pkg } of rows) {
      const entry = grouped.get(id) ?? {
        id,
        title,
        description,
        severity: 'UNKNOWN',
        packages: [],
      };
      if (severities.indexOf(pkg.severity) > severities.indexOf(entry.severity))
        entry.severity = pkg.severity;
      entry.packages.push(pkg);
      grouped.set(id, entry);
    }
    return {
      image: { name, tag, platform },
      scan: {
        id: scan.id,
        finishedAt: scan.finishedAt,
        imageDigest: scan.imageDigest,
        platform: scan.platform,
      },
      cves: [...grouped.values()],
      pagination: pagination(page, total!.value),
    };
  }, snapshot);
}

export async function cveImages(
  db: Database,
  cveId: string,
  platform = 'linux/amd64',
) {
  const { scans } = currentResults(db, platform);
  const rows = await db
    .with(scans)
    .select({
      name: images.name,
      tag: images.tag,
      scanId: scans.id,
      finishedAt: scans.finishedAt,
      imageDigest: scans.imageDigest,
      platform: scans.platform,
      title: cves.title,
      description: cves.description,
      ...packageFields,
    })
    .from(findings)
    .innerJoin(scans, eq(scans.id, findings.scanId))
    .innerJoin(images, eq(images.id, scans.imageId))
    .innerJoin(cves, eq(cves.id, findings.cveId))
    .where(eq(findings.cveId, cveId))
    .orderBy(images.name, images.tag, ...packageOrder);
  const first = rows[0];
  if (!first) return null;
  type Package = Omit<
    (typeof rows)[number],
    | 'name'
    | 'tag'
    | 'scanId'
    | 'finishedAt'
    | 'imageDigest'
    | 'platform'
    | 'title'
    | 'description'
  >;
  const grouped = new Map<
    string,
    {
      name: string;
      tag: string;
      scan: {
        id: string;
        finishedAt: Date | null;
        imageDigest: string | null;
        platform: string;
      };
      packages: Package[];
    }
  >();
  let rank = 0;
  for (const {
    name,
    tag,
    scanId,
    finishedAt,
    imageDigest,
    platform,
    title: _title,
    description: _description,
    ...pkg
  } of rows) {
    const entry = grouped.get(scanId) ?? {
      name,
      tag,
      scan: { id: scanId, finishedAt, imageDigest, platform },
      packages: [],
    };
    entry.packages.push(pkg);
    grouped.set(scanId, entry);
    rank = Math.max(rank, severities.indexOf(pkg.severity));
  }
  return {
    cve: {
      id: cveId,
      title: first.title,
      description: first.description,
      severity: fromRank(rank),
    },
    images: [...grouped.values()],
  };
}
