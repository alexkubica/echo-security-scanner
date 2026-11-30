import { and, asc, desc, eq, inArray, sql } from 'drizzle-orm';
import { severities, type Severity } from '../domain.js';
import type { Database } from './client.js';
import { cves, findings, images, scanRuns } from './schema.js';

// Every global query uses the same definition of current results.
const currentResults = sql`
  WITH current_scans AS (
    SELECT DISTINCT ON (image_id) * FROM scan_runs
    WHERE status = 'succeeded'
    ORDER BY image_id, started_at DESC, id DESC
  ), current_findings AS (
    SELECT f.*, s.image_id,
      array_position(ARRAY['UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'], f.severity::text) - 1 AS severity_rank
    FROM findings f JOIN current_scans s ON s.id = f.scan_id
  )`;

const packageFields = {
  packageName: findings.packageName,
  installedVersion: findings.installedVersion,
  fixedVersion: findings.fixedVersion,
  ecosystem: findings.ecosystem,
  target: findings.target,
  severity: findings.severity,
  severitySource: findings.severitySource,
};

function fromRank(rank: number): Severity {
  return severities[rank] ?? 'UNKNOWN';
}

export async function listImages(db: Database) {
  const result = await db.execute<{
    name: string;
    tag: string;
    scan: object | null;
    latestAttempt: object | null;
    totalCves: number | null;
    counts: Record<Severity, number> | null;
  }>(sql`${currentResults}, effective AS (
      SELECT image_id, cve_id, MAX(severity_rank) AS rank
      FROM current_findings GROUP BY image_id, cve_id
    ), latest_attempts AS (
      SELECT DISTINCT ON (image_id) * FROM scan_runs ORDER BY image_id, started_at DESC, id DESC
    )
    SELECT i.name, i.tag,
      CASE WHEN s.id IS NULL THEN NULL ELSE jsonb_build_object(
        'id', s.id, 'finishedAt', s.finished_at, 'imageDigest', s.image_digest, 'platform', s.platform
      ) END AS scan,
      CASE WHEN a.id IS NULL THEN NULL ELSE jsonb_build_object(
        'id', a.id, 'status', a.status, 'startedAt', a.started_at, 'finishedAt', a.finished_at, 'error', a.error
      ) END AS "latestAttempt",
      CASE WHEN s.id IS NULL THEN NULL ELSE COUNT(e.cve_id)::int END AS "totalCves",
      CASE WHEN s.id IS NULL THEN NULL ELSE jsonb_build_object(
        'UNKNOWN', COUNT(e.cve_id) FILTER (WHERE rank = 0),
        'LOW', COUNT(e.cve_id) FILTER (WHERE rank = 1),
        'MEDIUM', COUNT(e.cve_id) FILTER (WHERE rank = 2),
        'HIGH', COUNT(e.cve_id) FILTER (WHERE rank = 3),
        'CRITICAL', COUNT(e.cve_id) FILTER (WHERE rank = 4)
      ) END AS counts
    FROM images i
    LEFT JOIN current_scans s ON s.image_id = i.id
    LEFT JOIN latest_attempts a ON a.image_id = i.id
    LEFT JOIN effective e ON e.image_id = i.id
    GROUP BY i.id, s.id, s.finished_at, s.image_digest, s.platform,
      a.id, a.status, a.started_at, a.finished_at, a.error
    ORDER BY i.name, i.tag`);
  return result.rows;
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
) {
  const aggregated = sql`${currentResults}, aggregated AS (
    SELECT c.id, c.title, c.description, MAX(f.severity_rank)::int AS rank,
      COUNT(DISTINCT f.image_id)::int AS "affectedImages"
    FROM current_findings f JOIN cves c ON c.id = f.cve_id
    GROUP BY c.id
    HAVING ${severity === undefined ? sql`true` : sql`MAX(f.severity_rank) = ${severities.indexOf(severity)}`}
  )`;
  return db.transaction(
    async (tx) => {
      const count = await tx.execute<{ total: number }>(sql`${aggregated}
      SELECT COUNT(*)::int AS total FROM aggregated`);
      const result = await tx.execute<{
        id: string;
        title: string;
        description: string;
        rank: number;
        affectedImages: number;
      }>(sql`${aggregated} SELECT * FROM aggregated ORDER BY id
      LIMIT ${page.limit} OFFSET ${page.offset}`);
      return {
        cves: result.rows.map(({ rank, ...row }) => ({
          ...row,
          severity: fromRank(rank),
        })),
        pagination: pagination(page, count.rows[0]!.total),
      };
    },
    { isolationLevel: 'repeatable read', accessMode: 'read only' },
  );
}

export async function imageCves(
  db: Database,
  name: string,
  tag: string,
  severity?: Severity,
  page = defaultPage,
) {
  // Keep the selected scan, page count, and package rows in one database snapshot.
  return db.transaction(
    async (tx) => {
      const [image] = await tx
        .select()
        .from(images)
        .where(and(eq(images.name, name), eq(images.tag, tag)));
      if (!image) return null;
      const [scan] = await tx
        .select()
        .from(scanRuns)
        .where(
          and(eq(scanRuns.imageId, image.id), eq(scanRuns.status, 'succeeded')),
        )
        .orderBy(desc(scanRuns.startedAt), desc(scanRuns.id))
        .limit(1);
      if (!scan)
        return {
          image: { name, tag },
          scan: null,
          cves: [],
          pagination: pagination(page, 0),
        };

      // The small assignment dataset permits loading CVE IDs for the total count.
      // Only the selected CVEs' full descriptions and package rows are loaded.
      const matching = await tx.execute<{ id: string }>(sql`
        SELECT cve_id AS id FROM findings WHERE scan_id = ${scan.id}
        GROUP BY cve_id
        HAVING ${severity === undefined ? sql`true` : sql`MAX(array_position(ARRAY['UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'], severity::text) - 1) = ${severities.indexOf(severity)}`}
        ORDER BY cve_id
      `);
      const ids = matching.rows
        .slice(page.offset, page.offset + page.limit)
        .map((row) => row.id);

      const rows = await tx
        .select({
          id: cves.id,
          title: cves.title,
          description: cves.description,
          ...packageFields,
        })
        .from(findings)
        .innerJoin(cves, eq(cves.id, findings.cveId))
        .where(and(eq(findings.scanId, scan.id), inArray(findings.cveId, ids)))
        .orderBy(
          asc(cves.id),
          asc(findings.packageName),
          asc(findings.installedVersion),
          asc(findings.target),
          asc(findings.packageIdentity),
          asc(findings.ecosystem),
        );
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
        if (
          severities.indexOf(pkg.severity) > severities.indexOf(entry.severity)
        )
          entry.severity = pkg.severity;
        entry.packages.push(pkg);
        grouped.set(id, entry);
      }
      return {
        image: { name, tag },
        scan: {
          id: scan.id,
          finishedAt: scan.finishedAt,
          imageDigest: scan.imageDigest,
          platform: scan.platform,
        },
        cves: [...grouped.values()],
        pagination: pagination(page, matching.rows.length),
      };
    },
    { isolationLevel: 'repeatable read', accessMode: 'read only' },
  );
}

export async function cveImages(db: Database, cveId: string) {
  const result = await db.execute<{
    name: string;
    tag: string;
    scanId: string;
    finishedAt: Date;
    imageDigest: string | null;
    platform: string;
    title: string;
    description: string;
    packageName: string;
    installedVersion: string;
    fixedVersion: string | null;
    ecosystem: string;
    target: string;
    severity: Severity;
    severitySource: string | null;
  }>(sql`${currentResults}
    SELECT i.name, i.tag, s.id AS "scanId", s.finished_at AS "finishedAt", s.image_digest AS "imageDigest", s.platform,
      c.title, c.description, f.package_name AS "packageName", f.installed_version AS "installedVersion",
      f.fixed_version AS "fixedVersion", f.ecosystem, f.target, f.severity, f.severity_source AS "severitySource"
    FROM current_findings f
    JOIN images i ON i.id = f.image_id JOIN current_scans s ON s.id = f.scan_id JOIN cves c ON c.id = f.cve_id
    WHERE f.cve_id = ${cveId}
    ORDER BY i.name, i.tag, f.package_name, f.installed_version, f.target, f.package_identity, f.ecosystem`);
  const first = result.rows[0];
  if (!first) return null;
  type Package = Omit<
    (typeof result.rows)[number],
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
        finishedAt: Date;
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
  } of result.rows) {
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
