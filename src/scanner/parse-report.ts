import { z } from 'zod';
import { severities, type Finding, type ScanResult } from '../domain.js';

const vulnerabilitySchema = z.object({
  VulnerabilityID: z.string().min(1),
  PkgName: z.string().min(1),
  PkgID: z.string().optional(),
  PkgPath: z.string().optional(),
  PkgIdentifier: z
    .object({ UID: z.string().optional(), PURL: z.string().optional() })
    .optional(),
  InstalledVersion: z.string(),
  FixedVersion: z.string().optional(),
  Severity: z.enum(severities).default('UNKNOWN'),
  SeveritySource: z.string().optional(),
  Title: z.string().default(''),
  Description: z.string().default(''),
});

const reportSchema = z.object({
  SchemaVersion: z.literal(2),
  ArtifactType: z.literal('container_image'),
  Metadata: z.object({ RepoDigests: z.array(z.string()).optional() }),
  Results: z
    .array(
      z.object({
        Target: z.string(),
        Type: z.string().default('unknown'),
        Vulnerabilities: z.array(vulnerabilitySchema).optional(),
      }),
    )
    .default([]),
});

export function parseReport(input: unknown): ScanResult {
  const report = reportSchema.parse(input);
  const findings = new Map<string, Finding>();

  for (const target of report.Results) {
    for (const vulnerability of target.Vulnerabilities ?? []) {
      // The assignment's CVE endpoints deliberately exclude vendor-only advisory IDs.
      if (!/^CVE-\d{4}-\d{4,}$/.test(vulnerability.VulnerabilityID)) continue;
      const packageIdentity = JSON.stringify([
        vulnerability.PkgIdentifier?.UID ??
          vulnerability.PkgID ??
          vulnerability.PkgIdentifier?.PURL ??
          '',
        vulnerability.PkgName,
        vulnerability.InstalledVersion,
        vulnerability.PkgPath ?? '',
      ]);
      const finding: Finding = {
        cveId: vulnerability.VulnerabilityID,
        title: vulnerability.Title,
        description: vulnerability.Description,
        packageName: vulnerability.PkgName,
        installedVersion: vulnerability.InstalledVersion,
        fixedVersion: vulnerability.FixedVersion || null,
        ecosystem: target.Type,
        target: target.Target,
        packageIdentity,
        severity: vulnerability.Severity,
        severitySource: vulnerability.SeveritySource || null,
      };
      const key = JSON.stringify([
        finding.cveId,
        finding.ecosystem,
        finding.target,
        packageIdentity,
      ]);
      const previous = findings.get(key);
      if (
        !previous ||
        severities.indexOf(finding.severity) >
          severities.indexOf(previous.severity)
      ) {
        findings.set(key, finding);
      }
    }
  }

  return {
    imageDigest: report.Metadata.RepoDigests?.[0]?.split('@')[1] ?? null,
    findings: [...findings.values()],
  };
}
