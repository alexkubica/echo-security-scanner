import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseReport } from '../src/scanner/parse-report.js';

const fixture = JSON.parse(
  readFileSync(new URL('./fixtures/alpine-3.12.json', import.meta.url), 'utf8'),
);

describe('Trivy report parsing', () => {
  it('extracts a real report with package identity, fix and severity source', () => {
    const result = parseReport(fixture);
    expect(result.imageDigest).toMatch(/^sha256:/);
    expect(result.findings[0]).toMatchObject({
      cveId: 'CVE-2022-37434',
      packageName: 'zlib',
      installedVersion: '1.2.12-r0',
      fixedVersion: '1.2.12-r2',
      severity: 'CRITICAL',
      severitySource: 'nvd',
      ecosystem: 'alpine',
    });
  });

  it('accepts successful reports with no vulnerabilities', () => {
    expect(
      parseReport({
        ...fixture,
        Results: [{ Target: 'empty', Type: 'alpine' }],
      }).findings,
    ).toEqual([]);
  });

  it('rejects malformed reports instead of interpreting them as clean', () => {
    expect(() => parseReport({})).toThrow();
    const report = structuredClone(fixture);
    delete report.Results[0].Vulnerabilities[0].PkgName;
    expect(() => parseReport(report)).toThrow();
  });

  it('keeps unknown severity and absent fixes explicit', () => {
    const report = structuredClone(fixture);
    const finding = report.Results[0].Vulnerabilities[0];
    delete finding.Severity;
    delete finding.FixedVersion;
    delete finding.SeveritySource;
    expect(parseReport(report).findings[0]).toMatchObject({
      severity: 'UNKNOWN',
      fixedVersion: null,
      severitySource: null,
    });
  });

  it('deduplicates one occurrence while retaining separate packages and targets', () => {
    const report = structuredClone(fixture);
    const vulnerability = report.Results[0].Vulnerabilities[0];
    report.Results[0].Vulnerabilities.push({
      ...vulnerability,
      Severity: 'LOW',
    });
    report.Results[0].Vulnerabilities.push({
      ...vulnerability,
      PkgName: 'another-package',
    });
    report.Results.push({ ...report.Results[0], Target: 'another-target' });
    const result = parseReport(report);
    expect(result.findings).toHaveLength(4);
    expect(result.findings.every((f) => f.severity === 'CRITICAL')).toBe(true);
  });

  it('excludes vendor-only identifiers from the CVE contract', () => {
    const report = structuredClone(fixture);
    report.Results[0].Vulnerabilities[0].VulnerabilityID = 'GHSA-example';
    expect(parseReport(report).findings).toEqual([]);
  });
});
