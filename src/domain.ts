export const severities = [
  'UNKNOWN',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
] as const;
export type Severity = (typeof severities)[number];

export type Finding = {
  cveId: string;
  title: string;
  description: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  ecosystem: string;
  target: string;
  packageIdentity: string;
  severity: Severity;
  severitySource: string | null;
};

export type ScanResult = {
  imageDigest: string | null;
  findings: Finding[];
  rawReport?: string;
};

export const assignedImages = [
  { name: 'nginx', tag: '1.19' },
  { name: 'postgres', tag: '12' },
  { name: 'redis', tag: '6.0' },
  { name: 'node', tag: '14-alpine' },
  { name: 'python', tag: '3.8-slim' },
  { name: 'alpine', tag: '3.12' },
  { name: 'ubuntu', tag: '20.04' },
  { name: 'mysql', tag: '8.0' },
  { name: 'mongo', tag: '4.4' },
  { name: 'httpd', tag: '2.4' },
];
