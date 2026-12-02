import { severities } from '../domain.js';

const text = { type: 'string' };
const nullableText = { type: 'string', nullable: true };
const date = { type: 'string', format: 'date-time' };
const count = { type: 'integer', minimum: 0 };
const severity = { type: 'string', enum: severities };
const cveId = {
  type: 'string',
  pattern: '^CVE-[0-9]{4}-[0-9]{4,}$',
  maxLength: 64,
  examples: ['CVE-2021-36159'],
};

// All response fields are required; nullable fields distinguish unknown from zero.
function object(properties: Record<string, object>) {
  return {
    type: 'object',
    additionalProperties: false,
    required: Object.keys(properties),
    properties,
  };
}
function array(items: object) {
  return { type: 'array', items };
}

const platform = {
  type: 'string',
  pattern: '^linux/[a-z0-9_]+(/[a-z0-9_]+)?$',
  maxLength: 64,
  default: 'linux/amd64',
  description:
    'OS/architecture of the scan target. Results never mix platforms.',
};
export const platformQuery = {
  type: 'object',
  additionalProperties: false,
  properties: { platform },
};

export const pageQuery = {
  type: 'object',
  additionalProperties: false,
  properties: {
    platform,
    severity: {
      ...severity,
      description: 'Exact highest severity of each CVE in the requested scope.',
    },
    limit: {
      type: 'integer',
      minimum: 1,
      maximum: 500,
      default: 100,
      description: 'Maximum number of distinct CVEs per page.',
    },
    offset: {
      type: 'integer',
      minimum: 0,
      maximum: 1_000_000,
      default: 0,
      description: 'Number of matching CVEs to skip, ordered by CVE ID.',
    },
  },
};
export const imageParams = object({
  image_name: {
    type: 'string',
    pattern: '^[a-z0-9][a-z0-9._-]*$',
    maxLength: 128,
    examples: ['alpine'],
  },
  tag: {
    type: 'string',
    pattern: '^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$',
    maxLength: 128,
    examples: ['3.12'],
  },
});
export const cveParams = object({ cve_id: cveId });
const scan = object({
  id: { type: 'string', format: 'uuid' },
  finishedAt: date,
  imageDigest: nullableText,
  platform: text,
});
const cveFields = { id: cveId, title: text, description: text, severity };
const pkg = object({
  packageName: text,
  installedVersion: text,
  fixedVersion: nullableText,
  ecosystem: text,
  target: text,
  severity,
  severitySource: nullableText,
});
const pagination = object({
  limit: { ...pageQuery.properties.limit, examples: [100] },
  offset: { ...pageQuery.properties.offset, examples: [0] },
  total: { ...count, examples: [1] },
  nextOffset: { ...count, nullable: true, examples: [null] },
});
export const errorResponse = object({ error: text });
export const commonErrors = {
  400: {
    ...errorResponse,
    description: 'Invalid parameters or request.',
    examples: [{ error: 'Invalid request parameters' }],
  },
  500: {
    ...errorResponse,
    description: 'Unexpected server error.',
    examples: [{ error: 'Internal server error' }],
  },
  503: {
    ...errorResponse,
    description: 'Database unavailable or query deadline exceeded.',
    examples: [{ error: 'Database unavailable' }],
  },
};
export const notFound = {
  ...errorResponse,
  description: 'Resource not found in current successful scans.',
};
export const healthResponse = object({
  status: { type: 'string', enum: ['ok'] },
  database: { type: 'string', enum: ['up'] },
});
export const unhealthyResponse = object({
  status: { type: 'string', enum: ['unavailable'] },
  database: { type: 'string', enum: ['down'] },
});
export const imagesResponse = object({
  images: array(
    object({
      name: text,
      tag: text,
      platform: text,
      nextScanAt: date,
      scan: { ...scan, nullable: true },
      latestAttempt: {
        ...object({
          id: { type: 'string', format: 'uuid' },
          status: { type: 'string', enum: ['running', 'succeeded', 'failed'] },
          startedAt: date,
          finishedAt: { ...date, nullable: true },
          error: nullableText,
        }),
        nullable: true,
      },
      totalCves: { ...count, nullable: true },
      counts: {
        ...object(Object.fromEntries(severities.map((s) => [s, count]))),
        nullable: true,
      },
    }),
  ),
});
export const cvesResponse = object({
  cves: array(
    object({ ...cveFields, affectedImages: { type: 'integer', minimum: 1 } }),
  ),
  pagination,
});
export const imageCvesResponse = object({
  image: object({ name: text, tag: text, platform: text }),
  scan: { ...scan, nullable: true },
  cves: array(object({ ...cveFields, packages: array(pkg) })),
  pagination,
});
export const cveImagesResponse = object({
  cve: object(cveFields),
  images: array(object({ name: text, tag: text, scan, packages: array(pkg) })),
});
