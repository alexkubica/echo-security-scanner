import { z } from 'zod';

const environmentSchema = z.object({
  DATABASE_URL: z.url().refine((value) => {
    if (!URL.canParse(value)) return false;
    const protocol = new URL(value).protocol;
    return protocol === 'postgres:' || protocol === 'postgresql:';
  }, 'Must be a PostgreSQL connection URL'),
  HOST: z.string().trim().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65_535).default(3000),
  DATABASE_QUERY_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(100)
    .max(300_000)
    .default(30_000),
  SCAN_HISTORY_LIMIT: z.coerce.number().int().min(1).max(1000).default(10),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .default('info'),
  SCAN_INTERVAL_SECONDS: z.coerce
    .number()
    .int()
    .min(1)
    .max(86_400)
    .default(900),
  SCAN_TIMEOUT_SECONDS: z.coerce.number().int().min(1).max(3600).default(300),
  SCAN_CONCURRENCY: z.coerce.number().int().min(1).max(16).default(2),
  SCAN_RETRY_LIMIT: z.coerce.number().int().min(0).max(5).default(2),
  SCAN_RETRY_DELAY_SECONDS: z.coerce.number().int().min(1).max(300).default(30),
  SCAN_PLATFORMS: z
    .string()
    .optional()
    .transform((value) => value?.split(',').map((p) => p.trim()))
    .pipe(
      z
        .array(z.string().regex(/^linux\/[a-z0-9_]+(?:\/[a-z0-9_]+)?$/))
        .min(1)
        .max(8)
        .optional(),
    ),
  SCAN_PLATFORM: z
    .string()
    .regex(
      /^linux\/[a-z0-9_]+(?:\/[a-z0-9_]+)?$/,
      'Use a Linux OS/architecture',
    )
    .default('linux/amd64'),
  TRIVY_PATH: z.string().trim().min(1).default('trivy'),
  TRIVY_CACHE_DIR: z.string().trim().min(1).default('.cache/trivy'),
});

export type Config = ReturnType<typeof loadConfig>;

/** Parse at process startup so configuration errors surface before work begins. */
export function loadConfig(environment: NodeJS.ProcessEnv = process.env) {
  const result = environmentSchema.safeParse(environment);
  if (!result.success) {
    const fields = [
      ...new Set(result.error.issues.map((issue) => issue.path.join('.'))),
    ];
    // Report field names only: connection strings can contain credentials.
    throw new Error(`Invalid configuration: ${fields.join(', ')}`);
  }

  const value = result.data;
  return {
    databaseUrl: value.DATABASE_URL,
    databaseQueryTimeoutMs: value.DATABASE_QUERY_TIMEOUT_MS,
    scanHistoryLimit: value.SCAN_HISTORY_LIMIT,
    host: value.HOST,
    port: value.PORT,
    logLevel: value.LOG_LEVEL,
    scanIntervalSeconds: value.SCAN_INTERVAL_SECONDS,
    scanTimeoutSeconds: value.SCAN_TIMEOUT_SECONDS,
    scanConcurrency: value.SCAN_CONCURRENCY,
    scanRetryLimit: value.SCAN_RETRY_LIMIT,
    scanRetryDelaySeconds: value.SCAN_RETRY_DELAY_SECONDS,
    scanPlatforms: [...new Set(value.SCAN_PLATFORMS ?? [value.SCAN_PLATFORM])],
    scanPlatform: value.SCAN_PLATFORM,
    trivyPath: value.TRIVY_PATH,
    trivyCacheDir: value.TRIVY_CACHE_DIR,
  };
}
