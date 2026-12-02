import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';

const database = {
  DATABASE_URL: 'postgresql://scanner:scanner@localhost:5432/scanner',
};

describe('configuration', () => {
  it('defaults to the assignment schedule and an explicit image platform', () => {
    expect(loadConfig(database)).toMatchObject({
      scanIntervalSeconds: 900,
      scanTimeoutSeconds: 300,
      scanPlatform: 'linux/amd64',
      scanPlatforms: ['linux/amd64'],
      scanConcurrency: 2,
      scanRetryLimit: 2,
      host: '127.0.0.1',
    });
  });

  it('parses overrides without reading or modifying the process environment', () => {
    const environment = {
      ...database,
      PORT: '4000',
      SCAN_INTERVAL_SECONDS: '30',
      SCAN_TIMEOUT_SECONDS: '10',
      SCAN_PLATFORM: 'linux/arm64',
      TRIVY_PATH: '/custom/bin/trivy',
    };

    expect(loadConfig(environment)).toMatchObject({
      port: 4000,
      scanIntervalSeconds: 30,
      scanTimeoutSeconds: 10,
      scanPlatform: 'linux/arm64',
      trivyPath: '/custom/bin/trivy',
    });
    expect(environment.PORT).toBe('4000');
  });

  it.each([
    ['PORT', '0'],
    ['DATABASE_QUERY_TIMEOUT_MS', '0'],
    ['SCAN_HISTORY_LIMIT', '0'],
    ['SCAN_HISTORY_LIMIT', '1001'],
    ['PORT', '65536'],
    ['PORT', '3000.5'],
    ['SCAN_INTERVAL_SECONDS', '0'],
    ['SCAN_INTERVAL_SECONDS', 'forever'],
    ['SCAN_TIMEOUT_SECONDS', '-1'],
    ['SCAN_TIMEOUT_SECONDS', ''],
    ['SCAN_PLATFORM', 'darwin/arm64'],
    ['SCAN_PLATFORMS', 'linux/amd64,broken'],
    ['SCAN_CONCURRENCY', '0'],
    ['SCAN_CONCURRENCY', '17'],
    ['SCAN_RETRY_LIMIT', '6'],
    ['SCAN_RETRY_DELAY_SECONDS', '0'],
    ['LOG_LEVEL', 'verbose'],
    ['TRIVY_PATH', '   '],
  ])('rejects invalid %s=%s', (key, value) => {
    expect(() => loadConfig({ ...database, [key]: value })).toThrow(key);
  });

  it('deduplicates configured platforms and preserves the single-platform fallback', () => {
    expect(
      loadConfig({
        ...database,
        SCAN_PLATFORMS: 'linux/amd64, linux/arm64,linux/amd64',
      }).scanPlatforms,
    ).toEqual(['linux/amd64', 'linux/arm64']);
    expect(
      loadConfig({ ...database, SCAN_PLATFORM: 'linux/arm64' }).scanPlatforms,
    ).toEqual(['linux/arm64']);
  });

  it('requires an explicit database connection', () => {
    expect(() => loadConfig({})).toThrow('DATABASE_URL');
  });

  it('rejects the wrong database protocol without exposing credentials', () => {
    expect(() =>
      loadConfig({
        DATABASE_URL: 'https://scanner:private-password@example.com/db',
      }),
    ).toThrow(/^Invalid configuration: DATABASE_URL$/);
  });

  it('rejects malformed database URLs with the same safe error', () => {
    expect(() => loadConfig({ DATABASE_URL: 'not-a-url' })).toThrow(
      /^Invalid configuration: DATABASE_URL$/,
    );
  });
});
