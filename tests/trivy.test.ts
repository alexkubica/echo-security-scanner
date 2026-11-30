import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pino } from 'pino';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { scanImage } from '../src/scanner/trivy.js';

let directory: string;
const logger = pino({ level: 'silent' });
const baseConfig = loadConfig({
  DATABASE_URL: 'postgresql://localhost/scanner_test',
});

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'echo-trivy-test-'));
  const executable = join(directory, 'fake-trivy');
  await writeFile(
    executable,
    `#!/usr/bin/env node
const fs = require('node:fs');
const mode = process.argv.at(-1);
if (mode === 'hang') { setInterval(() => {}, 1000); }
else if (mode === 'oversized') { fs.writeFileSync(process.argv[process.argv.indexOf('--output') + 1], 'x'.repeat(25 * 1024 * 1024 + 1)); }
else if (mode === 'fail') { console.error('registry image not found'); process.exit(1); }
else {
  const output = process.argv[process.argv.indexOf('--output') + 1];
  fs.writeFileSync(output, mode === 'malformed' ? '{oops' : JSON.stringify({SchemaVersion:2, ArtifactType:'container_image', Metadata:{}, Results:[]}));
}
`,
  );
  await chmod(executable, 0o755);
});
afterAll(async () => {
  await rm(directory, { recursive: true, force: true });
});

function run(
  reference: string,
  signal = new AbortController().signal,
  timeout = 5,
) {
  return scanImage(
    reference,
    {
      ...baseConfig,
      trivyPath: join(directory, 'fake-trivy'),
      scanTimeoutSeconds: timeout,
    },
    signal,
    logger,
  );
}

describe('Trivy subprocess boundary', () => {
  it('reads a JSON report from the output file', async () => {
    const result = await run('empty');
    expect(result).toMatchObject({ imageDigest: null, findings: [] });
    expect(JSON.parse(result.rawReport!)).toMatchObject({
      SchemaVersion: 2,
      Results: [],
    });
  });
  it('surfaces a failed scanner with bounded diagnostic output', async () => {
    await expect(run('fail')).rejects.toThrow('registry image not found');
  });
  it('retains malformed JSON for diagnosis', async () => {
    await expect(run('malformed')).rejects.toMatchObject({
      name: 'ScanError',
      rawReport: '{oops',
    });
  });
  it('rejects oversized reports without retaining them', async () => {
    await expect(run('oversized')).rejects.toMatchObject({
      message: 'Trivy report exceeds the 25 MiB storage limit',
      rawReport: undefined,
    });
  });
  it('terminates a hung scanner at its deadline', async () => {
    await expect(run('hang', undefined, 0.1)).rejects.toThrow('timed out');
  });
  it('cancels an active subprocess on shutdown', async () => {
    const controller = new AbortController();
    const promise = run('hang', controller.signal);
    const timer = setTimeout(() => controller.abort(), 100);
    try {
      await expect(promise).rejects.toThrow('cancelled');
    } finally {
      clearTimeout(timer);
    }
  });
});
