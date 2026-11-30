import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Logger } from 'pino';
import type { Config } from '../config.js';
import type { ScanResult } from '../domain.js';
import { parseReport } from './parse-report.js';

const maxReportBytes = 25 * 1024 * 1024;

export class ScanError extends Error {
  constructor(
    message: string,
    public readonly rawReport?: string,
  ) {
    super(message);
    this.name = 'ScanError';
  }
}

async function readReport(path: string) {
  if ((await stat(path)).size > maxReportBytes)
    throw new Error('Trivy report exceeds the 25 MiB storage limit');
  return readFile(path, 'utf8');
}

export async function scanImage(
  reference: string,
  config: Config,
  signal: AbortSignal,
  logger: Logger,
): Promise<ScanResult> {
  const directory = await mkdtemp(join(tmpdir(), 'echo-scan-'));
  const output = join(directory, 'report.json');
  try {
    await runTrivy(
      config.trivyPath,
      [
        'image',
        '--scanners',
        'vuln',
        '--format',
        'json',
        '--output',
        output,
        '--image-src',
        'remote',
        '--platform',
        config.scanPlatform,
        '--cache-dir',
        config.trivyCacheDir,
        '--timeout',
        `${config.scanTimeoutSeconds}s`,
        '--exit-code',
        '0',
        '--no-progress',
        reference,
      ],
      config.scanTimeoutSeconds * 1000,
      signal,
      logger,
    );
    const rawReport = await readReport(output);
    return { ...parseReport(JSON.parse(rawReport)), rawReport };
  } catch (error) {
    // The process has stopped, so a partial or malformed report is safe to inspect.
    // Missing/oversized reports are not retained; the original failure is preserved.
    const rawReport = await readReport(output).catch(() => undefined);
    throw new ScanError(
      error instanceof Error ? error.message : 'Unknown scanner failure',
      rawReport,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function runTrivy(
  executable: string,
  args: string[],
  timeoutMs: number,
  signal: AbortSignal,
  logger: Logger,
) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted();
    const child = spawn(executable, args, {
      stdio: ['ignore', 'ignore', 'pipe'],
      shell: false,
    });
    let stderr = '';
    let stopReason: string | undefined;
    let killTimer: NodeJS.Timeout | undefined;
    const stop = (reason: string) => {
      if (stopReason) return;
      stopReason = reason;
      child.kill('SIGTERM');
      killTimer = setTimeout(() => child.kill('SIGKILL'), 2000);
    };
    const abort = () => stop('Scan cancelled during worker shutdown');
    signal.addEventListener('abort', abort, { once: true });
    const timeout = setTimeout(() => stop('Trivy scan timed out'), timeoutMs);
    const cleanup = () => {
      clearTimeout(timeout);
      clearTimeout(killTimer);
      signal.removeEventListener('abort', abort);
    };
    child.stderr.on('data', (data: Buffer) => {
      stderr = (stderr + data.toString()).slice(-8000);
    });
    child.once('error', (error) => {
      cleanup();
      reject(error);
    });
    child.once('close', (code) => {
      cleanup();
      if (stopReason) return reject(new Error(stopReason));
      if (code !== 0)
        return reject(
          new Error(`Trivy exited with code ${code}: ${stderr.slice(-1500)}`),
        );
      if (stderr.includes('WARN'))
        logger.warn(
          { scannerOutput: stderr },
          'Trivy reported coverage warnings',
        );
      resolve();
    });
  });
}
