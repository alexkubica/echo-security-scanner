import type { Logger } from 'pino';
import type { Config } from '../config.js';
import type { Database } from '../db/client.js';
import { beginScan, completeScan, dueImages, failScan } from '../db/scans.js';
import { ScanError, scanImage } from '../scanner/trivy.js';

export async function runCycle(
  db: Database,
  config: Config,
  logger: Logger,
  signal: AbortSignal,
  scanner = scanImage,
) {
  let succeeded = 0;
  let failed = 0;
  // One at a time: predictable resource use and no shared Trivy cache contention.
  for (const image of await dueImages(db)) {
    if (signal.aborted) break;
    const reference = `${image.name}:${image.tag}`;
    const scan = await beginScan(
      db,
      image.id,
      config.scanPlatform,
      config.scanIntervalSeconds,
    );
    logger.info({ image: reference, scanId: scan.id }, 'Scan started');
    let rawReport: string | undefined;
    try {
      const result = await scanner(reference, config, signal, logger);
      rawReport = result.rawReport;
      await completeScan(db, scan.id, result);
      succeeded++;
      logger.info(
        { image: reference, findings: result.findings.length, scanId: scan.id },
        'Scan succeeded',
      );
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Unknown scanner failure';
      await failScan(
        db,
        scan.id,
        message,
        error instanceof ScanError ? error.rawReport : rawReport,
      );
      failed++;
      logger.error(
        { image: reference, scanId: scan.id, error: message.slice(0, 2000) },
        'Scan failed',
      );
    }
  }
  return { succeeded, failed };
}
