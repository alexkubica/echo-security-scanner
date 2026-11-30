import Fastify from 'fastify';
import { sql } from 'drizzle-orm';
import type { Database } from '../db/client.js';
import { cveImages, imageCves, listCves, listImages } from '../db/queries.js';
import { severities, type Severity } from '../domain.js';

const severityQuery = {
  type: 'object',
  additionalProperties: false,
  properties: { severity: { type: 'string', enum: severities } },
};

export function createApp(db: Database, logLevel = 'info') {
  const app = Fastify({
    logger: logLevel === 'silent' ? false : { level: logLevel },
    ajv: { customOptions: { removeAdditional: false } },
  });
  app.setErrorHandler((error, request, reply) => {
    if (error && typeof error === 'object' && 'validation' in error)
      return reply.code(400).send({ error: 'Invalid request parameters' });
    if (
      error &&
      typeof error === 'object' &&
      'statusCode' in error &&
      typeof error.statusCode === 'number' &&
      error.statusCode >= 400 &&
      error.statusCode < 500
    )
      return reply.code(error.statusCode).send({ error: 'Invalid request' });
    // Drizzle wraps driver errors; only log error codes, never SQL or parameter values.
    const code = errorCode(error);
    request.log.error({ code }, 'Request failed');
    const unavailable =
      code?.startsWith('08') ||
      [
        'ECONNREFUSED',
        'ECONNRESET',
        '57P01',
        '57P02',
        '57P03',
        '53300',
      ].includes(code ?? '');
    return reply.code(unavailable ? 503 : 500).send({
      error: unavailable ? 'Database unavailable' : 'Internal server error',
    });
  });

  app.get('/health', async (_request, reply) => {
    try {
      await db.execute(sql`SELECT 1`);
      return { status: 'ok', database: 'up' };
    } catch {
      return reply.code(503).send({ status: 'unavailable', database: 'down' });
    }
  });
  app.get('/api/images', async () => ({ images: await listImages(db) }));
  app.get<{ Querystring: { severity?: Severity } }>(
    '/api/cves',
    { schema: { querystring: severityQuery } },
    async (request) => ({ cves: await listCves(db, request.query.severity) }),
  );
  app.get<{
    Params: { image_name: string; tag: string };
    Querystring: { severity?: Severity };
  }>(
    '/api/images/:image_name/:tag/cves',
    {
      schema: {
        querystring: severityQuery,
        params: {
          type: 'object',
          required: ['image_name', 'tag'],
          properties: {
            image_name: {
              type: 'string',
              pattern: '^[a-z0-9][a-z0-9._-]*$',
              maxLength: 128,
            },
            tag: {
              type: 'string',
              pattern: '^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$',
              maxLength: 128,
            },
          },
        },
      },
    },
    async (request, reply) => {
      const result = await imageCves(
        db,
        request.params.image_name,
        request.params.tag,
        request.query.severity,
      );
      return result ?? reply.code(404).send({ error: 'Image not found' });
    },
  );
  app.get<{ Params: { cve_id: string } }>(
    '/api/cves/:cve_id/images',
    {
      schema: {
        params: {
          type: 'object',
          required: ['cve_id'],
          properties: {
            cve_id: {
              type: 'string',
              pattern: '^CVE-[0-9]{4}-[0-9]{4,}$',
              maxLength: 64,
            },
          },
        },
      },
    },
    async (request, reply) => {
      const result = await cveImages(db, request.params.cve_id);
      return (
        result ??
        reply.code(404).send({ error: 'CVE not found in current scans' })
      );
    },
  );
  return app;
}

function errorCode(error: unknown): string | undefined {
  if (!error || typeof error !== 'object') return undefined;
  if ('code' in error && typeof error.code === 'string') return error.code;
  return 'cause' in error ? errorCode(error.cause) : undefined;
}
