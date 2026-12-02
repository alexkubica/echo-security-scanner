import Fastify from 'fastify';
import swagger from '@fastify/swagger';
import swaggerUI from '@fastify/swagger-ui';
import { sql } from 'drizzle-orm';
import type { Database } from '../db/client.js';
import { databaseErrorCode } from '../db/errors.js';
import {
  cveImages,
  imageCves,
  listCves,
  listImages,
  type Page,
} from '../db/queries.js';
import type { Severity } from '../domain.js';
import {
  pageQuery,
  platformQuery,
  imageParams,
  cveParams,
  commonErrors,
  notFound,
  healthResponse,
  unhealthyResponse,
  imagesResponse,
  cvesResponse,
  imageCvesResponse,
  cveImagesResponse,
} from './schemas.js';

type CveQuery = Page & { severity?: Severity; platform: string };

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
    const code = databaseErrorCode(error);
    request.log.error({ code }, 'Request failed');
    const unavailable =
      code?.startsWith('08') ||
      [
        'ECONNREFUSED',
        'ECONNRESET',
        'ETIMEDOUT',
        'EHOSTUNREACH',
        'ENETUNREACH',
        'ENOTFOUND',
        'EAI_AGAIN',
        'CONNECTION_TIMEOUT',
        'CONNECTION_LOST',
        '57P01',
        '57P02',
        '57P03',
        '53300',
        'QUERY_TIMEOUT',
        '57014', // statement timeout
        '55P03', // lock timeout
      ].includes(code ?? '');
    return reply.code(unavailable ? 503 : 500).send({
      error: unavailable ? 'Database unavailable' : 'Internal server error',
    });
  });

  app.register(swagger, {
    openapi: {
      openapi: '3.0.3',
      info: {
        title: 'Echo Container Security Scanner',
        version: '0.1.0',
        description:
          'My solution to the Echo backend home assignment. Results use the latest successful scan of each assigned image and requested platform. Failed attempts preserve previous results. No authentication is required for this local demo.',
      },
      servers: [{ url: '/' }],
      tags: [{ name: 'Health' }, { name: 'Images' }, { name: 'CVEs' }],
    },
  });
  app.register(swaggerUI, {
    routePrefix: '/docs',
    staticCSP: true,
    uiConfig: { docExpansion: 'list', deepLinking: true },
  });
  // Register after Swagger installs its route hook so the spec includes every endpoint.
  app.register(async (routes) => {
    routes.get(
      '/health',
      {
        schema: {
          summary: 'Check API and database health',
          tags: ['Health'],
          response: { 200: healthResponse, 503: unhealthyResponse },
        },
      },
      async (_request, reply) => {
        try {
          await db.execute(sql`SELECT 1`);
          return { status: 'ok', database: 'up' };
        } catch {
          return reply
            .code(503)
            .send({ status: 'unavailable', database: 'down' });
        }
      },
    );
    routes.get<{ Querystring: { platform: string } }>(
      '/api/images',
      {
        schema: {
          summary: 'List the ten assigned images',
          tags: ['Images'],
          description:
            'Counts are distinct CVEs grouped by their highest package severity. Null scan/counts mean never successfully scanned; zero means a successful clean scan. latestAttempt exposes failures or running work independently of current results.',
          querystring: platformQuery,
          response: { 200: imagesResponse, ...commonErrors },
        },
      },
      async (request) => ({
        images: await listImages(db, request.query.platform),
      }),
    );
    routes.get<{ Querystring: CveQuery }>(
      '/api/cves',
      {
        schema: {
          summary: 'List unique current CVEs',
          tags: ['CVEs'],
          description:
            'Filter by highest severity across all current images, then paginate distinct CVEs in ascending ID order. Each request uses a consistent database snapshot; rescans may change results between requests.',
          querystring: pageQuery,
          response: { 200: cvesResponse, ...commonErrors },
        },
      },
      async (request) =>
        listCves(
          db,
          request.query.severity,
          request.query,
          request.query.platform,
        ),
    );
    routes.get<{
      Params: { image_name: string; tag: string };
      Querystring: CveQuery;
    }>(
      '/api/images/:image_name/:tag/cves',
      {
        schema: {
          summary: 'List current CVEs for an image',
          tags: ['Images'],
          description:
            'Filter by highest severity within this image, then paginate CVEs. Each CVE retains all affected packages, including packages with a lower severity. An unscanned image returns scan: null and an empty page.',
          querystring: pageQuery,
          params: imageParams,
          response: { 200: imageCvesResponse, ...commonErrors, 404: notFound },
        },
      },
      async (request, reply) => {
        const result = await imageCves(
          db,
          request.params.image_name,
          request.params.tag,
          request.query.severity,
          request.query,
          request.query.platform,
        );
        return (
          result ?? reply.code(404).send({ error: 'Image target not found' })
        );
      },
    );
    routes.get<{
      Params: { cve_id: string };
      Querystring: { platform: string };
    }>(
      '/api/cves/:cve_id/images',
      {
        schema: {
          summary: 'Find images affected by a CVE',
          tags: ['CVEs'],
          description:
            'All current affected images and their package occurrences. At most ten images; no pagination is needed.',
          params: cveParams,
          querystring: platformQuery,
          response: { 200: cveImagesResponse, ...commonErrors, 404: notFound },
        },
      },
      async (request, reply) => {
        const result = await cveImages(
          db,
          request.params.cve_id,
          request.query.platform,
        );
        return (
          result ??
          reply.code(404).send({ error: 'CVE not found in current scans' })
        );
      },
    );
  });
  return app;
}
