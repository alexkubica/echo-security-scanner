# Echo Security Scanner

My solution to Echo's Container Security Scanner home assignment.

The service scans ten configured container images with Trivy every 15 minutes, stores results in PostgreSQL, and exposes five REST endpoints. Queries use the latest successful scan while failed attempts remain visible. See [HOME_ASSIGNMENT.md](HOME_ASSIGNMENT.md) for the original requirements and [TASKS.md](TASKS.md) for verified progress.

## Prerequisites

- Docker with Compose is sufficient for the complete application.
- For native development: Node.js 26 LTS, npm, and Trivy 0.76.2 on PATH. `.nvmrc` selects Node 26.
- Internet access for dependency installation, image registries, and Trivy's vulnerability databases.

## Run locally with Docker

```sh
git clone git@github.com:alexkubica/echo-security-scanner.git
cd echo-security-scanner
docker compose up --build -d --wait
curl --fail-with-body http://localhost:3000/health
docker compose logs -f worker
```

Compose starts PostgreSQL, applies migrations, seeds the ten images, then starts the API and worker. It also starts pgAdmin for browsing the database at `http://localhost:5050`. The worker includes Trivy and runs without a Docker socket. PostgreSQL data, the Trivy cache, and pgAdmin settings use named volumes.

The API is at `http://localhost:3000`. The first scans can take several minutes while Trivy downloads vulnerability databases and images. `/health` reports API/database readiness; use `/api/images` or worker logs for scan progress. Counts are `null` until an image has a successful scan.

```sh
docker compose down # stop services and retain data/cache
```

To intentionally reset all local scan data, cache, and pgAdmin settings, run `docker compose down --volumes` before starting again. To use different host ports, set `PORT` and `DB_PORT`, for example `PORT=3001 DB_PORT=5433 docker compose up -d --wait`.

## Connect to the database

### Browser: pgAdmin

The full Compose startup includes pgAdmin. To start just the database and UI, run:

```sh
docker compose up -d --wait db pgadmin
```

Open [pgAdmin](http://localhost:5050) and expand **Local development → Echo Scanner** in the object explorer. No login or password entry is needed: pgAdmin uses desktop mode, and the preconfigured server supplies the local database password automatically.

Browse **Databases → scanner → Schemas → public → Tables** to find `images`, `scan_runs`, `cves`, and `findings`. Right-click a table and select **View/Edit Data → First 100 Rows**, or open **Query Tool** on the `scanner` database and run:

```sql
SELECT name, tag, next_scan_at
FROM images
ORDER BY name, tag;
```

If you start only `db` and `pgadmin` on a fresh checkout, apply the schema and seed images with `docker compose run --rm migrate` before browsing tables.

Set `PGADMIN_PORT` in `.env` to change the UI port. Settings persist in `pgadmin-data`, and the default server definition is imported on first start. Its password command reads `PGPASSWORD`, which contains the same `scanner` development password used by Compose. PostgreSQL still requires password authentication. pgAdmin has no login in this configuration, so keep its port bound to `127.0.0.1` and use it only for local development.

If you previously ran the default login-based setup, the startup command above applies desktop mode while retaining your existing profile and saved connections. Set **Echo Scanner → Properties → Advanced → Password exec command** to `printenv PGPASSWORD` once, then save. Fresh setups already include this setting.

### Terminal: psql

Use the client already installed in the database container:

```sh
docker compose exec db psql -U scanner -d scanner
```

Useful commands inside `psql`:

```sql
\dt
\d scan_runs
SELECT name, tag, next_scan_at FROM images ORDER BY name, tag;
\q
```

If `psql` is installed on your computer, connect through the published port:

```sh
psql 'postgresql://scanner:scanner@127.0.0.1:5432/scanner?sslmode=disable'
```

### Other database clients

Use these settings for a PostgreSQL connection from your computer:

| Setting  | Value                                   |
| -------- | --------------------------------------- |
| Host     | `127.0.0.1`                             |
| Port     | `5432`, or the configured `DB_PORT`     |
| Database | `scanner`                               |
| Username | `scanner`                               |
| Password | `scanner`                               |
| SSL mode | Disable for this local Compose database |

Inside Compose, the hostname is `db` and the port is always `5432`; this is what the bundled pgAdmin uses. The integration test database is `scanner_test` after you create it using the test setup below.

## Native development

From the repository directory:

```sh
nvm install # if you use nvm; reads .nvmrc
nvm use
npm ci
cp .env.example .env
docker compose stop api worker
docker compose up -d --wait db
npm run db:migrate
```

Run these in separate terminals:

```sh
npm run dev:api
npm run dev:worker
```

Stop containerized API/worker processes before running their native counterparts. A database advisory lock rejects a second worker. For a single pass over due images, stop any running worker and use `npm run scan:once`; already-current images are skipped, and the command exits with status 1 if any attempted scan fails. After `npm run build`, use `npm run start:api` and `npm run start:worker` for compiled code.

Keep `.env` local; `.env.example` contains development defaults only. Startup validates configuration without including connection credentials in validation errors.

| Variable                | Default / requirement         | Purpose                                                    |
| ----------------------- | ----------------------------- | ---------------------------------------------------------- |
| `DATABASE_URL`          | Required for native processes | PostgreSQL connection; Compose supplies its internal URL.  |
| `HOST` / `PORT`         | `127.0.0.1` / `3000`          | Native API listener; containers listen on `0.0.0.0:3000`.  |
| `LOG_LEVEL`             | `info`                        | Structured log verbosity.                                  |
| `SCAN_INTERVAL_SECONDS` | `900`                         | 15-minute cadence; can be shortened for development.       |
| `SCAN_TIMEOUT_SECONDS`  | `300`                         | Per-attempt timeout.                                       |
| `SCAN_PLATFORM`         | `linux/amd64`                 | Target platform, independent of the host architecture.     |
| `TRIVY_PATH`            | `trivy`                       | Native scanner executable.                                 |
| `TRIVY_CACHE_DIR`       | `.cache/trivy`                | Native cache; Compose uses its named volume.               |
| `DB_PORT`               | `5432`                        | Compose database host port; update native URLs if changed. |

## Tests and migrations

```sh
npm run check # type check, formatting, and deterministic unit tests
npm run build
docker compose exec -T db createdb -U scanner scanner_test # once
TEST_DATABASE_URL=postgresql://scanner:scanner@localhost:5432/scanner_test npm run test:integration
```

Integration tests truncate only the explicitly configured test database; its name must end in `_test`. They cover rollback, failed/empty rescans, API filters and counts, database unavailability, scheduling, cancellation, and worker exclusivity. Unit tests cover configuration, report parsing, and subprocess failures/timeouts. CI runs both suites on Node 26 with PostgreSQL 17.

For schema changes, edit `src/db/schema.ts`, run `npm run db:generate`, review the SQL, and apply it with `npm run db:migrate`. Commit SQL and Drizzle metadata together.

## API examples

```sh
curl --fail-with-body http://localhost:3000/api/images
curl --fail-with-body 'http://localhost:3000/api/images/nginx/1.19/cves?severity=HIGH'
curl --fail-with-body 'http://localhost:3000/api/cves?severity=CRITICAL'
curl --fail-with-body http://localhost:3000/api/cves/CVE-2022-37434/images
curl --fail-with-body http://localhost:3000/health
```

Choose a CVE returned by `/api/cves` for reverse lookup; examples can disappear as image tags and vulnerability databases change. See the [API contract](docs/API.md) for response semantics and errors.

## Code layout

| Location      | Responsibility                                                      |
| ------------- | ------------------------------------------------------------------- |
| `src/api`     | HTTP validation, responses, and server lifecycle                    |
| `src/worker`  | Due-image processing and single-worker lifecycle                    |
| `src/scanner` | Trivy subprocess execution and report validation                    |
| `src/db`      | Schema, migrations, scan persistence, and read queries              |
| `tests`       | Unit tests, a reduced real report, and PostgreSQL integration tests |

## Troubleshooting and scope

- A failed image does not stop the batch. Inspect `latestAttempt` in `/api/images` and `docker compose logs worker`; previous successful results remain available.
- A worker database-connection failure is logged and exits with status 1. Compose restarts the worker after failures; it reacquires the singleton lock and recovers interrupted attempts. Native workers must be started again manually. An intentional `docker compose stop worker` remains stopped.
- Initial downloads, registry limits, and network failures can delay scans. Failed scans retry at the next scheduled interval; scans run sequentially to avoid cache contention.
- Several assigned images are end-of-life. Trivy logs coverage warnings; zero reported CVEs is not proof of a secure image.
- The scanner API has no authentication, distributed queue, historical-results API, or retention automation. Scan history accumulates. pgAdmin uses automatic desktop login and is available only on localhost.
- If a port is occupied, choose another host port as shown above. Native database URLs must match the selected database host port.

## Documentation and workflow

- [Design and schema](DESIGN.md): architecture, decisions, database diagram, and limitations.
- [Interview walkthrough](docs/WALKTHROUGH.md): demonstration plan and reasoning prompts.
- [AI usage](AI_USAGE.md): assistance, corrections, and verification limits.
- [Code review](docs/REVIEW.md): fixed findings, measured performance, and deferred improvements.
- [Agent instructions](AGENTS.md): concise coding agreement.

Keep changes small and explainable. Run checks, build, and relevant integration tests, update the task tracker and docs, then commit and push to `main`.
