# Echo Security Scanner

My solution to Echo's Container Security Scanner home assignment.

See [HOME_ASSIGNMENT.md](HOME_ASSIGNMENT.md) for the original requirements and [TASKS.md](TASKS.md) for verified progress.

## Status

The native API and scheduled worker are working. All ten assigned images have been scanned successfully and queried through the API. The full Compose setup and Node.js 26 upgrade are the next delivery steps.

## Prerequisites

- Node.js 24 LTS and npm. `.nvmrc` selects the supported major version.
- Docker with Compose for the planned local PostgreSQL/API/worker environment.
- Trivy on PATH for native scanner development; the planned worker container will include it.
- Internet access for dependency installation, image registries, and Trivy's vulnerability database.

## Development setup

```sh
git clone git@github.com:alexkubica/echo-security-scanner.git
cd echo-security-scanner
nvm use # if you use nvm
npm ci
cp .env.example .env
npm run check
npm run build
```

The checks and build do not require a running database, Docker, or Trivy. Keep `.env` local; `.env.example` contains development defaults only.

Configuration is validated at API/worker startup:

| Variable                | Default / requirement | Purpose                                                                    |
| ----------------------- | --------------------- | -------------------------------------------------------------------------- |
| `DATABASE_URL`          | Required              | PostgreSQL connection URL; the example uses local development credentials. |
| `HOST` / `PORT`         | `127.0.0.1` / `3000`  | API listener; the future container configuration will bind `0.0.0.0`.      |
| `LOG_LEVEL`             | `info`                | Structured log verbosity.                                                  |
| `SCAN_INTERVAL_SECONDS` | `900`                 | Required 15-minute scan cadence; override for development tests.           |
| `SCAN_TIMEOUT_SECONDS`  | `300`                 | Per-attempt timeout.                                                       |
| `SCAN_PLATFORM`         | `linux/amd64`         | Explicit target platform, independent of the host architecture.            |
| `TRIVY_PATH`            | `trivy`               | Scanner executable.                                                        |
| `TRIVY_CACHE_DIR`       | `.cache/trivy`        | Local cache directory, ignored by Git.                                     |

## Running the application

The database and migrations are ready:

```sh
docker compose up -d --wait db
npm run db:migrate
docker compose exec -T db createdb -U scanner scanner_test # once
TEST_DATABASE_URL=postgresql://scanner:scanner@localhost:5432/scanner_test npm run test:integration
```

Integration tests truncate only the explicitly configured test database; its name must end in `_test`.

With `.env` configured and Trivy on PATH, run these in separate terminals:

```sh
npm run dev:api
npm run dev:worker
```

For a single pass over due images, use `npm run scan:once`. The worker scans immediately when due, then targets 15-minute intervals. Run only one worker; a database advisory lock rejects a second instance. The API is available at `http://localhost:3000`.

## Documentation

- [Design and schema](DESIGN.md): architecture, decisions, data semantics, and limitations.
- [API contract](docs/API.md): implemented endpoints, data semantics, and example requests.
- [Interview walkthrough](docs/WALKTHROUGH.md): demonstration plan and reasoning prompts.
- [AI usage](AI_USAGE.md): assistance, corrections, and verification limits.
- [Agent instructions](AGENTS.md): concise working agreement for coding agents.

## Development workflow

Keep changes small and explainable. Run `npm run check` and `npm run build`, update the task tracker and relevant docs, then commit and push to `main`. Database and scanner integration checks will be added as those components become available.
