# Design

Status: implemented and tested on Node.js 26 and PostgreSQL 17. See `TASKS.md` for verification evidence.

## Scope

Scan the ten assigned images every 15 minutes and expose their latest successful vulnerability results through the five required endpoints. Prioritize a reproducible local setup, clear data semantics, and failure handling. Keep the original assignment unchanged.

## Architecture

One TypeScript codebase has an API entry point and a worker entry point. Both use PostgreSQL. The worker invokes Trivy as a subprocess and validates its JSON report. Routes do not invoke scans.

Compose also provides pgAdmin for local database inspection, with a preconfigured connection and persistent settings. Desktop mode skips the UI login, and `PGPASSWORD` supplies the Compose development password. PostgreSQL password authentication remains enabled; the pgAdmin web port is published on loopback only.

```mermaid
flowchart LR
    Client --> API[Fastify API]
    API --> DB[(PostgreSQL)]
    Admin[pgAdmin local UI] --> DB
    Worker[Scheduled worker] --> Trivy[Trivy CLI]
    Trivy --> Registry[Container registry]
    Trivy -->|JSON report| Worker
    Worker --> DB
```

## Decisions

### 1. TypeScript, Fastify, PostgreSQL, and Drizzle

Context: the exercise combines a small REST API, relational queries, and an external scanner.

Decision: use strict TypeScript, Fastify request schemas, PostgreSQL transactions, and Drizzle with committed SQL migrations. Target Node.js 26 LTS for native development, containers, and CI.

Alternatives: SQLite would simplify setup; a larger framework would provide more conventions. PostgreSQL fits the query patterns and makes transaction behavior explicit without a large framework.

Consequences: local setup needs a database; Compose should provide it. Keep SQL and schema readable and avoid generic repository abstractions.

### 2. Separate API and worker; single worker instance

Context: scanning is slow external work and must not block API requests.

Decision: one worker manages the fixed image list and 15-minute schedule. Bound concurrency, prevent overlapping work, record failures, and resume due work after restart.

Alternatives: an in-process API scheduler, a broker, or Temporal. Separate processes isolate scanning while a single worker keeps scheduling explainable.

Consequences: a PostgreSQL session advisory lock enforces a single worker before interrupted-run recovery. Horizontal worker scaling would require revisiting claims, leases, and scheduling. Defer brokers, workflow engines, and analytical databases.

### 3. Latest successful snapshot

Context: a failed or partial scan must not erase valid vulnerability data.

Decision: create a scan attempt before running Trivy. Save its complete findings and publish the successful scan in one short transaction after scanning. Queries use the latest successful scan per image. Failures retain previous results and expose the failed attempt separately.

Consequences: never-scanned images are distinguishable from successful scans with zero CVEs. Historical attempts support debugging; a bounded retention policy always preserves the latest successful scan.

### 4. Small API tooling and bounded history

Decision: generate OpenAPI and Swagger UI from Fastify route schemas, and provide a small Postman collection. Swagger serves as the interactive API viewer. Avoid maintaining a separate custom frontend.

Decision: add bounded limit/offset pagination to the two CVE list routes after severity aggregation. A repeatable-read transaction keeps each page consistent; stable cross-request snapshots and keyset pagination are deferred. At this scale, the image query can count a small list of matching CVE IDs in memory, while only loading complete packages for the requested page.

Decision: store the original Trivy report as text in a separate one-to-zero-or-one `scan_reports` table. Text preserves malformed JSON for diagnosis; normalized tables remain the query model. PostgreSQL text cannot store NUL bytes: omit corrupt reports containing them and record the omission in the failed attempt. Replace NUL bytes in diagnostics with `[NUL]` so failure recording still succeeds and scanning continues. A report is capped at 25 MiB before loading/storing, and temporary output is removed. The cap bounds retained reports and parsing memory, not the temporary file while Trivy is writing it. Use the database rather than introducing object storage; no JSON index is needed because raw content is not queried by the API.

Decision: retain the newest ten completed attempts per image by default, plus its latest successful scan and running work. Cleanup runs under the worker's singleton lock at startup and after work; foreign-key cascades remove findings and raw reports. Remove CVE metadata only when no retained finding references it. The limit is configurable; report retention is not an archival guarantee.

Decision: set a configurable 30-second PostgreSQL statement timeout, a lock wait capped at five seconds, and a client fallback five seconds after the statement deadline. Connections retain their five-second timeout. This bounds individual queries, not total multi-statement transaction duration. Known database timeouts, including waiting for an available pooled connection, return `503`. Drizzle query errors are reduced to a safe message and error code before worker status/logging; their SQL and bound parameters are never used as the failure message.

Existing indexes already cover the measured access paths; no extra indexes, caches, brokers, or infrastructure are justified by the current workload.

### 5. Optional cloud demo on one VM

At the user's request, provide an Oracle Always Free deployment using the same Docker images and database schema. A Compose override adds Caddy for HTTPS, a required generated database password, bounded container logs and reboot restart policies. Only ports 80/443 are published; pgAdmin is excluded from default cloud startup. PostgreSQL stays on the VM, with manual dumps for backup. This keeps the assignment's architecture and 15-minute scan schedule intact. VM availability, idle reclamation, backups and OS maintenance are explicit tradeoffs. See [the deployment guide](docs/ORACLE.md); cloud verification is tracked separately in `TASKS.md`.

## Data semantics to preserve

- A finding links a scan, a CVE, and a package occurrence. Preserve package ecosystem and target as well as name/version.
- Summary counts count distinct CVEs, not package rows. Use the highest observed severity per CVE in the queried scope; apply severity filters to that effective severity.
- Store the observed severity and source on each finding. Do not silently overwrite contextual severity with whichever image scanned last.
- Keep unknown severity and missing fixed versions explicit.
- Record image digest and a configured platform because tags can move and images vary across architectures.
- Prefer registry scanning without a Docker socket. Invoke Trivy with argument arrays, a timeout, and vulnerability-only JSON output.

## Delivery

README owns prerequisites, commands, endpoint examples, and troubleshooting. This file owns decisions and the schema diagram. `TASKS.md` tracks verified progress and blockers. `AI_USAGE.md` records concrete assistance and corrections.

Before submission, demonstrate one scan end to end, a failed rescan retaining valid results, severity filtering, and the database relationships. Explain limitations and what would change at larger scale.

## Database schema

The Drizzle schema and committed migration implement this model. Migration application and lifecycle tests have passed against PostgreSQL 17.

```mermaid
erDiagram
    images ||--o{ scan_runs : has
    scan_runs ||--o{ findings : contains
    cves ||--o{ findings : describes
    scan_runs ||--o| scan_reports : preserves

    images {
        uuid id PK
        text name
        text tag
        timestamptz next_scan_at
    }
    scan_runs {
        uuid id PK
        uuid image_id FK
        text status
        timestamptz started_at
        timestamptz finished_at
        text error
        text image_digest
        text platform
    }
    scan_reports {
        uuid scan_id PK,FK
        text content
    }
    cves {
        text id PK
        text title
        text description
    }
    findings {
        uuid id PK
        uuid scan_id FK
        text cve_id FK
        text package_name
        text installed_version
        text fixed_version
        text ecosystem
        text target
        text package_identity
        text severity
        text severity_source
    }
```

- `images`: unique `(name, tag)`; seed the exact assignment list idempotently. Scheduling state belongs here.
- `scan_runs`: transitions from `running` to `succeeded` or `failed`; completed attempts have a finish timestamp. Failed attempts contain a bounded error message. Select the latest successful run per image for vulnerability queries, and the latest attempt separately for status.
- `scan_reports`: original report text, keyed by scan ID with cascade deletion. Saved atomically with scan completion/failure when readable, within the limit, and free of NUL bytes. Legacy attempts are not backfilled; failed processes without output have no report.
- `cves`: canonical CVE identity and descriptive metadata. New nonempty text updates the shared metadata; omitted titles or descriptions preserve known values, including across package findings in one report. Effective severity is derived from findings in the requested scope rather than stored as a global mutable value.
- `findings`: one CVE affecting one package occurrence in one scan. Fixed version and severity source may be absent. Package identity combines Trivy's UID (falling back to package ID/PURL), package name, installed version, and package path. Uniqueness includes scan, CVE, ecosystem, target, and package identity.
- Indexes support image/tag lookup, latest scans per image, findings by scan, and findings by CVE. A partial unique index prevents two running scans for an image.

## Scheduling and failure policy

- Due images run immediately on startup; subsequent scans target 15-minute intervals. Do not wait 15 minutes before the first scan.
- Scan one image at a time to bound resource use and avoid Trivy cache contention. Never run two attempts for one image simultaneously. Slow scans can delay later images; the 15-minute interval is a scheduling target, not a completion-time guarantee.
- An attempt has a timeout; one failed image does not abort other due images. Retry at the next scheduled interval initially, avoiding an extra retry subsystem.
- On shutdown, stop scheduling, terminate or finish active subprocesses within a bounded grace period, and close database connections.
- Database connection loss exits the worker with failure so Compose can restart it. An intentional shutdown exits cleanly. A one-shot batch exits with failure if any scan fails; the scheduled worker continues to the next image after individual scan failures.
- Recover attempts left running by an interrupted worker before scheduling them again. This policy assumes one worker instance.
- Scan from the registry using the configured platform; preserve the returned digest and keep Trivy's vulnerability database/cache current. Avoid claiming repeatable CVE counts across database updates.

## Deliberate limitations

The initial service is local, unauthenticated, and configured for ten public images. No horizontal worker scaling, historical-results API, custom frontend, or stable pagination snapshots across requests. History is intentionally bounded; export reports that need longer-term preservation. These limitations should stay explicit rather than being hidden behind unused abstractions.

Only identifiers matching the CVE format are returned; vendor-only advisory IDs are excluded from this assignment's CVE endpoints. Trivy emits end-of-life/coverage warnings for several assigned images. A successful scan with no reported CVEs does not prove the image is vulnerability-free.

## Development tooling note

Drizzle Kit's legacy loader depends on an esbuild version affected by [GHSA-67mh-4wv8-2f99](https://github.com/advisories/GHSA-67mh-4wv8-2f99). `package.json` overrides only that dependency to 0.25.12, matching the supported line used directly by Drizzle Kit. A sample TypeScript-to-SQL generation check passed after the override. Revisit the override when upgrading Drizzle Kit; generation alone does not verify migration application against PostgreSQL.
