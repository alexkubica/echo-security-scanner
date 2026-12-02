# Design

The original submission is preserved on `first-attempt`. This revision addresses the review's two main concerns: managed scheduling and idiomatic Drizzle queries. Verification evidence is tracked in [TASKS.md](TASKS.md).

## Scope and boundaries

Scan the ten assigned images on a 15-minute cadence and expose current vulnerability results. One TypeScript repository contains independent Fastify API and worker entry points. PostgreSQL stores application data and pg-boss jobs. Trivy runs as a subprocess outside database transactions, using registry access without a Docker socket. pgAdmin provides local database inspection.

The [C4 diagrams and decision workflows](docs/ARCHITECTURE.md) show the processes, ownership checks, and publication boundary. API requests never invoke Trivy.

## Decision 1: keep the existing stack

Use strict TypeScript on Node.js 26, Fastify request/response schemas, PostgreSQL 17, and Drizzle with committed migrations. The reviewer explicitly liked the frameworks and readable organization. Keep HTTP, queue orchestration, scanner parsing, and database access separate; avoid a generic repository layer that hides the actual queries.

## Decision 2: pg-boss owns durable jobs

The original worker serialized all scans behind a global advisory lock. A slow image delayed every other image, recovery required restarting that worker, and horizontal execution was impossible.

Use pg-boss on the existing PostgreSQL instance. It owns durable claims, heartbeat expiry, retries/backoff, recurring dispatch jobs, and cross-process coordination. Each worker has `SCAN_CONCURRENCY` execution slots (default two); additional worker processes add capacity. Each slot has a separate Trivy cache directory because the embedded cache database cannot be shared by simultaneous Trivy processes. The path includes hostname, process ID, slot, and platform. Container restarts generally reuse their cache; recreations or native process IDs can leave old cache directories, which can be removed when no worker uses them.

BullMQ would also fit, but adds Redis and makes queue/result publication a cross-database operation. Temporal would fit a longer multi-step remediation workflow, but is unnecessary for one external scan followed by persistence. A custom PostgreSQL lease queue would demonstrate the mechanics but leave us responsible for more scheduling and recovery code. pg-boss provides those mechanics while keeping local infrastructure small.

The application uses pg-boss's Drizzle adapter so enqueueing plus cadence advancement, and acknowledgement plus result publication, each share one PostgreSQL transaction. There is no enqueue/commit gap requiring an outbox here. pg-boss maintains its own `pgboss` schema on startup; Drizzle migrations own the application's `public` schema.

## Decision 3: explicit scheduling policy

A scan target is `(image, platform)`, with its own persisted `next_scan_at`.

- New targets are immediately due. Startup dispatches due targets before accepting work.
- A pg-boss recurring dispatcher checks targets every five seconds, independently of scan execution. It locks due target rows with `FOR UPDATE SKIP LOCKED`, inserts jobs, and advances their next due timestamps in one short transaction.
- Cadence is anchored to the existing due timestamp: advance by enough whole 15-minute intervals to reach the next future occurrence. Do not calculate the next run from scan completion.
- After downtime, coalesce missed occurrences into one scan; do not replay every missed interval.
- An exclusive queue key per target allows one outstanding job across created, retrying, and active states. A tick while that target is busy is skipped, and cadence advances. It does not append a second scan behind the active one.
- `--once` dispatches currently due targets and waits for the jobs it creates, including their retries. It does not install/consume recurring dispatch jobs. If nothing new is due, it exits successfully. Use the regular worker to resume existing queued work after a crash.

This is a scheduling target, not a guarantee that every scan finishes within 15 minutes. Execution capacity, registry limits, and scan duration still determine freshness. Increasing workers must account for CPU, disk, network, and registry limits. A scheduled dispatcher remains appropriate for twenty targets; very large inventories would need bounded dispatch batches and a due-time index.

## Decision 4: ownership, recovery, and retries

Each queue job has an ID and attempt number. An application scan run records both; a unique constraint prevents duplicate attempt records. A partial unique constraint permits one running attempt per image/platform.

1. Verify ownership through pg-boss in a short transaction, then create the running attempt. A newly claimed retry may mark the previous interrupted attempt for that target failed.
2. Run Trivy outside the transaction. pg-boss renews the job heartbeat and supplies an abort signal; shutdown also cancels the subprocess, escalating from SIGTERM to SIGKILL after two seconds.
3. To publish, acknowledge the **job ID and attempt number** and persist the report, CVEs, findings, and successful scan status in the same transaction. The guarded acknowledgement locks the queue row. If ownership changed, the transaction publishes nothing.
4. After commit, a process can die before its handler returns without causing another publication: the queue acknowledgement already committed with the data. Execution may happen more than once after a crash; result publication is guarded and atomic. This is not a claim of exactly-once external execution.
5. Heartbeat expiry or the job's maximum duration allows another worker to recover abandoned work. The heartbeat window is 30 seconds, supervision runs roughly every five seconds, and the duration limit is the Trivy timeout plus 60 seconds. Recovery also includes retry delay and database availability; it is not a one-second guarantee.
6. A maintenance job reconciles abandoned final attempts and prunes history every minute. Startup also reconciles. It checks each attempt's queue ownership; it never marks every running scan failed merely because another worker started.

Transient failures (timeouts, connection errors, registry 429/5xx, selected database availability/deadlock errors) receive at most two retries by default, with pg-boss exponential backoff starting at 30 seconds and capped at five minutes. Failed attempts remain visible. Permanent failures such as a missing executable, invalid report, or unavailable image terminate the queue job as `cancelled`; the application attempt is `failed`. Retry exhaustion produces queue state `failed`. Both become eligible again at a later scheduled occurrence. Classification of Trivy's textual errors is pragmatic and imperfect; structured scanner error categories would improve it.

If failure recording itself cannot commit, pg-boss retries the unacknowledged job, and an expired ownership record prevents the old worker from publishing later. SQL/bound values are excluded from stored persistence errors and application logs.

## Decision 5: independent platform snapshots

`images` describes the assigned name/tag; `scan_targets` describes the architecture-specific work. Both AMD64 and ARM64 scans may run for one image, with separate cadence, attempts, recorded digest, retention, and current findings. Trivy may report the same repository/index digest for both architectures; platform remains part of the identity. The live smoke check also inspected each raw report’s actual architecture. Set `SCAN_PLATFORMS=linux/amd64,linux/arm64` to schedule both. The previous `SCAN_PLATFORM` setting remains the single-platform fallback.

Every vulnerability endpoint accepts `platform`, defaulting to `linux/amd64` for compatibility. Queries never combine platforms implicitly. Unsupported targets return 404 for the image detail route; a platform with no configured targets has an empty global list. Changing the configured platform list does not delete existing targets/history; previously queued jobs may finish, while new dispatches use the current list. Worker replicas should use the same configuration.

Migration `0002` preserves old platform history and due timestamps, adds default AMD64 targets, and marks old ownerless running attempts failed. Stop the original worker and API before upgrading because the migration moves `next_scan_at` from images to targets. No data reset is required.

## Decision 6: typed Drizzle reads and stable result semantics

Use Drizzle CTEs, `selectDistinctOn`, typed joins, grouping, aggregate helpers, and schema-derived selections. Keep focused SQL expressions for PostgreSQL-specific operations: severity ranking, window ranking for retention, the database clock, and conflict-update expressions. Whole handwritten application SELECT/DELETE statements and SQL-built JSON objects are removed. SQL migrations and manual inspection queries remain normal SQL.

Select the latest successful scan per image **within the requested platform**, ordered by start timestamp and ID. The latest attempt is separate so failed rescans remain visible without deleting useful results. Counts are null before the first success; a successful empty scan has zero counts.

Severity belongs to a package finding and its source, not globally to the CVE. Count distinct CVEs using the highest severity in the requested scope, then filter. Count and paginate in PostgreSQL; load all package occurrences only for the selected CVE page. Multi-query responses use a repeatable-read, read-only transaction. Different HTTP pages can still observe different snapshots; stable cursors are deferred.

Writes are atomic even when CVEs/findings are inserted in 500-row batches. Sort shared CVE upserts by ID to keep concurrent lock acquisition consistent. Database statement/lock/connection deadlines bound individual operations; they do not impose one deadline on a whole multi-statement transaction.

## Decision 7: bounded diagnostics and retention

Store original reports as text in `scan_reports`, separate from queryable findings. This permits retaining malformed JSON. Reports above 25 MiB are rejected before loading; the temporary file can grow while Trivy writes it. PostgreSQL cannot store NUL in text: omit those raw reports and record the reason; sanitize NUL in diagnostic messages.

Retain the newest `SCAN_HISTORY_LIMIT` completed attempts per image/platform (default ten), plus its latest success and running work. Cascades delete findings/reports; orphan CVE metadata is removed. Scan queue jobs have separate one-day completed-job retention. Queue history is operational bookkeeping, not the authoritative vulnerability result or a permanent audit log.

## Database schema

The composite target foreign key prevents attempts for unconfigured image/platform pairs. `job_id` and `job_attempt` are nullable for migrated and direct persistence-test attempts. They deliberately have no foreign key to pg-boss jobs because queue history expires independently.

```mermaid
erDiagram
    images ||--o{ scan_targets : configures
    scan_targets ||--o{ scan_runs : attempts
    scan_runs ||--o{ findings : contains
    cves ||--o{ findings : describes
    scan_runs ||--o| scan_reports : retains
    images {
        uuid id PK
        text name
        text tag
    }
    scan_targets {
        uuid id PK
        uuid image_id FK
        text platform UK
        timestamptz next_scan_at
    }
    scan_runs {
        uuid id PK
        uuid image_id FK
        text platform FK
        uuid job_id
        integer job_attempt
        text status
        timestamptz started_at
        timestamptz finished_at
        text error
        text image_digest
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
    cves {
        text id PK
        text title
        text description
    }
    scan_reports {
        uuid scan_id PK,FK
        text content
    }
```

`scan_targets` is unique on `(image_id, platform)`; the diagram's platform label is part of that composite key. Findings are unique per scan/CVE/ecosystem/target/package identity. The `pgboss` schema contains library-managed jobs, queues, schedules, and operational metadata.

## Deliberate limits

This is a local assignment, without authentication, arbitrary registry credentials, multi-tenancy, cloud deployment, a historical-results API, or a custom dashboard. pgAdmin and structured logs expose queue/attempt state. More architecture is not automatically better: the implemented ownership and recovery guarantees matter more than adding infrastructure or diagrams alone.
