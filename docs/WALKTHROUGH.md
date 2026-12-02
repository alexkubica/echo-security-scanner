# Interview walkthrough

## Explain the problem and revision

The service scans ten assigned images on a 15-minute cadence and exposes their current CVEs. A failed scan must not erase useful results. The original submission is available on `first-attempt`; this revision adds managed jobs, independent platform targets, and typed Drizzle queries.

Start with the [C4 context and container diagrams](ARCHITECTURE.md). Fastify serves data; workers invoke Trivy; PostgreSQL stores both application data and pg-boss jobs. pgAdmin is a local inspection tool. There is no HTTP call from the API to the worker.

## Run and inspect

Follow the [README](../README.md) setup, then open Swagger at `/docs/` and call `/api/images`. Explain null counts before a first success, zero after a clean scan, and `latestAttempt` separately from the successful `scan`.

Query an image's CVEs with a severity filter, then query one returned CVE's affected images. Show that package occurrences are preserved while summary counts count CVEs once. Use `limit` and `nextOffset` to explain database pagination and cross-request consistency limits.

In pgAdmin, inspect `images → scan_targets → scan_runs → findings` and `scan_reports`. Then inspect `pgboss.job`: job ID and retry count correspond to the application attempt's `job_id` and `job_attempt`. Queue state and application scan status serve different purposes.

## Trace the main guarantees

1. [Scheduling workflow](ARCHITECTURE.md#workflow-startup-recovery-and-scheduling): recurring dispatch is independent of scan execution. Target locks and enqueue/cadence transactions prevent lost or duplicate scheduling.
2. [Attempt workflow](ARCHITECTURE.md#workflow-one-scan-attempt): check ownership, scan outside the transaction, atomically acknowledge and publish. A failed write rolls everything back.
3. [Recovery workflow](ARCHITECTURE.md#workflow-crash-recovery-and-stale-workers): lease expiry, retry delay, new attempt number, and fencing. Starting another worker does not invalidate healthy work.
4. [Query workflow](ARCHITECTURE.md#workflow-image-cve-response): latest successful snapshot within a platform, effective severity, count/page in PostgreSQL, then full package details.

Read `src/worker/scheduler.ts`, `src/worker/scan-job.ts`, and `src/db/queries.ts` alongside these diagrams. Explain the transactions and failure paths before discussing library APIs.

## Demonstrate the review improvements

- Start two worker replicas using the README command. Each has two slots by default; a slow target does not prevent other targets from progressing. Capacity is configurable, not unlimited.
- Set both platforms and query `?platform=linux/arm64`. History, current results, and retention remain independent of AMD64.
- Run `npm run test:integration` against `scanner_test`. The queue tests use real PostgreSQL/pg-boss and include a killed child process, late worker completion, duplicate replay, concurrent dispatch, bounded retries, and simultaneous workers. They inject deterministic scanner results so registry availability does not decide the test outcome.
- Explain why a transient failure retries soon while malformed output waits for the next scheduled occurrence. Show that a failed rescan leaves the last successful snapshot available.

## Be ready to discuss tradeoffs

- pg-boss reuses PostgreSQL and permits atomic queue/result transactions. BullMQ would add Redis and a publication coordination problem; Temporal is more attractive for multi-step remediation workflows.
- The 15-minute cadence is a scheduling target. Busy occurrences and missed intervals coalesce; there is no unlimited catch-up queue. Completion freshness still depends on capacity.
- At-least-once execution can repeat Trivy work after a crash. An attempt-number guard protects publication; this is not exactly-once external execution.
- SQL is still appropriate for migrations and focused PostgreSQL expressions. Drizzle owns selection, joins, CTEs, aggregation, paging, and deletion structure.
- Severity is contextual. Tags can move; platforms and vulnerability-database updates change results. Digest metadata helps explain what was scanned.
- Queue history expires separately from application history. The newest successful result survives retention even after repeated failures.
- Error classification uses Trivy's text, caches cost disk per slot, and arbitrary registries/authentication/multi-tenancy are outside scope.

## Before presenting

Exercise the documented setup on a fresh database, run checks/build/integration tests, and try the Postman collection. Confirm the diagrams match the code. Explain one real failure and what the regression test proves. Read [AI_USAGE.md](../AI_USAGE.md) and be candid about both assistance and the overly reassuring original review.
