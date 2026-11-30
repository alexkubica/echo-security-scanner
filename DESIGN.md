# Design

Status: initial decisions; update this document when implementation changes them.

## Scope

Scan the ten assigned images every 15 minutes and expose their latest successful vulnerability results through the five required endpoints. Prioritize a reproducible local setup, clear data semantics, and failure handling. Keep the original assignment unchanged.

## Architecture

One TypeScript codebase has an API entry point and a worker entry point. Both use PostgreSQL. The worker invokes Trivy as a subprocess and validates its JSON report. Routes do not invoke scans.

```mermaid
flowchart LR
    Client --> API[Fastify API]
    API --> DB[(PostgreSQL)]
    Worker[Scheduled worker] --> Trivy[Trivy CLI]
    Trivy --> Registry[Container registry]
    Trivy -->|JSON report| Worker
    Worker --> DB
```

## Decisions

### 1. TypeScript, Fastify, PostgreSQL, and Drizzle

Context: the exercise combines a small REST API, relational queries, and an external scanner.

Decision: use strict TypeScript, Fastify schemas, PostgreSQL transactions, and Drizzle with committed SQL migrations. Use supported Node.js 24 LTS, which is already available locally.

Alternatives: SQLite would simplify setup; a larger framework would provide more conventions. PostgreSQL fits the query patterns and makes transaction behavior explicit without a large framework.

Consequences: local setup needs a database; Compose should provide it. Keep SQL and schema readable and avoid generic repository abstractions.

### 2. Separate API and worker; single worker instance

Context: scanning is slow external work and must not block API requests.

Decision: one worker manages the fixed image list and 15-minute schedule. Bound concurrency, prevent overlapping work, record failures, and resume due work after restart.

Alternatives: an in-process API scheduler, a broker, or Temporal. Separate processes isolate scanning while a single worker keeps scheduling explainable.

Consequences: this is deliberately not a distributed job platform. Horizontal worker scaling would require revisiting claims, leases, and scheduling. Defer brokers, workflow engines, analytical databases, and cloud deployment.

### 3. Latest successful snapshot

Context: a failed or partial scan must not erase valid vulnerability data.

Decision: create a scan attempt before running Trivy. Save its complete findings and publish the successful scan in one short transaction after scanning. Queries use the latest successful scan per image. Failures retain previous results and expose the failed attempt separately.

Consequences: never-scanned images are distinguishable from successful scans with zero CVEs. Historical attempts support debugging; retention is an explicit small-scale limitation.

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
