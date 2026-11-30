# AI usage

Codex assisted with reading the assignment, comparing a small TypeScript/PostgreSQL architecture, and drafting the task checklist and design decisions.

Codex also drafted the proposed API contract, schema diagram, and interview walkthrough, and prepared TypeScript configuration, environment validation, unit tests, and a GitHub Actions workflow.

## What helped

- Identifying important data semantics early: latest successful results, CVEs versus package findings, and contextual severity.
- Turning the deliverables into an explicit verification checklist.
- Making planned behavior explicit in the docs before implementation, especially severity aggregation and failed rescans.

## Corrections and limits

- The initial recommendation mentioned Node.js 26. The implementation targets supported Node.js 24 LTS to match the available local runtime.
- Docker, PostgreSQL, and Trivy were unavailable on PATH during initial inspection. Setup and runtime claims must be verified separately.
- The first type check caught missing explicit Node types under the installed TypeScript version. Added `types: ["node"]` and reran the check successfully.
- Dependency installation revealed a legacy esbuild vulnerability under Drizzle Kit. A scoped override removed the audit finding; sample migration generation still worked. This is a tooling fix, not validation of the application schema.

## Verification so far

Local type checking, formatting, all 15 configuration tests, and the build passed. `npm audit` reported zero vulnerabilities after the scoped update. Database/API/scanner integration behavior has not been implemented or verified yet.

Keep this record current as implementation progresses. Document corrections and limits as well as assistance.

## Database and scanner foundation

Codex implemented the Drizzle schema/migration, scan lifecycle, Trivy subprocess adapter, and report parser. A real scan was inspected before selecting package identity fields; a reduced fixture is committed. PostgreSQL tests verified atomic rollback, failed rescans, duplicate seeding, overlap prevention, and interrupted-run recovery. Twenty-one unit tests and seven database tests passed. The API and worker loop are the next verification boundary.

The user requested a later Node.js 26 LTS upgrade; it is tracked explicitly in `TASKS.md`.

The upgrade is now implemented in package engines, `.nvmrc`, Node type definitions, Docker, and CI. Local verification used an official Node 26.13.1 binary checked against Node's published SHA-256 checksum. The system-wide Node installation was not changed.

## Working flow

Codex implemented the SQL query layer, five API endpoints, and single-worker scheduling loop. The initial query code used an incorrect Drizzle transaction option (`readOnly`); the type check caught it and it was corrected to `accessMode: 'read only'`. Twenty-six unit tests and 18 PostgreSQL integration tests passed, followed by real scans of all ten assigned images and live checks of all five endpoints. Subprocess tests use a fake executable for deterministic timeout, cancellation, and malformed-output cases.

## Container delivery

Codex prepared the Node 26 multi-stage image and Compose services with automatic migrations, health checks, non-root runtime, and persistent database/cache volumes. The complete local suite now has 26 unit tests and 20 PostgreSQL integration tests; all passed on Node 26.13.1. The running Compose API reports healthy with Node 26.13.1 and Trivy 0.76.2. Fresh-clone verification is tracked separately.
