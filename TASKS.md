# Assignment tasks

Keep this checklist current. A checked item means implemented and verified, not merely planned.

Current milestone: second attempt implemented and verified after reviewer feedback. The original submission is preserved on `first-attempt` at `b2204ba`; the verification records below describe that version until superseded.

## Second attempt: managed scans and typed queries

- [x] Preserve and push the original submission as `first-attempt`.
- [x] Add pg-boss on the existing PostgreSQL instance; separate durable scheduling from scan execution.
- [x] Define startup, 15-minute cadence, missed-occurrence coalescing, overlap prevention, and bounded retry/backoff policies.
- [x] Support configurable concurrency and multiple workers without a global worker lock.
- [x] Recover expired jobs; fence obsolete attempts and make completion safe after duplicate delivery or lost acknowledgement.
- [x] Model image/platform scan targets, migrate existing history, and expose independent platform results through the API.
- [x] Replace whole handwritten application queries with Drizzle CTEs, joins, aggregation, and schema-derived selections; keep only focused SQL expressions.
- [x] Preserve atomic findings, prior successful results, safe diagnostics, raw reports, and retention per target.
- [x] Test independent workers, slow jobs, retry exhaustion, restart deduplication, crash recovery, idempotent publication, and multi-platform isolation against PostgreSQL/pg-boss.
- [x] Update Compose, configuration, README, API/Postman examples, schema/C4/workflow diagrams, walkthrough, and AI usage.
- [x] Verify upgrade and fresh setup, full checks/build, live Trivy scans, API examples, pushed commits, and CI.

Implemented design: keep Fastify/Drizzle/PostgreSQL; use pg-boss to manage durable jobs and ownership. A target is an image plus platform. Scheduling is independent of execution; redundant pending occurrences coalesce, retries are bounded, and the latest successful result is selected per target. A queue does not guarantee scan freshness without enough execution capacity. No cloud deployment or extra database service is needed.

Second-attempt implementation verification (2026-12-02): Node 26 type checking, formatting, build, 38 unit tests, and 52 PostgreSQL integration tests pass. The suite exercises real recurring dispatch, concurrent workers, a killed claiming process, stale completion, duplicate replay, retry exhaustion, atomic scheduling rollback, platform isolation, and the earlier persistence/API regressions. All seven Mermaid diagrams rendered and were visually inspected. Compose configuration validates. Live verification also passed: the upgrade retained all 100 original successful scans before normal retention resumed; two container workers completed all ten assigned images through managed dispatch. A separate fresh database migrated from scratch and ran simultaneous real Alpine AMD64/ARM64 scans; raw reports confirmed the actual architectures and both platforms passed all four vulnerability API queries. The temporary database was removed and the local stack returned to one worker with two slots.

The live Postman collection passed nine requests and seventeen assertions. OpenAPI documents all five routes and the platform filter; all 37 local documentation links/anchors resolve. Drizzle generation reports no schema drift. The build/install audit reported zero known vulnerabilities. [Implementation CI for `3e166cc`](https://github.com/alexkubica/echo-security-scanner/actions/runs/46850376308) passed checks, build, and integration tests on GitHub.

Final retry review: a regression reproduced false retries when an image digest contained `500`/`429`. HTTP-context matching fixes it; the final suite contains 46 unit tests and 52 integration tests. The API response example was refreshed from the upgraded application.

## Follow-up: live cadence audit and concise revision summary

- [x] Rerun all 46 unit tests and 52 PostgreSQL integration tests, type/format checks, and build.
- [x] Validate Compose and the running stack; rerun all nine Postman requests and seventeen assertions.
- [x] Confirm the actual 900-second cadence from persisted queue jobs and successful Trivy attempts, without shortening the interval or restarting the worker.
- [x] Compare `first-attempt` (`b2204ba`) with application revision `b3383e3` on GitHub: three commits and 37 changed files.
- [x] Create a concise English revision summary with fixed/live diff links and links explaining each commit; render and inspect the Word document and PDF export, and verify their hyperlinks.

Cadence evidence, captured on 2026-12-02: the worker started at 09:41:02 UTC and had zero restarts. All ten image jobs were queued at 09:54:51.008, 10:09:51.066, and 10:24:50.995 UTC; all thirty scans succeeded with distinct job IDs. Consecutive enqueue intervals were 900.058 and 899.929 seconds. The dispatcher schedule is every five seconds; the maintenance schedule is every minute. These measurements establish recurring enqueue cadence, not a completion deadline. The existing application configuration and data were left intact.

See the [English summary](docs/SECOND_ATTEMPT_SUMMARY.md) and [one-page Word version](docs/SECOND_ATTEMPT_SUMMARY.docx), or [PDF version](docs/SECOND_ATTEMPT_SUMMARY.pdf). The verified application commit's [CI run](https://github.com/alexkubica/echo-security-scanner/actions/runs/46851669937) passed.

## Definition of done

- [x] Working scanner, API, and database with clear module boundaries.
- [x] README includes prerequisites, local setup, run, and test commands.
- [x] Every required API endpoint is documented with example requests.
- [x] Database schema is described and diagrammed.
- [x] Fresh-clone instructions are exercised and limitations are recorded.
- [x] Interview walkthrough explains the data flow, decisions, and failure behavior.

## 1. Planning and foundation

- [x] Preserve the original assignment in `HOME_ASSIGNMENT.md`.
- [x] Record architecture decisions and scope in `DESIGN.md`.
- [x] Add concise coding-agent instructions and this task tracker.
- [x] Track AI assistance and blockers honestly.
- [x] Set up strict TypeScript, pinned dependencies, formatting, unit tests, and build commands.
- [x] Validate startup configuration without exposing connection credentials in errors.
- [x] Add a GitHub Actions workflow for checks and build.
- [x] Verify the first GitHub Actions run.
- [x] Upgrade the project to Node.js 26 LTS after the first working flow; verify tests, build, and containers on Node 26.
- [x] Provide separate API and worker entry points with validated configuration.
- [x] Draft the API contract with example requests, schema diagram, and interview walkthrough; clearly label them as proposed.

## 2. Database and scan lifecycle

- [x] Model images, scan runs, CVEs, and package findings; commit migrations.
- [x] Seed the ten exact image references from the assignment idempotently.
- [x] Persist scan attempts, errors, timestamps, digest, and platform.
- [x] Publish complete results transactionally; retain the last good scan after failure.
- [x] Define CVE counting, severity aggregation, and never-scanned semantics.
- [x] Recover interrupted runs and prevent overlapping work.

## 3. Trivy and scheduling

- [x] Inspect a real scan report and validate JSON at the integration boundary.
- [x] Extract CVE ID, severity, package, installed version, and fixed version.
- [x] Preserve package/target identity, unknown severity, and absent fixes.
- [x] Scan on startup when due and every 15 minutes with bounded concurrency.
- [x] Handle missing images, timeouts, malformed output, and individual failures.
- [x] Add graceful shutdown and persistent Trivy caching.

## 4. REST API

- [x] `GET /api/cves/:cve_id/images` includes affected package details.
- [x] `GET /api/images/:image_name/:tag/cves` supports severity filtering.
- [x] `GET /api/images` returns distinct CVE counts by severity and scan status.
- [x] `GET /api/cves` returns unique current CVEs with severity filtering.
- [x] `GET /health` reports database availability.
- [x] Validate inputs and provide predictable ordering/errors.

## 5. Verification and delivery

- [x] Test parsing, empty results, duplicate CVEs, unknown severity, and missing fixes.
- [x] Test persistence, rollback, failed rescans, and current-scan queries against PostgreSQL.
- [x] Test all API endpoints and severity validation.
- [x] Test scheduling, overlap prevention, and failure isolation.
- [x] Run a real Trivy-to-database-to-API smoke test.
- [x] Add Compose services, migration startup, health checks, and volumes.
- [x] Run the documented Compose workflow from a clean state.
- [x] Complete README, schema diagram, example requests, and walkthrough.
- [x] Review code for readability; run checks; commit and push to `main`.

## 6. Database access follow-up

- [x] Add a local pgAdmin service with a preconfigured database connection and persistent settings.
- [x] Document pgAdmin login, psql commands, GUI connection details, and custom ports.
- [x] Verify the browser connection and documented SQL.
- [x] Remove manual credential entry with desktop mode and an automatic development database password; verify existing-volume and fresh-start access.

## 7. Whole-project review

- [x] Review scanner, scheduling, persistence, queries, API, tests, deployment, and docs against the assignment.
- [x] Reproduce and fix worker failure reporting, one-shot exit status, client error responses, and missing CVE metadata.
- [x] Exclude scratch tests and update deprecated CI actions.
- [x] Verify regressions, container behavior, dependency audit, and query performance; record remaining tradeoffs in `docs/REVIEW.md`.

## 8. Assignment-focused follow-up

- [x] Generate OpenAPI and Swagger UI from complete request/response route schemas.
- [x] Provide a Postman collection with all five endpoints, filters, pagination, and a live CVE capture.
- [x] Paginate both CVE lists after severity aggregation; preserve every selected CVE's packages.
- [x] Retain raw Trivy reports separately, including malformed output; bound report size.
- [x] Bound scan history while preserving running work and each image's latest successful scan.
- [x] Add database statement/lock/client deadlines and API timeout handling.
- [x] Verify migrations, tests, live Trivy-to-database results, Swagger interactions, and Postman requests.
- [x] Push the verified changes to main and confirm GitHub Actions.

## 9. Second thorough review

- [x] Re-read the assignment, source, tests, migrations, Compose, CI, and API/setup documentation.
- [x] Reproduce SQL/parameter exposure in worker failure status and incorrect HTTP status on pool exhaustion/connection loss.
- [x] Fix the reproduced failures and verify focused regressions.
- [x] Verify Postman before any successful scan; reverse lookup skips cleanly.
- [x] Verify subprocess termination fallback, full checks, rebuilt containers, and live API examples.
- [x] Record review conclusions and verification evidence.

## Blockers and attempts

- Hosting was canceled at the user's request after Oracle signup failed. Deployment configuration and temporary test resources were removed; no cloud resources were created.
- Initial environment lacked Docker/PostgreSQL/Trivy. This was resolved by installation and verified through actual scans, database tests, and Compose startup.
- Resolved: Docker 29.9.3 and Trivy 0.76.2 are now available. PostgreSQL 17 runs through Compose.
- Dependency audit found a vulnerable legacy esbuild dependency under Drizzle Kit. Added a scoped override to esbuild 0.25.12; audit now reports zero vulnerabilities. Verified sample PostgreSQL migration generation without connecting to a database.

## Verification record

- Local `npm run check`: type check, formatting check, and 26 configuration/parser/subprocess tests passed.
- Local `npm run build`: passed.
- Schema migration and idempotent image seeding passed against PostgreSQL 17; 20 database/API/worker integration tests passed on Node 26.13.1, including database-unavailability and second-worker rejection.
- Node 26.13.1 builds and runs in Compose with Trivy 0.76.2. API health and runtime versions verified.
- All ten real images scanned successfully. Live HTTP checks passed for all five endpoints, including reverse CVE lookup and severity filtering.
- A real `alpine:3.12` scan succeeded. Trivy warned about end-of-life coverage; a reduced report is committed as a fixture.
- Foundation CI passed on GitHub Actions: https://github.com/alexkubica/echo-security-scanner/actions/runs/46384907803.
- Node 26 CI passed: https://github.com/alexkubica/echo-security-scanner/actions/runs/46387986335.
- Fresh remote checkout of `c847667`: `npm ci`, checks, and build passed. Compose started with separate empty PostgreSQL/Trivy volumes; all ten scans and all five API routes passed. Migration/seeding rerun was idempotent.
- A real API response is saved in `docs/examples/alpine-cves.json`. Its timestamps, digest, and CVE count are a sample, not a fixed expected result for future scans.
- pgAdmin 9.19 starts healthy, imports the Echo Scanner connection, and returns all ten images through its Query Tool. Container `psql` lists the four application tables and runs the documented query; the host connection URL also works through the published port.
- Automatic pgAdmin access works with the existing profile and a separate empty settings volume: no UI login, master-password prompt, or database-password entry. The fresh instance connects and displays live database activity. The existing server was updated through its properties without replacing the volume or other settings.

Review verification: 26 unit tests and 26 PostgreSQL integration tests pass on Node 26, including six new regression cases. Type checks, build, formatting, and Compose validation pass. The rebuilt API serves all five endpoints and returns 400 for malformed JSON. An isolated container connected to `scanner_test` restarted after its lock session was terminated and reacquired the lock. Both test commands ignore a deliberately failing scratch test under `work/`. The npm audit reported zero known vulnerabilities. Performance observations and deferred work are in [the review](docs/REVIEW.md).

Follow-up verification: 30 unit tests and 39 PostgreSQL integration tests pass on Node 26. Type checking, formatting, build, migration application, and the rebuilt Compose stack passed. All ten assigned images completed real scans with raw reports stored (about 28 KB–4.9 MB each). Swagger's browser UI executed a HIGH-severity query and its next page with HTTP 200; the generated document includes all five endpoints. Newman executed all nine Postman requests and 17 assertions successfully, including a captured live CVE reverse lookup. The npm audit reports zero known vulnerabilities. The API response fixture was refreshed with pagination metadata.

Implementation commit `9ab9f09` is pushed to `main`; [its GitHub Actions run](https://github.com/alexkubica/echo-security-scanner/actions/runs/46405884237) passed all checks, build, and PostgreSQL integration tests.

Second review verification: 32 unit tests and 42 PostgreSQL integration tests passed (74 total), alongside type checking, formatting, build, and Compose validation. Three regression scenarios failed before their fixes and passed afterward: SQL/parameter exposure on persistence failure, pool exhaustion, and connection loss during startup. The rebuilt API passed all nine Postman requests and seventeen assertions; the empty-database run passed eight requests/fifteen assertions and skipped reverse lookup correctly. All five OpenAPI routes remain documented and all ten images have successful scans. Dependency audit: zero known vulnerabilities. See the second-pass findings in `docs/REVIEW.md`.

## Third thorough review

- [x] Recheck scanner failure handling and current-result queries against the assignment.
- [x] Reproduce NUL-byte failures in raw reports and diagnostics; verify that failed attempts are recorded and the other nine images still run.
- [x] Compare API results with an independent model across four mixed scan histories and retention cleanup: 75 attempts and 1,636 requests passed.
- [x] Run the full checks, rebuild local containers, and verify the live Postman collection.
- [x] Record final review conclusions and verification evidence.

Third review verification: 32 unit tests and 45 PostgreSQL integration tests passed (77 total), including all three corrupt-output regressions. Type checking, formatting, build, Compose validation/rebuild, and live checks passed. Newman completed nine requests and seventeen assertions; OpenAPI still documents all five endpoints and all ten images have successful results. The independent mixed-history check passed 1,636 requests before and after retention cleanup. See `docs/REVIEW.md` for the finding and limits.

## Submission diagrams

- [x] Add C4 system context and container views matching the local application.
- [x] Document decisions in startup/recovery, scan completion/failure, and image-result workflows.
- [x] Link diagrams from the README, design document, and interview walkthrough; verify rendering and documentation formatting.

Diagram verification: all five Mermaid diagrams rendered and were visually inspected; the C4 container layout was adjusted to keep labels readable. All 31 relative documentation links/anchors, formatting, type checking, and `git diff --check` passed. Changes are documentation-only; application test suites were not rerun locally. The walkthrough includes a submission checklist.

## Scope guardrails

Favor reasoning over volume. One API process, independently scalable workers, and PostgreSQL are sufficient; use pg-boss without adding another database service. Keep retries and scheduling understandable. Record unresolved issues and attempted fixes. Add infrastructure only when a requirement justifies it.
