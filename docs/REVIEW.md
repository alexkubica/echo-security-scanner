# Code review — 2026-11-30

Historical review of the `first-attempt` submission. Its singleton-worker assumptions and performance observations do not describe the managed-worker revision. See [DESIGN.md](../DESIGN.md) and the second-attempt verification in [TASKS.md](../TASKS.md) for current behavior.

Reviewed the assignment, every source module, schema and migration, tests, Docker/Compose, CI, and documentation. The architecture fits the assignment: a small API, one scanner worker, and PostgreSQL. No additional infrastructure is needed for the ten-image scope.

## Findings fixed

| Priority | Finding and consequence                                                                                                                                           | Change and regression coverage                                                                                                                                                                                |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P1       | Losing the worker's database session followed the same path as an intentional shutdown: exit status 0, with no automatic recovery. Scanning could remain stopped. | Log database failure, exit with status 1, clean up startup failures, and restart the Compose worker on failure. Process tests distinguish connection loss from SIGTERM and retain the singleton-worker check. |
| P2       | A one-shot batch returned status 0 even when Trivy failed for every image.                                                                                        | `scan:once` returns status 1 when any attempted scan fails, while still attempting the remaining images. A missing-executable process test verifies all ten failed attempts.                                  |
| P2       | Missing title/description fields in a later package or scan overwrote known CVE text with empty strings.                                                          | Merge nonempty text within a report and preserve stored text during upserts. A database regression covers both cases and confirms that new descriptions still update.                                         |
| P2       | The API converted malformed JSON and oversized request errors into server errors.                                                                                 | Preserve framework 4xx statuses without exposing internals. Regressions verify 400 and 413 responses.                                                                                                         |
| P3       | Temporary checkouts under the ignored `work/` directory could enter test discovery.                                                                               | Exclude `work/**` from both test commands.                                                                                                                                                                    |
| P3       | CI used deprecated Node 20 action runtimes.                                                                                                                       | Upgrade the official checkout/setup-node actions to v7; the project continues to run on Node 26.                                                                                                              |

The behavioral regressions were run before the fixes and failed for the expected reasons. The existing tests already covered atomic persistence, previous-success preservation, empty results, deduplication, severity aggregation, scheduling, and scanner cancellation.

## Performance observations

Measured five sequential calls per query against the local database, with 58 scan attempts, 23,833 findings, and 995 stored CVEs at the start of the review. These are local observations, not a concurrent load test or a production capacity claim.

| Query                     | Warm calls | Response size |
| ------------------------- | ---------- | ------------- |
| Image summaries           | 6–7 ms     | About 5 KB    |
| Global CVEs               | 10–13 ms   | About 652 KB  |
| nginx CVEs and packages   | 5–9 ms     | About 218 KB  |
| One CVE's affected images | About 1 ms | About 1.4 KB  |

The first image-summary read took 48 ms, including opening the database connection. A later storage check reported 11 MB for the findings table and its indexes, and 20 MB for the database. No measured bottleneck justified caching, parallel scans, or new indexes.

## Verification

Type checking, formatting, build, 26 unit tests, and 26 PostgreSQL integration tests pass. The rebuilt Compose stack starts successfully, all five live endpoints respond, and malformed JSON returns 400. An isolated worker on `scanner_test` restarted automatically after its database lock session was terminated and acquired a new lock. Both test commands exclude a deliberately failing test placed in `work/`. The npm audit reports zero known vulnerabilities at review time.

## Follow-up improvements

The follow-up implements the previously deferred retention, CVE pagination, and database deadlines. It also adds separate raw-report storage, generated OpenAPI/Swagger UI, and Postman examples. See `DESIGN.md` for the choices and remaining limitations, and `TASKS.md` for current verification. Performance numbers above describe the original unpaginated baseline.

Still deferred: worker heartbeat or stale-scan alerts for unattended operation. `/health` checks API/database availability only. The assignment demonstration can inspect `latestAttempt` and successful scan timestamps.

Keep the local pgAdmin convenience configuration local. Its automatic login and development credentials are intentional; changing it into a shared deployment would require a separate access-control decision.

## Interview readiness

The most useful next step is rehearsing the walkthrough: explain one scan, a failed rescan preserving results, distinct-CVE counts, contextual severity, and the database transaction. Avoid adding Kafka, Redis, Temporal, cloud deployment, or a custom frontend without a requirement that needs them.

## Second thorough pass — 2026-11-30

Reviewed the current assignment contract, every source module, schema/migrations, unit/integration tests, Docker/Compose, CI, Postman collection, and setup/API/design documents. This pass included the newer pagination, raw-report storage, retention, and database deadlines.

### Findings fixed

| Priority | Trigger and impact                                                                                                                                                                                                                                                            | Fix and regression                                                                                                                                                                                                                                                                                                      |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P2       | When saving findings failed, the worker copied Drizzle's error message into `scan_runs.error` and logs. That message included the SQL and bound package/report values, which `/api/images` could then expose. Startup database failures used the same unsafe logging pattern. | Share safe database-error handling between the API and worker. Query failures retain an actionable error code without SQL or bound values. A real duplicate-row persistence failure verifies safe status/logs, preserved raw output, continued scanning of other images, and retention of the prior successful results. |
| P2       | When all pool connections stayed occupied, or a database connection closed during startup, the driver supplied an error without a code. The API returned 500 instead of the documented 503.                                                                                   | Normalize those driver errors and classify network availability errors consistently. Regressions hold all five pool connections and use a disposable TCP listener that closes a connection; both cases now return 503 with a generic message.                                                                           |

All three failure scenarios were reproduced with failing regression tests before their fixes. Added subprocess coverage for cancellation before startup and forced termination when a child deliberately ignores SIGTERM; the latter waits for child readiness rather than assuming a fixed startup speed.

The Postman collection also passed against an empty test database: eight requests and fifteen assertions, with reverse lookup correctly skipped before any CVEs are available. This supplements the populated-database checks from the earlier review.

No other assignment-blocking issue was identified in this pass. The existing indexes and small API/worker/PostgreSQL architecture remain appropriate for the measured workload. Retention preserves the latest successful scan, and paginated responses keep complete package lists and consistent reads within each request.

The documented limits remain intentional: local access without authentication, no worker-freshness guarantee from `/health`, no stable snapshot across separate page requests, and a raw-report size check after Trivy finishes writing its temporary output. This review does not claim production readiness or exhaustive fault/load coverage.

Verification after fixes: type checking, formatting, build, 32 unit tests, and 42 PostgreSQL integration tests passed. The rebuilt Compose stack is healthy, the live Postman collection passed nine requests and seventeen assertions, and the OpenAPI document still describes all five endpoints. All ten images retain successful results. Dependency audit found zero known vulnerabilities.

## Third thorough pass — 2026-11-30

Focused on malformed scanner output, transaction failure paths, scheduling, and consistency between the API and retained scan history. No new infrastructure or schema changes are needed.

### Finding fixed

**P2 — corrupt output could prevent recording a failed scan.** PostgreSQL text columns reject NUL bytes. If a malformed report or scanner diagnostic contained one, the transaction recording failure also failed, leaving the attempt running and stopping the remaining images in the batch. Three regression cases reproduced this with NUL in the report, diagnostic, or both. Failure recording now replaces diagnostic NUL bytes with `[NUL]`, omits reports that cannot be stored, and puts the omission reason in the attempt error. All other due images continue. Ordinary malformed text reports remain retained unchanged.

### Independent query check

A temporary verification script populated a dedicated test database with four deterministic mixed histories totaling 75 attempts. It compared API responses with an independent in-memory model: never-scanned images, clean scans, failed rescans, running attempts, historical-only CVEs, multiple package occurrences, all severity levels, filtered pages and offsets beyond the end, and reverse lookups. After retaining just one completed attempt per image plus the latest successful scan and running work, every saved API response remained identical. All 1,636 requests passed. This is broader scenario coverage, not an exhaustive concurrency or load test.

Verification after the fix: type checking, formatting, build, 32 unit tests, and 45 PostgreSQL integration tests passed (77 total). The rebuilt local Compose stack is running with healthy API/database/pgAdmin services. The live Postman collection passed all nine requests and seventeen assertions, OpenAPI documents all five routes, and all ten images retain successful results. No further assignment-blocking issue was found in this pass. The previously documented operating limits remain.
