# Code review — 2026-11-30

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

## Improvements to defer

- **Retention:** worth adding if the scanner will run for days or weeks. Keep the latest successful scan for every image, plus a bounded history of attempts; never delete the successful snapshot merely because a newer attempt failed.
- **Pagination:** the global CVE response is already the largest endpoint. Add it when expanding the image set or building a UI that fetches results incrementally.
- **Database deadlines:** connections have a five-second timeout, but queries have no explicit deadline. Add statement/lock deadlines and timeout-specific API handling before running against a shared or remote database where long locks and network stalls matter.
- **Worker freshness:** `/health` deliberately checks only API/database availability. A worker heartbeat or stale-scan alert would be useful for unattended operation, but is unnecessary for the assignment demonstration.

Keep the local pgAdmin convenience configuration local. Its automatic login and development credentials are intentional; changing it into a shared deployment would require a separate access-control decision.

## Interview readiness

The most useful next step is rehearsing the walkthrough: explain one scan, a failed rescan preserving results, distinct-CVE counts, contextual severity, and the database transaction. Avoid adding Kafka, Redis, Temporal, cloud deployment, or a custom frontend without a requirement that needs them.
