# Echo Scanner: Revision Summary

2 December 2026. Verified application: `b3383e3`.

This revision addresses the scheduling and Drizzle feedback. [Compare the preserved first attempt with the verified revision](https://github.com/alexkubica/echo-security-scanner/compare/b2204ba24cfba50d17381117a612312d56bad6f9...b3383e37a63213c2be1668d23286eea31b7ba299).

## Changes

- **Scheduling:** pg-boss replaces the singleton loop: five-second dispatch, 15-minute target cadence, and coalesced missed or overlapping occurrences.
- **Workers:** Configurable concurrency, multiple replicas, isolated Trivy caches, heartbeat recovery, and bounded retries with backoff.
- **Publication:** Queue acknowledgement and results commit atomically. Attempt ownership blocks stale workers; previous successful results remain available.
- **Platforms:** Independent image/platform schedules, history, retention, and API filtering. The migration preserves existing scans; AMD64 remains the default.
- **Queries:** Typed Drizzle CTEs, joins, aggregates, and pagination replace full raw queries. Small PostgreSQL expressions remain.
- **Hardening and docs:** Consistent CVE lock order, corrected retry classification, expanded failure tests, and refreshed setup, API examples, diagrams, tasks, and AI notes.

## Verification

Passed: 98 tests (46 unit, 52 PostgreSQL integration), type/format checks, build, Compose validation, and 9 live Postman requests with 17 assertions. [Application CI passed](https://github.com/alexkubica/echo-security-scanner/actions/runs/46851669937).

Live scheduling on 2 December 2026 (UTC):

| Jobs queued at | Successful image scans |
| -------------- | ---------------------- |
| 09:54:51.008   | 10 / 10                |
| 10:09:51.066   | 10 / 10                |
| 10:24:50.995   | 10 / 10                |

Three real cycles were 900.058 and 899.929 seconds apart, with no worker restart. These are enqueue times; completion still depends on execution capacity.

## Commit comparison

Application scope: three commits, 37 changed files.

- [bcddfe6](https://github.com/alexkubica/echo-security-scanner/commit/bcddfe642f7f02564476e74f12e816fe58107856) — Task plan and review checklist.
- [3e166cc](https://github.com/alexkubica/echo-security-scanner/commit/3e166cc6fae7977cbd05f9586de83c5b2549e292) — Managed jobs, platform targets, Drizzle queries, tests and docs.
- [b3383e3](https://github.com/alexkubica/echo-security-scanner/commit/b3383e37a63213c2be1668d23286eea31b7ba299) — HTTP retry-classification fix and regression tests.

[Live branch comparison: first-attempt to main](https://github.com/alexkubica/echo-security-scanner/compare/first-attempt...main).
