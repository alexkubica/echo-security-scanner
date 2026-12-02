# AI usage

Codex assisted with planning, implementation, tests, documentation, and local verification. The user directed the scope, readability goals, commit workflow, and Node.js 26 upgrade.

## Second attempt after review

The reviewer liked the framework choices and file organization but wanted more managed scan scheduling and fuller use of Drizzle. Codex's original review gave too much weight to passing tests within the singleton design. The user authorized preserving that version on `first-attempt` and implementing managed jobs, typed queries, and multi-platform targets on `main`. Progress and new verification are tracked separately in `TASKS.md`.

Codex implemented pg-boss with atomic Drizzle enqueue/publication transactions, attempt fencing, configurable worker slots, bounded retries, platform targets, and typed CTE-based API queries. The original singleton design's passing tests did not establish these distributed guarantees; the new tests exercise actual PostgreSQL/pg-boss claims and process boundaries.

During implementation, tests caught an incorrect assumption that direct `fetch()` results include the cancellation signal supplied to managed `work()` handlers. Another test exposed an assumption that an immediate supervisor call bypasses pg-boss's monitoring interval; recovery checks now wait for the actual transition. Due-time tests use deliberately overdue timestamps to avoid host/database clock skew. A final review reproduced another classification mistake: digits in a digest could match the generic HTTP retry pattern. A failing regression test drove a narrower HTTP-context match; permanent errors no longer retry just because the reference contains `500` or `429`. These corrections are recorded because API types and plausible reasoning alone were insufficient.

Live verification went beyond fixtures: migration preserved 100 existing successful scans; two container workers scanned all ten assigned images; a fresh database scanned Alpine on AMD64 and ARM64 concurrently. Raw reports confirmed both architectures even though Trivy reported the same multi-platform repository digest. The live API/Postman checks and GitHub CI passed. The temporary verification database was removed afterward.

At the user's request, Codex reran the full checks and audited persisted queue jobs against successful Trivy attempts. Three real 15-minute rounds completed all ten images without a worker restart. Codex compared the preserved branch with the verified application commit, wrote a concise English Markdown/Word summary with commit and diff links, rendered the final one-page document, and verified its six hyperlink targets. No application code or scheduling settings changed in this follow-up.

## What helped

- Turning the assignment into the deliverable checklist in `TASKS.md` and a compact design document.
- Identifying latest-successful-scan semantics, CVEs versus package findings, contextual severity, and unknown-versus-zero counts early.
- Inspecting a real Trivy report before selecting package identity fields and producing a small deterministic fixture.
- Implementing the database lifecycle, query layer, API, worker, and Compose setup, then checking them across actual process and database boundaries.
- Adding local pgAdmin access and database connection instructions, then verifying login, the preconfigured server, and the sample SQL through the browser.
- Simplifying local pgAdmin access with desktop mode and its password command, while preserving the existing profile and PostgreSQL password authentication.
- Implementing the agreed follow-up: generated OpenAPI/Swagger UI, Postman examples, CVE pagination, database deadlines, and raw-report/history retention with focused integration coverage.
- Reviewing the complete project, reproducing worker exit-status bugs, accidental CVE-text erasure, and incorrect HTTP error codes before fixing them. The review also measured real query costs to avoid adding unnecessary infrastructure.
- Translating the implemented worker and query paths into C4 context/container views and decision workflows for the interview, including crash recovery, transaction boundaries, and current-result semantics.

## Where correction was needed

- The initial environment used Node 24. The project was subsequently upgraded to Node 26 at the user's request. Native verification used an official Node 26.13.1 binary checked against its published SHA-256 checksum; the system-wide Node installation was not changed.
- The first type check caught missing explicit Node types under TypeScript 7. Adding `types: ["node"]` resolved it.
- An initial Drizzle transaction option used `readOnly`; type checking caught the mistake and it was corrected to `accessMode: 'read only'`.
- Dependency installation revealed a legacy esbuild vulnerability under Drizzle Kit. A scoped override removed the audit finding, and real schema generation/application still passed. The override is documented for future upgrades.
- Docker, PostgreSQL, and Trivy were initially unavailable. Verification was deferred until they were installed; a generated Compose file was not treated as proof of a working setup.
- A temporary verification checkout inside the repository caused Vitest to discover duplicate tests. Moving that scratch checkout outside the repository restored the intended test scope.
- Switching pgAdmin to desktop mode initially selected a user absent from the existing settings database; explicitly retaining the original profile fixed it. A fresh browser check also showed that `PGPASSWORD` alone does not suppress pgAdmin's initial prompt, so the server definition explicitly uses `printenv PGPASSWORD` as its password command.

- A retention test initially selected a different image for each attempt because its fixture relied on unspecified row ordering. The failing assertion exposed this; selecting one explicit image made the repeated-failure scenario accurate.

- A second review found two gaps left by the first pass: worker persistence errors included Drizzle SQL/parameters, and connection-pool exhaustion and connection loss returned HTTP 500. New tests reproduced both before the fixes; shared error classification now keeps query values out of failure status/logs and maps pool timeouts and connection loss to 503.

- A third review reproduced a failure in failure handling itself: a malformed report or diagnostic containing NUL could make PostgreSQL reject the failed-attempt transaction and stop the batch. Codex added three regression cases, made the omission of unstoreable reports explicit, and checked query results against an independent in-memory model across mixed histories and retention cleanup. These are synthetic fault scenarios, not a claim that normal Trivy output contains NUL bytes.

## Verification performed

- Node 26: type checking, formatting, build, 26 unit tests, and 26 PostgreSQL integration tests passed after the code review.
- Tests cover parsing, duplicate findings, absent fixes, unknown severity, subprocess errors/timeouts/cancellation, rollback, failed/empty rescans, severity filtering, database unavailability, scheduling, and worker exclusivity.
- Native Trivy scanned all ten assigned images; live HTTP checks exercised all five endpoints.
- A fresh remote checkout passed `npm ci`, checks, and build. Compose initialized empty PostgreSQL and Trivy-cache volumes, scanned all ten images, and served the results. Reapplying migrations and seeding succeeded.
- GitHub Actions passed on Node 26 with PostgreSQL 17. Links and the captured API example are in `TASKS.md`.
- pgAdmin's Query Tool returned all ten configured images. Container `psql` and the host connection settings were checked against the same database.
- Automatic pgAdmin login and database access were checked in the browser with both the existing settings and a separate fresh instance; the temporary instance was then removed.
- Review regressions failed before their fixes and passed afterward. A rebuilt container served all five API routes; an isolated worker restarted and reacquired its database lock after forced connection loss. A deliberately failing scratch test verified that both test commands exclude `work/`. The npm audit reported zero known vulnerabilities at review time.

- Follow-up verification passed: 30 unit and 39 PostgreSQL integration tests, type checks, formatting, build, the new migration, and a rebuilt Compose stack. All ten live scans retained raw reports. Swagger was exercised in the browser for filtered pagination; the Postman collection passed nine requests and 17 assertions using a live CVE. The dependency audit remained clear.

- Second-review verification: 32 unit and 42 PostgreSQL integration tests passed; type checking, formatting, build, Compose validation/rebuild, and the populated Postman run passed. An empty-database Postman run confirmed the reverse-lookup skip. New failure tests were run before fixes, then rerun after them.

- Third-review verification: 32 unit and 45 PostgreSQL integration tests passed, alongside type checks, formatting, build and a rebuilt local Compose stack. The live Postman collection passed nine requests and seventeen assertions. An independent mixed-history script checked 1,636 API responses, including results after retention cleanup.

- Documentation follow-up: compared five C4/workflow diagrams against the implementation, rendered and visually inspected each, corrected overlapping container-view labels, and checked 31 relative links/anchors, formatting, and TypeScript types. Renderer dependencies and previews stayed in the ignored `work/` directory.

## Limits

Deterministic failure tests use fixtures or a fake scanner executable. Live CVE counts vary as image tags and vulnerability databases change. Several assigned images are end-of-life and produce Trivy coverage warnings. The implementation deliberately has one worker and no production deployment, API authentication, or long-term archival storage. pgAdmin uses automatic desktop login and development credentials; its web port stays bound to localhost.
