# AI usage

Codex assisted with planning, implementation, tests, documentation, and local verification. The user directed the scope, readability goals, commit workflow, and Node.js 26 upgrade.

## What helped

- Turning the assignment into the deliverable checklist in `TASKS.md` and a compact design document.
- Identifying latest-successful-scan semantics, CVEs versus package findings, contextual severity, and unknown-versus-zero counts early.
- Inspecting a real Trivy report before selecting package identity fields and producing a small deterministic fixture.
- Implementing the database lifecycle, query layer, API, worker, and Compose setup, then checking them across actual process and database boundaries.

## Where correction was needed

- The initial environment used Node 24. The project was subsequently upgraded to Node 26 at the user's request. Native verification used an official Node 26.13.1 binary checked against its published SHA-256 checksum; the system-wide Node installation was not changed.
- The first type check caught missing explicit Node types under TypeScript 7. Adding `types: ["node"]` resolved it.
- An initial Drizzle transaction option used `readOnly`; type checking caught the mistake and it was corrected to `accessMode: 'read only'`.
- Dependency installation revealed a legacy esbuild vulnerability under Drizzle Kit. A scoped override removed the audit finding, and real schema generation/application still passed. The override is documented for future upgrades.
- Docker, PostgreSQL, and Trivy were initially unavailable. Verification was deferred until they were installed; a generated Compose file was not treated as proof of a working setup.

## Verification performed

- Node 26: type checking, formatting, build, 26 unit tests, and 20 PostgreSQL integration tests passed.
- Tests cover parsing, duplicate findings, absent fixes, unknown severity, subprocess errors/timeouts/cancellation, rollback, failed/empty rescans, severity filtering, database unavailability, scheduling, and worker exclusivity.
- Native Trivy scanned all ten assigned images; live HTTP checks exercised all five endpoints.
- A fresh remote checkout passed `npm ci`, checks, and build. Compose initialized empty PostgreSQL and Trivy-cache volumes, scanned all ten images, and served the results. Reapplying migrations and seeding succeeded.
- GitHub Actions passed on Node 26 with PostgreSQL 17. Links and the captured API example are in `TASKS.md`.

## Limits

Deterministic failure tests use fixtures or a fake scanner executable. Live CVE counts vary as image tags and vulnerability databases change. Several assigned images are end-of-life and produce Trivy coverage warnings. The implementation deliberately has one worker and no production deployment, authentication, or retention automation.
