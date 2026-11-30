# Assignment tasks

Keep this checklist current. A checked item means implemented and verified, not merely planned.

## Definition of done

- [ ] Working scanner, API, and database with clear module boundaries.
- [ ] README includes prerequisites, local setup, run, and test commands.
- [ ] Every required API endpoint is documented with example requests.
- [ ] Database schema is described and diagrammed.
- [ ] Fresh-clone instructions are exercised and limitations are recorded.
- [ ] Interview walkthrough explains the data flow, decisions, and failure behavior.

## 1. Planning and foundation

- [x] Preserve the original assignment in `HOME_ASSIGNMENT.md`.
- [x] Record architecture decisions and scope in `DESIGN.md`.
- [x] Add concise coding-agent instructions and this task tracker.
- [x] Track AI assistance and blockers honestly.
- [ ] Set up TypeScript, Fastify, formatting, tests, and CI.
- [ ] Provide separate API and worker entry points with validated configuration.

## 2. Database and scan lifecycle

- [ ] Model images, scan runs, CVEs, and package findings; commit migrations.
- [ ] Seed the ten exact image references from the assignment idempotently.
- [ ] Persist scan attempts, errors, timestamps, digest, and platform.
- [ ] Publish complete results transactionally; retain the last good scan after failure.
- [ ] Define CVE counting, severity aggregation, and never-scanned semantics.
- [ ] Recover interrupted runs and prevent overlapping work.

## 3. Trivy and scheduling

- [ ] Inspect a real scan report and validate JSON at the integration boundary.
- [ ] Extract CVE ID, severity, package, installed version, and fixed version.
- [ ] Preserve package/target identity, unknown severity, and absent fixes.
- [ ] Scan on startup when due and every 15 minutes with bounded concurrency.
- [ ] Handle missing images, timeouts, malformed output, and individual failures.
- [ ] Add graceful shutdown and persistent Trivy caching.

## 4. REST API

- [ ] `GET /api/cves/:cve_id/images` includes affected package details.
- [ ] `GET /api/images/:image_name/:tag/cves` supports severity filtering.
- [ ] `GET /api/images` returns distinct CVE counts by severity and scan status.
- [ ] `GET /api/cves` returns unique current CVEs with severity filtering.
- [ ] `GET /health` reports database availability.
- [ ] Validate inputs and provide predictable ordering/errors.

## 5. Verification and delivery

- [ ] Test parsing, empty results, duplicate CVEs, unknown severity, and missing fixes.
- [ ] Test persistence, rollback, failed rescans, and current-scan queries against PostgreSQL.
- [ ] Test all API endpoints and severity validation.
- [ ] Test scheduling, overlap prevention, and failure isolation.
- [ ] Run a real Trivy-to-database-to-API smoke test.
- [ ] Add Compose services, migration startup, health checks, and volumes.
- [ ] Run the documented Compose workflow from a clean state.
- [ ] Complete README, schema diagram, example requests, and walkthrough.
- [ ] Review code for readability; run checks; commit and push to `main`.

## Blockers and attempts

- Initial environment inspection: Node.js 24 is available; Docker, PostgreSQL, and Trivy are not on PATH. Verify through available local tooling where practical. A Compose file alone does not prove the Docker workflow works.

## Scope guardrails

Favor reasoning over volume. One API process, one worker, and PostgreSQL are sufficient. Keep retries and scheduling understandable. Record unresolved issues and attempted fixes. Add infrastructure only when a requirement justifies it.
