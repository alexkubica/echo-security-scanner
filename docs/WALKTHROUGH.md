# Interview walkthrough

The local walkthrough was exercised against a fresh checkout on Node 26 with PostgreSQL 17 and Trivy 0.76.2. All ten images scanned and all five endpoints were checked. Use this outline to explain the implementation in the interview.

## 1. Start from the requirements

Explain the fixed list of ten images, 15-minute schedule, five endpoints, and local-run requirement. Connect each requirement to the checklist rather than presenting unrelated infrastructure.

## 2. Trace one scan

Follow one image through scheduling, the Trivy subprocess, report validation, persistence, and an API response. Point out the module boundary at each step. Explain why scanning happens outside the transaction and outside the API process.

## 3. Explain the schema

Use the diagram in `DESIGN.md`. Explain why CVE identity and a package finding are separate, why severity belongs to the observed finding, and how current results are selected.

## 4. Show normal behavior

- Start from the documented prerequisites and local commands.
- Wait for the first successful scan and inspect image status.
- List images and severity counts.
- Pick an actual CVE from the output and retrieve its affected images and packages.
- Open `/docs/`, execute a severity filter, and inspect the generated response schema.
- Request `limit=1` on a CVE list and follow `nextOffset`; explain why all packages stay with each CVE.
- Run the Postman collection, which captures a live CVE for reverse lookup.
- Inspect one `scan_reports` row in pgAdmin and explain its relationship to normalized findings.

Use the commands in [README.md](../README.md). `GET /api/images/alpine/3.12/cves` provides a compact example; [the captured response](examples/alpine-cves.json) shows the exact fields. Select a CVE from the live results for reverse lookup rather than relying on a fixed sample ID.

## 5. Show failure behavior

Use deterministic tests for destructive or unreliable cases; keep the normal configuration intact.

- A scanner timeout or malformed report marks the attempt failed.
- Previously successful results remain available.
- Another image continues scanning after one image fails.
- A persistence failure rolls back the new snapshot.
- An interrupted run is recovered after restart.

These cases are covered in the PostgreSQL integration suite. After creating the test database as described in the README, a focused demonstration is:

```sh
TEST_DATABASE_URL=postgresql://scanner:scanner@localhost:5432/scanner_test \
  npm run test:integration -- -t 'retains a failed rescan|rolls back|recovers interrupted'
```

## 6. Explain tradeoffs

- Why PostgreSQL and a small API framework fit these queries.
- Why a single worker and bounded concurrency are sufficient here.
- What would require a broker, leases, workflow engine, longer archival retention, or analytical database.
- How image tags, platforms, and vulnerability-database updates affect reproducibility.
- Why unknown results are different from zero vulnerabilities.
- Why offset pagination is sufficient here, and how cross-request snapshots could improve consistency at larger scale.
- Why raw reports use a separate text table, and why retention must preserve an old successful scan through repeated failures.

## 7. Be candid about the process

Use `AI_USAGE.md` to identify concrete assistance and corrections. Use the blocker log in `TASKS.md` to explain anything unfinished, what was tried, and the next useful step. Do not present planned work as demonstrated behavior.
