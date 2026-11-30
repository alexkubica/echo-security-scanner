# Interview walkthrough

Status: demonstration plan. Run it against the completed implementation before submission and record any unresolved issues in `TASKS.md`.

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
- Demonstrate a severity filter.

## 5. Show failure behavior

Use deterministic tests for destructive or unreliable cases; keep the normal configuration intact.

- A scanner timeout or malformed report marks the attempt failed.
- Previously successful results remain available.
- Another image continues scanning after one image fails.
- A persistence failure rolls back the new snapshot.
- An interrupted run is recovered after restart.

## 6. Explain tradeoffs

- Why PostgreSQL and a small API framework fit these queries.
- Why a single worker and bounded concurrency are sufficient here.
- What would require a broker, leases, workflow engine, retention policy, or analytical database.
- How image tags, platforms, and vulnerability-database updates affect reproducibility.
- Why unknown results are different from zero vulnerabilities.

## 7. Be candid about the process

Use `AI_USAGE.md` to identify concrete assistance and corrections. Use the blocker log in `TASKS.md` to explain anything unfinished, what was tried, and the next useful step. Do not present planned work as demonstrated behavior.
