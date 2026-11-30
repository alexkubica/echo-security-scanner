# API contract

All five endpoints are implemented. HTTP injection tests verify their behavior against PostgreSQL; live HTTP requests have also queried real Trivy scan results.

## Shared behavior

- Base URL for local development: `http://localhost:3000`.
- JSON responses; UTC ISO 8601 timestamps; deterministic ordering.
- Vulnerability queries use each image's latest successful scan, even if its latest attempt failed.
- `severity` is an optional, case-sensitive enum: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN`. Invalid values return `400`.
- Effective severity is the highest observed severity for a CVE in the requested scope. Apply filters after this aggregation. Package findings retain their original severities and sources.
- An unknown image or CVE returns `404`. A known, successfully scanned image with no matching CVEs returns an empty list.
- A known image with no successful scan returns an empty list with `scan: null`. It must not be represented as a successful clean scan.
- Database unavailability returns `503`; unexpected errors return `500` without internal SQL or credentials.
- Framework client errors keep their HTTP status, including `400` for malformed JSON and `413` for oversized bodies, with a generic error message.
- Ordering: image name/tag, then CVE ID, then package name/version/target. Pagination is deferred for the fixed ten-image scope.

## `GET /api/images`

List configured images, including those awaiting their first scan, with the latest attempt status, last successful scan timestamp, and current distinct CVE counts by severity.

Counts are `null` before a successful scan. After a successful empty scan, all counts are zero. Count a CVE only once per image, in its effective severity bucket, even when it affects multiple packages.

```sh
curl --fail-with-body http://localhost:3000/api/images
```

## `GET /api/images/:image_name/:tag/cves`

Return the image, successful scan metadata, and its unique CVEs with package findings. Each finding includes package name, ecosystem, target, installed version, fixed version (nullable), observed severity, and severity source (nullable).

```sh
curl --fail-with-body http://localhost:3000/api/images/nginx/1.19/cves
curl --fail-with-body 'http://localhost:3000/api/images/nginx/1.19/cves?severity=HIGH'
```

All assigned image names are single path segments. Namespaced registry paths are outside the initial scope; document any future route encoding explicitly.

## `GET /api/cves`

Return unique CVEs found in current successful scans, their descriptions, effective severity across current findings, and affected-image counts. CVEs present only in historical scans are excluded.

```sh
curl --fail-with-body http://localhost:3000/api/cves
curl --fail-with-body 'http://localhost:3000/api/cves?severity=CRITICAL'
```

## `GET /api/cves/:cve_id/images`

Return the CVE and affected images, each with its current package findings and successful scan timestamp. Choose a CVE ID from `/api/cves`; the example below may return `404` if it is not present in the scanned images.

```sh
curl --fail-with-body http://localhost:3000/api/cves/CVE-2022-37434/images
```

## `GET /health`

Check API/database availability. Return `200` when the database responds and `503` otherwise. This does not assert that the worker is running or that every image was scanned successfully; those are separate status concerns.

```sh
curl --include http://localhost:3000/health
```

## Acceptance examples covered by integration tests

- A CVE in two packages counts once and returns both package findings.
- A failed rescan retains previous CVEs and exposes the failed attempt status.
- A successful clean rescan removes previous CVEs from current queries.
- A CVE observed as both HIGH and LOW has effective severity HIGH; filtering HIGH returns it, filtering LOW does not, and package-level severities remain visible.
- A valid filter with no matches returns an empty list; an invalid filter returns `400`.
- Before the first successful scan, counts are unknown (`null`), not zero.

## Verified response example

[alpine-cves.json](examples/alpine-cves.json) is a complete response from `GET /api/images/alpine/3.12/cves`, captured during the fresh-checkout Compose verification on 2026-11-30. It shows scan metadata, effective CVE severity, and package-specific findings. IDs, timestamps, digests, and results can change between scans.

The list endpoints return `{ "images": [...] }` and `{ "cves": [...] }`. Reverse lookup returns `{ "cve": {...}, "images": [...] }`. Errors return `{ "error": "..." }`; health uses the following bodies:

```json
{ "status": "ok", "database": "up" }
```

```json
{ "status": "unavailable", "database": "down" }
```
