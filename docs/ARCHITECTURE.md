# Architecture and workflows

Use these diagrams to walk through the implemented system. [DESIGN.md](../DESIGN.md) explains the decisions and database schema; [README.md](../README.md) contains the run commands.

## C4 level 1: system context

This view shows the people and external systems involved in the assignment.

```mermaid
flowchart LR
    User["Developer / reviewer<br/>Person<br/>Explores vulnerability results"]
    Scanner["Echo Security Scanner<br/>Software system<br/>Scans ten images and serves their current CVEs"]
    Registry["Container registries<br/>External software system<br/>Hosts the assigned public images"]
    VulnData["Trivy database registries<br/>External software system<br/>Hosts vulnerability databases"]

    User -->|Queries results and checks scan status| Scanner
    Scanner -->|Fetches images for scanning| Registry
    Scanner -->|Downloads vulnerability data| VulnData

    classDef person fill:#08427b,color:#fff,stroke:#052e56
    classDef system fill:#1168bd,color:#fff,stroke:#0b4884
    classDef external fill:#666,color:#fff,stroke:#444
    class User person
    class Scanner system
    class Registry,VulnData external
```

## C4 level 2: containers

Here, a container means an application or data store in the [C4 model](https://c4model.com/diagrams/container). Labels identify each element's technology and responsibility; arrows show how it communicates. The boundary contains the application and its local support tools.

```mermaid
---
config:
  flowchart:
    nodeSpacing: 60
    rankSpacing: 120
---
flowchart TB
    User["Developer / reviewer<br/>Person"]
    Registry["Container registries<br/>External system"]
    VulnData["Trivy database registries<br/>External system"]

    subgraph System["Echo Security Scanner — local application boundary"]
        API["API<br/>Container: Node.js / Fastify<br/>Validates requests; serves results and Swagger UI"]
        Worker["Scanner worker<br/>Container: Node.js / Trivy CLI<br/>Schedules scans; validates and saves reports"]
        DB[("Database<br/>Container: PostgreSQL<br/>Images, attempts, findings, CVEs and raw reports")]
        Migrate["Migration command<br/>Container: Node.js / Drizzle<br/>Applies schema and seeds images; then exits"]
        Admin["pgAdmin<br/>Container: pgAdmin web application<br/>Local database inspection"]
    end

    User -->|HTTP: JSON API / Swagger UI| API
    User -->|HTTP: database UI| Admin
    API -->|SQL: read current results| DB
    Worker -->|SQL: schedule, lock and persist| DB
    Migrate -->|SQL: migrate and seed| DB
    Admin -->|PostgreSQL protocol: inspect data| DB
    Worker -->|HTTPS via Trivy: fetch image manifests and layers| Registry
    Worker -->|HTTPS via Trivy: download vulnerability databases| VulnData

    %% Invisible layout link; the API does not call the worker.
    API ~~~ Worker

    classDef person fill:#08427b,color:#fff,stroke:#052e56
    classDef container fill:#438dd5,color:#fff,stroke:#2e6295
    classDef external fill:#666,color:#fff,stroke:#444
    class User person
    class API,Worker,DB,Migrate,Admin container
    class Registry,VulnData external
```

Trivy runs as a subprocess inside the worker. The worker uses registry access without a Docker socket and keeps a persistent Trivy cache. The API and worker communicate through PostgreSQL; API requests do not initiate scans. Compose waits for migrations and seeding before starting the API and worker. See [compose.yaml](../compose.yaml) for ports, volumes, and startup dependencies.

## Workflow: startup, recovery, and scheduling

Source: [worker/main.ts](../src/worker/main.ts), [worker/cycle.ts](../src/worker/cycle.ts), and [db/scans.ts](../src/db/scans.ts).

```mermaid
flowchart TD
    Start([Worker starts]) --> Connect["Connect dedicated database session"]
    Connect --> Lock{"Advisory lock acquired?"}
    Lock -->|No| Stop["Exit with failure"]
    Lock -->|Yes| Recover["Mark leftover running attempts failed<br/>Set their images due now"]
    Recover --> Prune["Prune history; preserve latest success and running work"]
    Prune --> Due["Load images with nextScanAt at or before now"]
    Due --> Any{"Any due images?"}
    Any -->|Yes| Process["Process due images sequentially<br/>See single-scan workflow"]
    Process --> Cleanup["Prune history after completed attempts"]
    Cleanup --> Once{"One-shot mode?"}
    Any -->|No| Once
    Once -->|Yes| Exit["Exit: failure if any attempt failed;<br/>otherwise success"]
    Once -->|No| Wait["Wait one second after the cycle"]
    Wait --> Due
```

The diagram follows normal scheduling; an unhandled database error exits the worker with failure. A shutdown signal stops new work, cancels an active Trivy process, and closes connections. When failure recording succeeds during shutdown, that attempt is already failed and keeps its scheduled retry time.

After an abrupt crash, PostgreSQL releases the advisory lock when the worker's session ends. Any uncommitted completion work is rolled back; a committed successful scan remains successful. Compose's `on-failure` policy can restart a failed worker; a native worker needs to be started again. The new worker acquires the lock before recovering leftover `running` attempts. Those images become due immediately and receive new attempts, starting their scans from the beginning. Recovery depends on a restart and database availability; the one-second polling delay is not a crash-recovery deadline.

## Workflow: one scan attempt

Source: [worker/cycle.ts](../src/worker/cycle.ts), [scanner/trivy.ts](../src/scanner/trivy.ts), and [db/scans.ts](../src/db/scans.ts).

```mermaid
flowchart TD
    Start([Next due image]) --> Begin["beginScan transaction:<br/>insert running attempt;<br/>set nextScanAt = startedAt + interval"]
    Begin --> Begun{"Transaction committed?"}
    Begun -->|No| Stop["Stop worker with failure"]
    Begun -->|Yes| Trivy["Run Trivy outside the transaction<br/>Read and validate its report"]
    Trivy --> Valid{"Valid scan result?"}
    Valid -->|No| Fail["failScan transaction:<br/>mark failed only if still running;<br/>retain eligible raw report"]
    Valid -->|Yes| Lock["completeScan transaction:<br/>lock attempt row FOR UPDATE"]
    Lock --> Running{"Attempt still running?"}
    Running -->|No| Rollback["Reject completion and roll back"]
    Running -->|Yes| Save["Save report, CVEs and findings<br/>Set attempt to succeeded"]
    Save --> Commit{"Completion committed?"}
    Commit -->|No| Rollback
    Commit -->|Yes| Success["New successful snapshot becomes current"]
    Rollback --> Fail
    Fail --> Recorded{"Failure transaction committed?"}
    Recorded -->|No| Stop
    Recorded -->|Yes| Previous["Previous successful snapshot stays current"]
    Success --> Next([Continue to next due image])
    Previous --> Next
```

All completion writes share one transaction, including every 500-row batch. An error while locking or writing follows the rollback path. `failScan` leaves an already completed attempt unchanged. If the database cannot record failure, the worker stops; recovery handles any attempt still running after restart.

A normal scan failure leaves `nextScanAt` at the time scheduled by `beginScan` (15 minutes after that attempt started, by default). Only recovery of an interrupted `running` attempt explicitly makes the image due now. Slow sequential scans can delay other images, so the interval is a scheduling target.

Raw reports are eligible for storage when readable, within 25 MiB, and free of NUL bytes. Malformed JSON can still be retained for diagnosis. See [report retention](../README.md#inspect-original-trivy-reports) for the full policy.

## Workflow: image CVE response

Source: [db/queries.ts](../src/db/queries.ts). This is the image-specific CVE route after request validation; its reads share one repeatable-read, read-only transaction.

```mermaid
flowchart TD
    Request([GET image CVEs]) --> Exists{"Configured image exists?"}
    Exists -->|No| Missing["Return 404"]
    Exists -->|Yes| Latest["Select latest succeeded scan<br/>by startedAt, then id"]
    Latest --> Found{"Successful scan exists?"}
    Found -->|No| Unknown["Return scan: null, cves: [], total: 0"]
    Found -->|Yes| Aggregate["Group findings by CVE<br/>Use highest observed severity per CVE"]
    Aggregate --> Filter["Apply optional severity filter"]
    Filter --> Page["Count matching CVEs<br/>Order by CVE ID and select requested page"]
    Page --> Packages["Load all package occurrences for selected CVEs"]
    Packages --> Response["Return scan, CVEs, packages and pagination"]
```

A failed rescan leaves the prior successful scan selected. A successful scan with zero findings becomes the current empty result. In `/api/images`, these states are distinguishable: counts are `null` before the first success and zero after a successful empty scan; `latestAttempt` separately reports recent failures or running work. Pagination keeps each CVE's packages together. Different page requests can see different successful scans; see [API semantics](API.md#pagination).
