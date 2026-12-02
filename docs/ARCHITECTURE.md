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
        Worker["Scanner worker<br/>Container: Node.js / Trivy CLI<br/>pg-boss dispatcher and concurrent scan execution"]
        DB[("Database<br/>Container: PostgreSQL<br/>Targets, attempts, findings and reports<br/>pg-boss durable queues and schedules")]
        Migrate["Migration command<br/>Container: Node.js / Drizzle<br/>Applies schema and seeds images; then exits"]
        Admin["pgAdmin<br/>Container: pgAdmin web application<br/>Local database inspection"]
    end

    User -->|HTTP: JSON API / Swagger UI| API
    User -->|HTTP: database UI| Admin
    API -->|SQL: read current results| DB
    Worker -->|PostgreSQL: claim jobs and atomically publish results| DB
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

The worker container can have multiple replicas; each has a configurable number of Trivy execution slots. The dispatcher and scan handlers are independent logical responsibilities in the same executable. pg-boss is a library using PostgreSQL, not another server. Trivy runs as a subprocess inside the worker. The worker uses registry access without a Docker socket and keeps a persistent Trivy cache. The API and worker communicate through PostgreSQL; API requests do not initiate scans. Compose waits for migrations and seeding before starting the API and worker. See [compose.yaml](../compose.yaml) for ports, volumes, and startup dependencies.

## Workflow: startup, recovery, and scheduling

Source: [worker/main.ts](../src/worker/main.ts), [worker/queue.ts](../src/worker/queue.ts), and [worker/scheduler.ts](../src/worker/scheduler.ts).

```mermaid
flowchart TD
    Start([Worker replica starts]) --> Connect["Connect PostgreSQL and start pg-boss"]
    Connect --> Setup["Ensure queues and platform targets<br/>Reconcile expired application attempts"]
    Setup --> Dispatch["Dispatch currently due targets"]
    Dispatch --> Mode{"One-shot mode?"}
    Mode -->|Yes| Once["Run execution slots; await newly created jobs<br/>Exit nonzero if any ultimately failed"]
    Mode -->|No| Register["Upsert recurring dispatcher and maintenance schedules<br/>Start independent queue handlers and scan slots"]
    Register --> Tick["pg-boss dispatcher job every five seconds"]
    Tick --> Lock["Transaction: select due targets<br/>FOR UPDATE SKIP LOCKED"]
    Lock --> Busy{"Target already has an outstanding job?"}
    Busy -->|No| Enqueue["Insert one durable scan job"]
    Busy -->|Yes| Skip["Coalesce occurrence; no duplicate job"]
    Enqueue --> Advance["Advance original cadence to next future occurrence"]
    Skip --> Advance
    Advance --> Commit["Commit enqueue and cadence together"]
    Commit --> Tick
```

Missed intervals after downtime are coalesced. Schedule registration is idempotent across replicas. No global application worker lock is held. The queue's per-target exclusive key prevents queued, active, or retrying work from accumulating duplicates. The dispatcher does not wait for Trivy. `--once` only waits for jobs it creates; regular workers resume pre-existing jobs.

## Workflow: one scan attempt

Source: [worker/scan-job.ts](../src/worker/scan-job.ts), [scanner/trivy.ts](../src/scanner/trivy.ts), and [db/scans.ts](../src/db/scans.ts).

```mermaid
flowchart TD
    Claim([pg-boss claims a job]) --> Begin["Short transaction: verify job ID and attempt number<br/>Close superseded attempt; insert running scan"]
    Begin --> Trivy["Run Trivy outside transaction<br/>pg-boss renews heartbeat; cancellation stops subprocess"]
    Trivy --> Valid{"Valid complete report?"}
    Valid -->|Yes| Publish["Short transaction: guarded queue acknowledgement<br/>Save report, CVEs, findings and successful status"]
    Publish --> Owner{"Still owned and all writes valid?"}
    Owner -->|Yes| Commit["Commit queue acknowledgement and results together"]
    Owner -->|No| Rollback["Roll back all writes"]
    Rollback --> Lost{"Ownership lost?"}
    Lost -->|Yes| Discard["Discard late result; current owner continues"]
    Lost -->|No| Fail
    Valid -->|No| Fail["Guard ownership and record failed attempt"]
    Fail --> Retry{"Transient error or shutdown?"}
    Retry -->|Yes| Queue["Fail queue attempt<br/>Bounded backoff or exhausted state"]
    Retry -->|No| Cancel["Cancel queue job; wait for next scheduled occurrence"]
    Commit --> Current["New snapshot becomes current"]
    Queue --> Preserve["Previous successful results stay current"]
    Cancel --> Preserve
```

All batches and raw-report writes share the publication transaction. A process dying after commit but before returning from its handler cannot leave published results with an unacknowledged job. External scanning can still execute more than once; publication uses the job/attempt guard. If failure recording cannot commit, the queue's retry/expiry machinery recovers the job.

## Workflow: crash recovery and stale workers

```mermaid
flowchart TD
    Crash([Worker dies or loses claim]) --> Waiting["Heartbeat or job-duration limit expires"]
    Waiting --> Supervisor["pg-boss supervisor checks persisted ownership"]
    Supervisor --> Budget{"Retries remain?"}
    Budget -->|Yes| Backoff["Delay according to bounded backoff"]
    Backoff --> Reclaim["Another worker claims a new attempt number"]
    Reclaim --> Replace["Mark previous running attempt failed<br/>Start a new Trivy scan"]
    Budget -->|No| Failed["Queue job becomes failed"]
    Failed --> Reconcile["Maintenance marks abandoned application attempt failed"]
    Replace --> Late{"Does the old worker return late?"}
    Late -->|Yes| Fence["Old job ID / attempt guard fails<br/>No result publication"]
    Late -->|No| Continue["New attempt follows normal completion flow"]
```

The default heartbeat window is 30 seconds; supervision runs roughly every five seconds. Recovery also includes retry backoff and database availability. The job duration limit is the scanner timeout plus 60 seconds. Reconciliation runs at startup and every minute, and leaves another live owner's attempts untouched. A worker's intentional shutdown cancels its active subprocesses and records retryable failures when possible.

## Workflow: image CVE response

Source: [db/queries.ts](../src/db/queries.ts). This is the image-specific CVE route after request validation; its reads share one repeatable-read, read-only transaction.

```mermaid
flowchart TD
    Request([GET image CVEs]) --> Exists{"Configured image/platform exists?"}
    Exists -->|No| Missing["Return 404"]
    Exists -->|Yes| Latest["Select latest succeeded scan for this platform<br/>by startedAt, then id"]
    Latest --> Found{"Successful scan exists?"}
    Found -->|No| Unknown["Return scan: null, cves: [], total: 0"]
    Found -->|Yes| Aggregate["Group findings by CVE<br/>Use highest observed severity per CVE"]
    Aggregate --> Filter["Apply optional severity filter"]
    Filter --> Page["Count matching CVEs<br/>Order by CVE ID and select requested page"]
    Page --> Packages["Load all package occurrences for selected CVEs"]
    Packages --> Response["Return scan, CVEs, packages and pagination"]
```

A failed rescan leaves the prior successful scan selected. A successful scan with zero findings becomes the current empty result. In `/api/images`, these states are distinguishable: counts are `null` before the first success and zero after a successful empty scan; `latestAttempt` separately reports recent failures or running work. Pagination keeps each CVE's packages together. Different page requests can see different successful scans; see [API semantics](API.md#pagination).
