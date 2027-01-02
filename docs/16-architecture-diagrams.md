# BANK-SHIELD XDR (`v2.2.0-distributed-lab-rc.1`) — Architecture & Security Diagrams

This document contains 18+ architecture, data-flow, security-control, and operational diagrams covering Phases 1 through 10 plus Phase 15–18 and v2.2 distributed modernization (Go Ingestion Gateway, optional NATS JetStream at-least-once streaming, Rust `2.2.0-rust` OCSF & parallel worker pool with event-time watermarking, optional OpenSearch time-based indexing with outbox recovery, and multi-tenant PostgreSQL Row-Level Security in Alembic `0001–0019`) of BANK-SHIELD XDR.

## 1. Platform Logical Architecture (v2.2 Distributed & Profile A Dual-Path)

```mermaid
flowchart TB
    COL["Go Telemetry Collector (WinLog / LinuxLog / SysInv / FIM)"] --> GW["Go Ingestion Gateway (TLS/mTLS, Scoped Agent Auth, Rate Limit, WAL Spool, /metrics)"]
    GW -->|"Profile B: At-Least-Once"| NATS["NATS JetStream (BSX_EVENTS & BSX_DLQ, Per-Org Subjects)"]
    GW -->|"Profile A: Direct"| INGEST["FastAPI Control Plane (Server-Enforced org_id + PG RLS)"]
    NATS --> WORKER["Rust 2.2.0 Worker Pool (OCSF v1.3, Watermark, Checkpoints)"]
    WORKER --> INGEST
    VB["Opt-In Simulation Generator (SIMULATION / TEST Only — Blocked 403 in LIVE)"] --> LEDGER["Authoritative Double-Entry Ledger (PostgreSQL / SQLite, DELTA_PAISE=0)"]
    INGEST --> OS["Optional OpenSearch (bsx-events-<org>-YYYY.MM.DD + ISM + Search Outbox)"]
    INGEST --> SIEM["SIEM + Unified Correlation Engine"]
    LEDGER --> FRAUD["Fraud ML + NetworkX Graph Intelligence (Shadow Only)"]
    SIEM --> INC["Incidents, SOAR & AES-256-GCM Forensics Vault"]
    INC --> UI["Enterprise SOC Command Center (Pipeline Health, OCSF Explorer, Org Tenants)"]
```

## 2. Deployment Topology (Profiles A, B, and C)

```mermaid
flowchart LR
    subgraph PA["Profile A - Lightweight Lab (LIVE VERIFIED on Windows 11, 16 GB RAM)"]
        FE["Vite / React UI"] --> API["FastAPI Control Plane (Uvicorn)"]
        GW1["Optional Go Gateway :8091"] --> API
        API --> SQLITE["SQLite WAL (0001-0019, Multi-Tenant)"]
        API --> RUST["In-Process Rust 2.2.0 bsx-py (OCSF + Worker Pool)"]
        API --> FS["Local Encrypted Vault & Backups"]
    end
    subgraph PB["Profile B - Distributed Enterprise Lab (docker-compose.yml + docker-compose.ha.yml)"]
        LB["Go Gateways x2 (:8091/:8093)"] --> NATSJS["NATS JetStream (:4222)"]
        NATSJS --> RWORK["Rust Workers x2 (:8092/:8094)"]
        PAPI["FastAPI Backend (:8000)"] --> PG["PostgreSQL 16 (Row-Level Security)"]
        PAPI --> VK["Valkey 8 Cache / Rate Limit"]
        PAPI --> OS2["OpenSearch 2.18 (ISM Retention)"]
        PAPI --> PROM["Prometheus + Grafana + OTel"]
    end
    subgraph PC["Profile C - Production HA Target (REFERENCE DESIGN ONLY)"]
        HA["Multi-AZ Load Balancer"] --> WORK["3-Node NATS + Multi-AZ Postgres + OpenSearch Cluster"]
    end
```

## 3. Double-Entry Ledger & Maker-Checker Transaction Flow

```mermaid
flowchart LR
    M["Maker Creates & Submits Tx"] --> HASH["Compute Immutable Payload Hash"]
    HASH --> PC{"Same User as Maker?"}
    PC -- Yes --> DENY["HTTP 403 Maker Self-Approval Blocked + Audit Log"]
    PC -- No --> CHK["Authorized Checker Approves"]
    CHK --> MFA{"High Value / Step-Up?"}
    MFA -- Verified --> RISK["Fraud Risk Scoring Gate"]
    RISK --> EXEC["Atomic Double-Entry Transfer (DEBIT Source / CREDIT Dest)"]
    EXEC --> RECON["Zero-Drift Parity Check (Sum Debits == Sum Credits)"]
```

## 4. Maker-Checker Transaction State Machine

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> PENDING_APPROVAL: Maker Submits
    PENDING_APPROVAL --> APPROVED: Checker Approves
    PENDING_APPROVAL --> REJECTED: Checker Rejects
    PENDING_APPROVAL --> EXPIRED: TTL Elapsed
    PENDING_APPROVAL --> CANCELLED: Maker Cancels
    APPROVED --> RISK_REVIEW: Scoring Pipeline
    RISK_REVIEW --> EXECUTED: Balanced Ledger Commit
    RISK_REVIEW --> ON_HOLD: High Risk Hold
    ON_HOLD --> EXECUTED: Analyst Release
    ON_HOLD --> FAILED: Blocked / Reversed
```

## 5. SIEM Ingestion, Normalization, Detection & Correlation Pipeline

```mermaid
flowchart LR
    SRC["18 Event Sources (Banking, Auth, Suricata, Zeek, Wazuh, API)"] --> ING["Authenticated Batch/Single Ingestion"]
    ING --> VAL["Schema Validation & Redaction"]
    VAL --> NORM["ECS/OCSF-Inspired Normalizer + Raw SHA-256"]
    NORM --> RULES["84 YAML/JSON Detection Rules (Safe Parser)"]
    RULES --> CORR["Deterministic Correlation & Deduplication"]
    CORR --> ALERT["Prioritized SOC Alerts & MITRE Mapping"]
```

## 6. Fraud Detection & Explainable AI Scoring Pipeline

```mermaid
flowchart TB
    TX["Pending Transaction + Context"] --> FEAT["32 Point-in-Time Features (No Leakage)"]
    FEAT --> DET["Deterministic Banking Rules"]
    FEAT --> ML["Supervised Classifier (Random Forest / XGBoost)"]
    FEAT --> ANOM["Unsupervised Anomaly Signal"]
    DET --> HYB["Hybrid Risk Score (0-100)"]
    ML --> HYB
    ANOM --> HYB
    HYB --> SHAP["SHAP Feature Attributions"]
    SHAP --> DEC["Review Policy (Approve / Hold / Reject)"]
```

## 7. Graph-Based Mule Intelligence & Shadow-Mode ML

```mermaid
flowchart LR
    DB["Authoritative SQL Ledger & Accounts"] --> PROJ["Entity Resolution & Temporal Graph"]
    PROJ --> DET["15 Contextual Mule Rules (Merchant/Corp Adjusted)"]
    PROJ --> SML["Experimental Graph ML (SHADOW MODE ONLY)"]
    DET --> WORK["AML Network Cases & Cytoscape Graph"]
    SML -. Never Auto-Restricts .-> LOG["Shadow Comparison Metrics"]
```

## 8. Phase 6 Security Analytics Architecture (ATO, UEBA, Insider, API, TI)

```mermaid
flowchart TB
    EV["Normalized Security Telemetry"] --> ENT["Unified Security Entity Profiles (Non-Merging Identity Guard)"]
    ENT --> ATO["ATO Engine (18 Indicators + Travel/VPN Context)"]
    ENT --> UEBA["UEBA Baselines (10 Peer Groups)"]
    ENT --> INS["Insider Threat (18 Behavioral Indicators)"]
    ENT --> APIS["API Security & SSRF Validator"]
    ENT --> TI["Open Threat Intel Feeds (Cache + Allowlist)"]
    ATO --> FIND["Standardized Phase 6 Findings"]
    UEBA --> FIND
    INS --> FIND
    APIS --> FIND
    TI --> FIND
```

## 9. Unified Cyber-Fraud Cross-Domain Correlation

```mermaid
flowchart LR
    S["SIEM Alerts"] --> USIG["Unified Security Signal Schema"]
    F["Fraud Predictions"] --> USIG
    G["Mule Graph Signals"] --> USIG
    A["ATO / UEBA / Insider / API"] --> USIG
    USIG --> TCOR["Temporal & Graph Evidence Correlation (28 Rules)"]
    TCOR --> URS["Unified Risk Score & Confidence"]
    URS --> INV["Consolidated Cyber-Fraud Investigation"]
    INV --> REC["Phase 8 SOAR Recommendation Payload"]
```

## 10. SOAR Dual-Control Response Execution Lifecycle

```mermaid
sequenceDiagram
    participant L3 as SOC L3 Analyst
    participant POL as Response Policy Engine
    participant MGR as SOC Manager
    participant TOTP as Atomic TOTP Store
    participant EXE as Controlled Executor
    L3->>POL: Request RESTRICT_SYNTHETIC_ACCOUNT + Evidence
    POL-->>L3: Status PENDING_APPROVAL (Policy Active)
    MGR->>TOTP: Submit 6-Digit TOTP Code
    TOTP-->>MGR: Step Verified & Consumed (No Replay)
    MGR->>EXE: Approve & Execute Request
    EXE->>EXE: Simulated Action + Post-Action Verification
    EXE-->>MGR: Verified & Audited
```

## 11. Digital Forensics Vault & Chain of Custody Flow

```mermaid
flowchart LR
    INC["Security Incident"] --> EV["Ingest Evidence + SHA-256 Digest"]
    EV --> ENC["Encrypt with AES-256-GCM (Unique 96-bit Nonce + AAD)"]
    ENC --> COC["Append Immutable Chain-of-Custody Record"]
    LH{"Legal Hold Active?"} --> DEC["Authorized Access / Redacted Bundle Export"]
    COC --> LH
```

## 12. Ed25519 Asymmetric Audit Checkpoint & Offline Verification

```mermaid
flowchart TB
    LOG["Hash-Chained Audit Log Slice"] --> MERKLE["Compute Merkle Root"]
    MERKLE --> KEY["Unwrap Active Ed25519 Private Key (AES-256-GCM)"]
    KEY --> SIGN["Sign Canonical Manifest + Assign key_id"]
    SIGN --> STORE["Persist AuditCheckpoint & Anchor Receipt"]
    STORE --> EXPORT["Export Signed Bundle JSON"]
    PUB["Exportable Ed25519 Public Key"] --> CLI["scripts/verify_checkpoint.py (Offline CLI)"]
    EXPORT --> CLI
```

## 13. Zero Trust Request & OIDC JWKS Verification Flow

```mermaid
flowchart LR
    REQ["HTTP API Request"] --> JWT["Validate Bearer JWT & Revocation"]
    JWT --> TTL{"Session Age <= 8 Hours?"}
    TTL -- No --> R401["HTTP 401 Zero Trust Expired"]
    TTL -- Yes --> RO{"Role == Auditor & Mutating Method?"}
    RO -- Yes --> R403["HTTP 403 Read-Only Enforcement"]
    RO -- No --> RISK{"Entity Risk >= 85 & Unverified MFA Mutation?"}
    RISK -- Yes --> R403B["HTTP 403 Step-Up MFA Required"]
    RISK -- No --> ALLOW["Proceed to Endpoint RBAC"]
```

## 14. Enterprise Compliance 5-Track Status Governance

```mermaid
flowchart LR
    CTRL["110 Compliance Controls (16 Frameworks)"] --> T["Track 1: Technical Status (Live DB Collectors)"]
    CTRL --> L["Track 2: Lab Verification (Phase 10 Automated Tests)"]
    CTRL --> O["Track 3: Organizational Assessment (Manual Review Required)"]
    CTRL --> A["Track 4: Independent Audit (Pending External Assessor)"]
    CTRL --> F["Track 5: Formal Certification (NOT CLAIMED)"]
```

## 15. 13-Stage Complete Application Disaster Recovery Drill

```mermaid
flowchart TB
    S1["1. Backup Prep"] --> S2["2. SQLite Snapshot"]
    S2 --> S3["3. AES-256-GCM Encrypt"]
    S3 --> S4["4. SHA-256 Verify"]
    S4 --> S5["5. Dual-Control Approval"]
    S5 --> S6["6. Isolated DB Restore"]
    S6 --> S7["7. Evidence Decryption Check"]
    S7 --> S8["8. Key Availability"]
    S8 --> S9["9. FastAPI ASGI Boot"]
    S9 --> S10["10. Auth Store Check"]
    S10 --> S11["11. Ledger Reconciliation (Delta 0)"]
    S11 --> S12["12. Security Modules Check"]
    S12 --> S13["13. /api/v1/system/health Ready"]
```

## 16. Observability & Prometheus Telemetry Boundary

```mermaid
flowchart LR
    APP["FastAPI Application"] --> LOG["Structlog JSON (No PII/Tokens)"]
    APP --> MET["Prometheus /metrics (Low-Cardinality Gauges)"]
    APP --> DR["Operational Alerts & SLOs"]
    MET --> EXT["Optional Profile B Prometheus/Grafana (Not Active in Profile A)"]
```

## 17. SSRF & Egress Boundary Protection

```mermaid
flowchart LR
    URL["External Threat Feed URL"] --> SCHEME{"HTTPS/HTTP Scheme Only?"}
    SCHEME -- No --> BLOCK["Block SSRF Attempt"]
    SCHEME -- Yes --> DNS["Resolve DNS & Check Every IP"]
    DNS --> PRIV{"Loopback / Private / Link-Local / IPv4-Mapped?"}
    PRIV -- Yes --> BLOCK
    PRIV -- No --> PIN["Pin Resolved IP & Verify TLS SNI/Cert"]
    PIN --> REDIR["Validate Redirects (<=3 Hops, Bounded Size)"]
```

## 18. Automated Profile A Release & Verification Pipeline

```mermaid
flowchart LR
    CODE["Clean Git Workspace"] --> LINT["Ruff Lint + Bandit SAST + Secret Scan"]
    LINT --> TEST["Pytest (Phases 1-10) + Vitest + Vite Build"]
    TEST --> DR["Run Demo + 30s Soak + Load Suite"]
    DR --> ART["Generate SHA256SUMS + Ed25519 Signed Manifest"]
    ART --> REL["Tag Profile A Laboratory Release"]
```

---

## 19. Polyglot Architecture (`v2.0.0-live-lab-rc.1`: Rust, Go, Python & TypeScript)

```mermaid
flowchart TB
    WIN["Windows Event Logs (Application, System - LIVE Verified; Security/Defender/PS Pending)"] -->|"wevtutil.exe (5s timeout, allowlist)"| GO["Go Collector (services/go-telemetry)"]
    GO -->|"WAL Spool + Checkpoint + DLQ"| API["FastAPI Control Plane (/api/v1/security-events/ingest/batch)"]
    API <-->|"PyO3 0.29.3 (ABI v2, #![forbid(unsafe_code)])"| RUST["Rust Security Engine (bsx-core, bsx-forensics)"]
    API --> PGSQL["Profile A: SQLite WAL (0001-0013) | CI: PostgreSQL 16 + Valkey 8"]
    API --> UI["React 18 + TypeScript SOC Dashboard (38 Views)"]
```

## 20. Operating Modes & Provenance Boundaries

```mermaid
flowchart LR
    MODE{"OPERATING_MODE"} -->|"LIVE"| M_LIVE["LIVE_TELEMETRY_ONLY (Go WinLog / Collector, Fail-Closed Disconnected = 0 Fake Events)"]
    MODE -->|"REPLAY"| M_REP["EXTERNAL_DATASET_REPLAY (Loghub, NSL-KDD, OTRF, CISA KEV, Feodo)"]
    MODE -->|"SIMULATION"| M_SIM["SYNTHETIC_SIMULATION (Faker + NumPy, Flagship Scenarios A-G)"]
    MODE -->|"TEST"| M_TEST["ISOLATED_TEST_FIXTURES (Ephemeral SQLite Temp DBs)"]
```

## 21. DevSecOps Multi-Language CI/CD Architecture (`devsecops.yml`)

```mermaid
flowchart LR
    PR["Pull Request / Push"] --> PY["Backend: Maturin bsx-py + Ruff + Bandit + pip-audit + 0001-0013 + Pytest"]
    PR --> RS["Rust: fmt + clippy + cargo test + cargo-audit + cargo-deny"]
    PR --> GO["Go: gofmt + go vet + go test -race + collector build"]
    PR --> FE["Frontend: npm audit + Vitest + tsc + Vite build"]
    PR --> PG["Service Containers: Live PostgreSQL 16 + Valkey 8 App Checks"]
    PR --> DAST["Semgrep (Py/TS/Go/Rust) + OWASP ZAP Baseline"]
    PY & RS & GO & FE & PG & DAST --> REL["SHA256SUMS + CycloneDX SBOM (375 Components) + Secret Guard"]
```

---

## 22. Live Endpoint Agents, FIM & Strict Vulnerability Lifecycle (`v2.1`)

```mermaid
flowchart TB
    AGT["Go Collector (TLS/mTLS Optional, SysInv, WinLog, Linux Logs)"] -->|"Register + Heartbeat + Inventory"| API["/api/v1/agents/*"]
    API --> ST["Truthful State (ONLINE <=90s / STALE >90s / OFFLINE >300s)"]
    API --> INV["Software Inventory + Process + Network Socket Snapshots"]
    INV --> VULN["Strict SemVer / PEP440 + Ecosystem CVE/KEV/EPSS Matcher"]
    VULN --> SBOM["Per-Asset CycloneDX SBOM & Lifecycle (OPEN->PATCHED)"]
    FIM["FIM Watch Policies + Exclusions"] -->|"Rust Streaming SHA-256 + Debounce"| EVT["FIM Change Events"]
    EVT -->|"Separation of Duties (config:approve -> soc_manager)"| BASE["Approved Baseline"]
```

## 23. Profile B Distributed Valkey Rate Limiter & PG16 Concurrency Flow (`v2.1`)

```mermaid
flowchart LR
    REQ["HTTP Request (/api/v1/*)"] --> MW["Pure ASGI Middleware"]
    MW --> CHECK{"VALKEY_URL Set?"}
    CHECK -- Yes --> VK["Bounded Valkey Pipeline (INCR + EXPIRE 65s, 0.4s Timeout)"]
    VK -- OK --> ALLOW{"Count <= Limit?"}
    ALLOW -- No --> HTTP429["HTTP 429 + Retry-After: 60"]
    ALLOW -- Yes --> APP["FastAPI + PostgreSQL 16 / SQLite WAL"]
    VK -- "Outage / Timeout" --> FALLBACK["Graceful Fallback -> Bounded Local Deque"]
    CHECK -- No --> FALLBACK
    FALLBACK --> APP
```
