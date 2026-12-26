# BANK-SHIELD XDR — System Architecture

## 1. Logical Architecture

```text
+-----------------------------------------------------------------------+
|                   BANKING SIMULATION ENVIRONMENT                      |
|  UPI | IMPS | NEFT | RTGS | Internet/Mobile | ATM | Corporate | CBS   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                       DATA COLLECTION LAYER                           |
|  App/API Telemetry | Auth Logs | Wazuh | Suricata/Zeek | MISP/OSINT   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                    EVENT NORMALIZATION & SCHEMA                       |
|       Versioned Canonical Event Envelope (UTC, Correlation ID)        |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                         EVENT STREAMING                               |
|   Profile A: PostgreSQL/SQLite Queue + Valkey | Profile C: Kafka      |
+-----------------+-----------------+-----------------+-----------------+
                  |                 |                 |
                  v                 v                 v
         +----------------+ +----------------+ +----------------+
         |   SIEM / XDR   | |  AI/ML ENGINE  | |  GRAPH ENGINE  |
         | Sigma/Rules/ES | | Sklearn/XGB/   | | NetworkX /     |
         |                | | SHAP/MLflow    | | Neo4j CE       |
         +--------+-------+ +-------+--------+ +-------+--------+
                  |                 |                 |
                  +-----------------+-----------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                    UNIFIED CORRELATION ENGINE                         |
|     Time-Window | Entity Grouping | Sequence Rules | Hard Overrides   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                       RISK SCORING ENGINE                             |
|    0-100 Weighted Score | Confidence | Evidence | Missing-Data Safe   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                     ALERT MANAGEMENT SYSTEM                           |
|        Deduplication | Suppression | MITRE ATT&CK | Triage            |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                   SOAR / CASE MANAGEMENT / DFIR                       |
|   Playbooks (Sim Mode) | Human Approval Gates | SHA-256 Vault         |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                     SOC COMMAND CENTER (UI)                           |
|   React 18 + TypeScript + Tailwind + ECharts + Cytoscape + SSE/WS     |
+-----------------------------------------------------------------------+
```

---

## 2. Architectural Style: Modular Monolith -> Extractable Services

BANK-SHIELD XDR begins as a **modular monolith** in `backend/app/` with strict domain package boundaries and background workers. Each domain exposes internal service interfaces and communicates asynchronously via domain events so high-throughput components can be extracted into standalone microservices without rewriting business logic:

- `core/` — Settings, cryptographic utilities, structured logging, observability, timezone (`UTC` internal, `Asia/Kolkata` presentation), exception envelopes.
- `auth/` — OIDC/JWT token lifecycle, Argon2id password hashing, TOTP MFA, 12-role RBAC + fine-grained permissions, session revocation, brute-force lockout.
- `banking/` & `ledger/` — Synthetic KYC, accounts, double-entry ledger, maker-checker state machine, idempotency.
- `siem/`, `ueba/`, `fraud/`, `graph/` — Independent analytical engines consuming normalized events.
- `correlation/` & `risk/` — Cross-domain fusion and deterministic control overrides.
- `incidents/`, `soar/`, `forensics/`, `compliance/` — Response, evidence custody, and governance.

---

## 3. Core Data Flow & Trust Boundaries

1. **Ingress & API Gateway (Nginx / FastAPI Middleware):**
   - Validates TLS/headers, enforces request size limits, attaches `X-Correlation-ID`, checks rate limits, and verifies JWT + active session + RBAC permission before routing to domain handlers.
2. **Transaction & Security Event Pipeline:**
   - Every critical action (login, failed MFA, beneficiary creation, transfer submission, approval, API anomaly) writes an immutable `audit_logs` record (hash-chained) and emits a normalized `security_events` record.
   - Synchronous fast-path risk checks run for payment execution; if scoring fails or times out, transactions enter `RISK_REVIEW` (fail-safe).
3. **Storage Separation:**
   - Primary transactional state: PostgreSQL (or SQLite in local zero-dependency dev fallback).
   - Forensic evidence & hash-chained audit vault: segregated schema/path with read-only presentation endpoints.
   - Model artifacts & MLflow tracking: canonical SHA-256 verified Joblib artifacts in `backend/data/model_registry/` and local file-backed MLflow store in `backend/data/mlruns/`.
   - Graph analytical projection: relational projection tables (`graph_entities`, `graph_relationships`) queried via bounded NetworkX (Profile A) or optional parameterized Neo4j CE (Profile B); authoritative financial balances remain exclusively in double-entry `ledger_entries`.
   - Cache & rate-limit/session store: Valkey (with in-process fallback for local dev without Docker).

---

## 4. Key Phase 1 Architectural Decisions

| Decision | Choice | Rationale | Trade-off |
|---|---|---|---|
| Backend Framework | FastAPI + Pydantic v2 + SQLAlchemy 2.0 | Strong typing, automatic OpenAPI, async support, clean modular routers | Requires discipline to avoid mixing sync/async DB sessions |
| Password Hashing | Argon2id (`argon2-cffi`) | Memory-hard resistance to GPU/ASIC cracking (OWASP recommended) | Slightly higher CPU/RAM per login (acceptable with tuned params) |
| Token Architecture | Short-lived HS256/RS256 JWT Access + Rotating Refresh Tokens (DB-tracked) + TOTP MFA | Enables immediate session revocation and OIDC migration path (Keycloak in Profile B/C) | Requires refresh-token store lookup on refresh/revocation |
| Local Profile A DB Strategy | PostgreSQL primary via Docker Compose + SQLite compatibility mode for bare-metal dev | Allows full execution & testing on machines without Docker/PostgreSQL installed while keeping Alembic migrations unified | SQLite lacks row-level `FOR UPDATE` locking and `INET` native types (abstracted via SQLAlchemy types) |
| Monetary Precision | `INTEGER` minor units (`paise`) and/or `NUMERIC(18, 2)` | Eliminates IEEE-754 floating-point rounding drift in double-entry ledgers | Requires explicit conversion helpers at UI boundary |
