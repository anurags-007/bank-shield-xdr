# BANK-SHIELD XDR

**Detect. Correlate. Investigate. Protect.**

Open-Source AI-Powered Banking Cybersecurity Defense, Financial Fraud Intelligence, SIEM/XDR, and SOAR Incident Response Platform.

> [!WARNING]
> **Simulation Only:** BANK-SHIELD XDR operates strictly on synthetic banking data and isolated lab environments. It is **not** connected to live banking infrastructure and does **not** claim RBI, PCI DSS, ISO/IEC 27001, or legal compliance certification.

---

## Current Status: Phase 12 (`v1.2.0-profile-a-lab`) — Enterprise SOC Frontend Redesign & Infrastructure Blueprint

- [x] **Phase 1:** SRS, System Architecture, STRIDE Threat Model, Docker Profile A, FastAPI Core, Alembic, Argon2id + TOTP MFA + 12-role RBAC, SHA-256 Hash-Chained Audit Logs, SOC Shell
- [x] **Phase 2:** Synthetic Indian Banking Simulator (UPI/IMPS/NEFT/RTGS/Corporate/ATM), Double-Entry Integer-Paise Ledger with Optimistic Concurrency & Reconciliation, Backend-Enforced Maker-Checker State Machine, Structured Security Events (`v1.0`), Reproducible Faker + NumPy Dataset Generator
- [x] **Phase 3:** ECS/OCSF-inspired Event Normalization (`v2.0`), Multi-Source Ingestion + Dead-Letter Queue + Duplicate Detection, Local Threat Intel Enrichment, Safe YAML/Sigma-Subset Detection Engine (42 Banking/Auth/Insider/API/Network Rules), Multi-Event SIEM Correlation Engine, Deduplicated Alert Management & Suppression, MITRE ATT&CK v16.1 Coverage, Optional Wazuh & OpenSearch Adapters, Live SSE Stream, and SOC SIEM UI Views
- [x] **Phase 4:** 32-Feature Point-in-Time Pipeline (Zero Future Leakage), Reproducible 15-Scenario Fraud Dataset Engine (with dedicated 15% unseen holdout cohort), 5-Model Evaluation & Comparison (Logistic Regression, Random Forest, Platt-Calibrated XGBoost, Isolation Forest, Deterministic Baseline) with Local MLflow + SHA-256 Verified Artifacts, Real-Time Hybrid Risk Engine (`0–100`), SHAP XAI Workspace, Drift Monitoring, and Analyst Feedback Workflow
- [x] **Phase 5:** Idempotent Financial Knowledge Graph Projection (`graph_entities` / `graph_relationships` + ledger reconciliation), Reversible Entity Resolution, NetworkX Centrality/Louvain/Bounded-Path Engine (Profile A), Optional Parameterized Neo4j CE Adapter (Profile B), 15 Mule Detection Categories (`MULE-001`..`MULE-015`), Shadow-Mode Graph Risk Integration, Experimental Graph ML Evaluation, AML Cases & Simulated SAR Reports (`SIMULATION ONLY`), and Interactive Cytoscape.js UI
- [x] **Phase 6:** Multi-Domain Security Analytics (18 ATO indicators, UEBA baselines across 10 peer cohorts, privacy-minimized Insider Threat dual-control workflow, OWASP API Top 10 & SSRF guard, Suricata/Zeek & CVE/KEV/EPSS adapters, STIX 2.1 TI feeds, 84 total SIEM rules, Lazy-Loaded Analytics UI)
- [x] **Phase 7:** Unified Cyber-Fraud Correlation Engine (28 `CORR7-*` rules, anti-double-counting `EvidenceDependencyGroup`, watermarks & crash-recovery checkpoints, 0–100 Unified Risk + hard Maker-Checker/ledger overrides, integer-paise financial exposure, Cytoscape evidence graphs, Threat Hunting, Phase 8 SOAR hand-off)
- [x] **Phase 8:** SOAR Orchestration, Incident Response & Digital Forensics (17-state NIST CSF 2.0 lifecycle, 15 DAG playbooks, durable worker queue, dual-control + TOTP MFA step-up response approvals, SHA-256 Forensic Vault, custody chain, legal holds, multi-page PDF/ZIP exports)
- [x] **Phase 9:** Enterprise Compliance & GRC (16 frameworks, 110 controls, 5×5 risk register, 16 policy templates, human-reviewed regulatory drafts), Deterministic Zero Trust & PAM break-glass, AES-256-GCM Vault & Key Rotation, Signed Merkle Audit Checkpoints, DPDP Privacy/Legal Hold Governance, Sanitized Prometheus Metrics, Encrypted SQLite Backups & Isolated Dual-Control DR Drills, CycloneDX 1.5 SBOM, and Profile B Lab Templates (`docker-compose.enterprise-lab.yml`)
- [x] **Phase 10:** Ed25519 Asymmetric Audit Checkpoints + Offline Verifier (`scripts/verify_checkpoint.py`), OIDC JWKS/PKCE Verifier, Atomic TOTP Step Replay Lock, Live Runtime Zero Trust Guard, 5-Track Compliance Status Separation, 13-Stage Full DR Recovery Benchmark, SQLite-to-PostgreSQL Migration Script (`scripts/migrate_sqlite_to_postgres.py`), Operational Scripts (`scripts/setup|start|stop|healthcheck|backup|verify-release|run-demo`), Real Chrome Browser E2E, Soak/Failure-Injection Validation, 18 Mermaid Diagrams, Security Assessment, and Signed Profile A Lab Release Bundle (`release/`)
- [x] **Phase 11:** Baseline Profiling (`cProfile`, SQL probe, `tracemalloc`, `EQP`), Composite SQL Indexes (`20261225_0011`), Global Monotonic TOTP Replay Lock (`20261225_0012`), Async Telemetry Buffer, Durable Background Worker Queue, Bounded TTL Caches, Playwright Chrome E2E, Locust HTTP Load Suite, 10-Minute Sustained Soak, and Clean-Room Install Verification (`scripts/verify_clean_install.py`)
- [x] **Phase 12:** Wazuh/Splunk-Inspired Enterprise Frontend Redesign (Dark `#101419` default + Light `#F4F6F8` toggle, top utility bar, collapsible grouped sidebar, shared component library, compact/comfortable tables, 30+ views, 24 Playwright screenshots across 5 viewports), Pure ASGI Middleware, Composite Keyset SIEM Cursor, Restricted Threat Hunting Grammar & Saved Queries, RBAC Lock Cache Invalidation, and 7-Group Profile B Compose Blueprint (`docker-compose.enterprise-lab.yml`)

### Operations Scripts (`scripts/`)
- Windows PowerShell: `.\scripts\setup.ps1`, `.\scripts\start.ps1`, `.\scripts\healthcheck.ps1`, `.\scripts\backup.ps1`, `.\scripts\run-demo.ps1`, `.\scripts\verify-release.ps1`, `.\scripts\stop.ps1`
- Linux / macOS Bash: `./scripts/setup.sh`, `./scripts/start.sh`, `./scripts/healthcheck.sh`, `./scripts/backup.sh`, `./scripts/run-demo.sh`, `./scripts/verify-release.sh`, `./scripts/stop.sh`

---

## Quick Start (Local Development — Profile A)

### 1. Environment Setup
Copy `.env.example` to `.env` (or configure environment variables).

### 2. Backend Setup
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r backend/requirements.txt
cd backend
alembic upgrade head
python -m app.core.seed
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

### 4. Docker Compose (Linux / Docker Engine Profile A)
```bash
cp .env.example .env
# Edit .env with strong random JWT_SECRET_KEY and database passwords
docker compose up -d --build
```

---

## Documentation Index

- [Requirements Specification](docs/01-requirements-specification.md)
- [System Architecture](docs/02-system-architecture.md)
- [STRIDE Threat Model](security/threat-model/STRIDE-threat-model.md)
- [Deployment Profiles](docs/03-deployment-profiles.md)
- [Database ER Diagram](docs/04-database-er-diagram.md)
- [API Contract (`/api/v1`)](docs/05-api-contract.md)
- [Repository Structure](docs/06-repository-structure.md)
- [Implementation Roadmap & Phase 1 Criteria](docs/07-implementation-roadmap-checklist.md)
- [Phase 3 SIEM & Detection Guide](docs/08-siem-and-detection-engineering.md)
- [Phase 4 Fraud ML, Model Cards, XAI & Benchmark Report](docs/09-fraud-ml-xai-and-model-cards.md)
- [Phase 5 Graph Mule Intelligence, AML & Neo4j Guide](docs/10-graph-mule-aml-and-neo4j.md)
- [Phase 6 Advanced Security Analytics, UEBA, ATO, Insider, API, Network & TI](docs/11-security-analytics-ueba-ato-insider-ti.md)
- [Phase 7 Unified Cyber-Fraud Correlation, Evidence Graphs & Unified Risk](docs/12-phase7-unified-correlation-risk.md)
- [Phase 8 SOAR, Incident Response, Dual Control & Digital Forensics](docs/13-phase8-soar-ir-forensics.md)
- [Phase 9 Enterprise Hardening, GRC, Zero Trust, Cryptography, Observability & DR](docs/14-phase9-enterprise-grc-resilience.md)
- [Phase 10 Validation, Security Assessment, Load/DR Metrics & Release Guide](docs/15-phase10-validation-security-assessment.md)
- [Architecture & Security Diagrams (18 Mermaid Diagrams)](docs/16-architecture-diagrams.md)
- [Phase 11 Performance Engineering & Benchmarks](docs/17-phase11-performance-engineering.md)
- [Phase 11 Independent Security Validation](docs/18-independent-security-validation.md)
- [Phase 11 Clean Installation Verification](docs/19-clean-installation-verification.md)
- [Phase 12 Enterprise UI Design System](docs/20-enterprise-ui-design-system.md)
- [Phase 12 Frontend Workspace Guide](docs/21-frontend-workspace-guide.md)
- [Phase 12 Profile B Deployment Blueprint](docs/22-profile-b-deployment.md)
- [Phase 12 Integration Verification Matrix](docs/23-live-integration-verification.md)
- [Phase 12 PostgreSQL Parity & Concurrency](docs/24-postgresql-migration-and-concurrency.md)
- [Phase 12 HTTP Performance & Soak Validation](docs/25-phase12-performance-validation.md)
- [Phase 12 Frontend Visual & Browser Audit](docs/26-frontend-visual-audit.md)
- [Release Acceptance Matrix](release/acceptance-matrix.md)
- [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
- [Security Policy](SECURITY.md)
