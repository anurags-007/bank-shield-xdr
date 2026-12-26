# BANK-SHIELD XDR

**Detect. Correlate. Investigate. Protect.**

Open-Source AI-Powered Banking Cybersecurity Defense, Financial Fraud Intelligence, SIEM/XDR, and SOAR Incident Response Platform.

> [!WARNING]
> **Simulation Only:** BANK-SHIELD XDR operates strictly on synthetic banking data and isolated lab environments. It is **not** connected to live banking infrastructure and does **not** claim RBI, PCI DSS, ISO/IEC 27001, or legal compliance certification.

---

## Current Status: Phase 5 — Graph-Based Mule Account Intelligence & AML Investigation

- [x] **Phase 1:** SRS, System Architecture, STRIDE Threat Model, Docker Profile A, FastAPI Core, Alembic, Argon2id + TOTP MFA + 12-role RBAC, SHA-256 Hash-Chained Audit Logs, SOC Shell
- [x] **Phase 2:** Synthetic Indian Banking Simulator (UPI/IMPS/NEFT/RTGS/Corporate/ATM), Double-Entry Integer-Paise Ledger with Optimistic Concurrency & Reconciliation, Backend-Enforced Maker-Checker State Machine, Structured Security Events (`v1.0`), Reproducible Faker + NumPy Dataset Generator
- [x] **Phase 3:** ECS/OCSF-inspired Event Normalization (`v2.0`), Multi-Source Ingestion + Dead-Letter Queue + Duplicate Detection, Local Threat Intel Enrichment, Safe YAML/Sigma-Subset Detection Engine (42 Banking/Auth/Insider/API/Network Rules), Multi-Event SIEM Correlation Engine, Deduplicated Alert Management & Suppression, MITRE ATT&CK v16.1 Coverage, Optional Wazuh & OpenSearch Adapters, Live SSE Stream, and SOC SIEM UI Views
- [x] **Phase 4:** 32-Feature Point-in-Time Pipeline (Zero Future Leakage), Reproducible 15-Scenario Fraud Dataset Engine (with dedicated 15% unseen holdout cohort), 5-Model Evaluation & Comparison (Logistic Regression, Random Forest, Platt-Calibrated XGBoost, Isolation Forest, Deterministic Baseline) with Local MLflow + SHA-256 Verified Artifacts, Real-Time Hybrid Risk Engine (`0–100`), SHAP XAI Workspace, Drift Monitoring, and Analyst Feedback Workflow
- [x] **Phase 5:** Idempotent Financial Knowledge Graph Projection (`graph_entities` / `graph_relationships` + ledger reconciliation), Reversible Entity Resolution, NetworkX Centrality/Louvain/Bounded-Path Engine (Profile A), Optional Parameterized Neo4j CE Adapter (Profile B), 15 Mule Detection Categories (`MULE-001`..`MULE-015`), Shadow-Mode Graph Risk Integration, Experimental Graph ML Evaluation, AML Cases & Simulated SAR Reports (`SIMULATION ONLY`), and Interactive Cytoscape.js UI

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
- [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
- [Security Policy](SECURITY.md)
