<p align="center">
  <img src="assets/logo/bank-shield-logo.svg" alt="BANK-SHIELD XDR Logo" width="520" />
</p>

<h1 align="center">BANK-SHIELD XDR</h1>
<p align="center">
  <strong>AI-Powered Banking Cyber Defense &amp; Fraud Intelligence Platform</strong><br/>
  <em>Detect. Correlate. Investigate. Protect.</em>
</p>

<p align="center">
  <code>Release: v1.3.1-profile-a-lab</code> · <code>License: Apache-2.0</code> · <code>Profile A: LIVE_LAB_VERIFIED</code> · <code>Profile B: BLOCKED / Blueprint Ready</code>
</p>

> [!WARNING]
> **Laboratory & Synthetic-Data Notice:** BANK-SHIELD XDR is an **AI-assisted banking cybersecurity and fraud intelligence laboratory operating strictly on synthetic banking data and isolated laboratory telemetry**. It never connects to live payment switches (UPI/NPCI/SWIFT), core banking networks, or real customer PII. No RBI, CERT-In, DPDP, PCI DSS, ISO/IEC 27001 certification, independent third-party penetration test, or production banking readiness is claimed.

> [!IMPORTANT]
> **Security Patch Release (`v1.3.1-profile-a-lab`):** Users of `v1.0.0-profile-a-lab` through `v1.3.0-profile-a-lab` should upgrade to `v1.3.1-profile-a-lab` (`14` remediated security items across MFA step-up, single-use SSE stream tickets, SSRF egress pinning, scoped transaction idempotency, int64 balance/reversal locking, SIEM ReDoS guards, forensic plaintext wipe, and ASGI middleware CSP/body caps). See [`release/ADVISORY_v1.3.1.md`](release/ADVISORY_v1.3.1.md) and [`docs/37-final-security-assessment.md`](docs/37-final-security-assessment.md).

---

## 1. Project Overview & Problem Statement

Modern financial cybercrime spans both **cyber infrastructure** (credential stuffing, impossible travel, BOLA/IDOR API abuse, rogue endpoint execution, C2 traffic) and **core payment operations** (new beneficiary cooling-period abuse, rapid IMPS/UPI velocity, Maker-Checker bypass attempts, multi-hop mule networks). Traditional deployments trap these signals inside separate tools: SIEMs lack ledger balances and beneficiary timelines, while fraud scorers lack endpoint, network, and identity intrusion telemetry.

**BANK-SHIELD XDR** unifies SIEM/XDR, AI Fraud Detection, Mule Account Graph Analytics, UEBA/ATO/Insider Intelligence, Cross-Domain Correlation, Human-Approved SOAR, Digital Forensics, and GRC inside a single self-hosted open-source modular platform with **zero paid APIs**.

### Key Differentiators
- **Authoritative Double-Entry Ledger:** Exact `BigInteger` minor units (paise), optimistic concurrency `version` locks, idempotency keys, and backend-enforced Maker-Checker approvals (`DELTA_PAISE = 0`). ML never mutates balances or bypasses deterministic controls.
- **Anti-Double-Counting Unified Correlation (`CORR7-*`):** Groups derived alerts sharing a `root_event_id` into `EvidenceDependencyGroup` lineage before scoring across 28 cross-domain rules.
- **Restricted Hunt & Safe YAML Rules:** Zero `eval()`/`exec()`; allowlisted `_parse_restricted_hunt_query` blocks SQL/code injection with `HTTP 400`.
- **Cryptographic Non-Repudiation:** Global monotonic single-use TOTP lock (`20261225_0012`), AES-256-GCM vault & backup encryption, and offline-verifiable Ed25519 audit checkpoints (`scripts/verify_checkpoint.py`).
- **Honest Verification Boundaries:** Explicit separation between `LIVE_LAB_VERIFIED`, `FIXTURE_VERIFIED`, and host-absent `BLOCKED` targets.

---

## 2. Actual Dashboard Screenshots (Captured in Live Chrome E2E)

| Dark Enterprise Command Center (`1920x1080`) | Light Theme Parity (`1920x1080`) |
| :---: | :---: |
| ![SOC Command Center Dark](release/screenshots-v1.2/23-dark-theme.png) | ![SOC Command Center Light](release/screenshots-v1.2/24-light-theme.png) |

| Real-Time SIEM Overview (`1366x768`) | Fraud Intelligence & Mule Graph (`1366x768`) |
| :---: | :---: |
| ![SOC Overview](release/screenshots-v1.2/02-security-overview.png) | ![Mule Account Graph](release/screenshots-v1.2/12-mule-account-graph.png) |

Browse all **24 screenshots** (`01-login.png` through `24-light-theme.png`) in [`release/screenshots-v1.2/`](release/screenshots-v1.2) and the visual audit report [`docs/26-frontend-visual-audit.md`](docs/26-frontend-visual-audit.md).

---

## 3. Architecture & Core Capabilities

```text
Virtual Banking + Double-Entry Ledger (UPI/IMPS/NEFT/RTGS/Corporate/ATM)
                              |
      Pure ASGI Security Middleware (Correlation ID, 1MiB Limit, 429, OWASP Headers)
                              |
      +-----------------------+-----------------------+-----------------------+
      v                       v                       v                       v
  SIEM / XDR             Fraud ML + XAI          Mule Graph              Security Analytics
  (84 YAML Rules,        (32 PIT Features,       (NetworkX / Neo4j,      (18 ATO, 10 UEBA Peers,
   18 Adapters,           XGBoost/RF + SHAP,      15 Mule Rules,          Insider, OWASP API,
   Composite Cursor)      IsoForest Fallback)     Merchant Context)       Suricata/Zeek/STIX)
      +-----------------------+-----------------------+-----------------------+
                              |
                              v
     Unified Correlation Engine (28 CORR7-* Rules + EvidenceDependencyGroup)
                              |
                              v
   Human-Approved SOAR (17-State IR, 15 DAG Playbooks, TOTP Dual Control) + Forensics Vault
```

- **Enterprise Frontend (38 Views):** Wazuh/Splunk-inspired UI (`#101419` dark / `#F4F6F8` light), global `TimeRangePicker`, `IST`/`UTC` switch, collapsible sidebar, comfortable/compact `DataTable`, dismissible `OnboardingGuide`, verified zero console/page/500 errors across 5 responsive viewports.
- **Compliance & GRC:** 16 frameworks, 110 controls across 5 separated assurance tracks (`NOT_CERTIFIED_LAB_ONLY`), 5×5 risk register, DPDP privacy requests, and isolated 13-stage disaster recovery drills.

---

## 4. Technology Stack & Deployment Profiles

| Layer | Profile A (Lightweight Lab — Default Live) | Profile B (Enterprise Blueprint — Compose Ready) |
|---|---|---|
| **Backend & Auth** | Python 3.12, FastAPI, SQLAlchemy 2.0, Alembic (`0001`–`0012`), Argon2id, PyOTP, `cryptography` | Same + Keycloak 26 OIDC/JWKS (`RS256`/`PKCE`), OpenBao 2 |
| **Database & Cache** | SQLite WAL (`QueuePool`), in-memory TTL caches & buffered telemetry | PostgreSQL 16 + Valkey 8 (`BSD-3-Clause`) |
| **AI & Graph** | Scikit-learn `1.6.1`, XGBoost `2.1.3`, SHAP `0.46.0`, NetworkX `3.4.2`, local MLflow | Same + Neo4j `5.26-community` |
| **SIEM / Network / SOAR** | Native ECS/OCSF `v2.0` normalizer, 84 YAML rules, Python DAG SOAR | Wazuh 4.9, OpenSearch 2.18, Suricata, Zeek, Shuffle CE, MISP |
| **Observability & UI** | React 18, TypeScript, Vite, Tailwind, Cytoscape.js, `/metrics` Prometheus exposition | Prometheus, Grafana, OpenTelemetry Collector |

### System Requirements
- **Profile A:** Windows 11/10 or Linux, Python `3.12+`, Node.js `20+`, ~16 GB RAM, `>= 4 GB` free disk. **No Docker or GPU required.**
- **Profile B:** Linux or Windows + WSL2 + Docker Engine + Docker Compose v2 (`16–32 GB` RAM; run selective `--profile` groups).

---

## 5. Quick-Start Installation & Lifecycle Scripts

### Windows PowerShell (One-Command Setup)
```powershell
.\scripts\setup.ps1 -Start   # Checks runtimes/RAM/disk, creates .venv, safe random .env, Alembic 0001->0012, Vite build, starts :8000 & :4173
.\scripts\healthcheck.ps1    # Verifies DB ledger parity (DELTA_PAISE=0) and HTTP /api/v1/system/health
.\scripts\reset-demo.ps1     # Safe reset with RESET-DEMO confirmation & pre-backup
.\scripts\stop.ps1           # Stops local services cleanly
```

### Linux / macOS (Bash)
```bash
chmod +x scripts/*.sh
./scripts/setup.sh --start
./scripts/healthcheck.sh
./scripts/stop.sh
```

### Docker Compose Deployment Status
- [`docker-compose.yml`](docker-compose.yml) (Profile A) and [`docker-compose.enterprise-lab.yml`](docker-compose.enterprise-lab.yml) (7 selectable Profile B groups: `core-db`, `siem`, `graph`, `network`, `iam-kms`, `observability`, `threat-soar`) are configured and documented in [`docs/22-profile-b-deployment.md`](docs/22-profile-b-deployment.md).
- On this Windows verification workstation, Docker/WSL2/`psql` are absent (`NOT_FOUND`), so containerized Profile B runtime execution remains **`BLOCKED`**.

---

## 6. Flagship Demonstrations, Detection & Benchmarks

- **7 End-to-End Scenarios (`A`–`G`):** Run `.\.venv\Scripts\python.exe scripts\run_flagship_scenarios.py` covering **A** ATO + Banking Hold, **B** Mule Network vs Corporate Merchant Hub, **C** Insider Supervisory Review, **D** Harmless Synthetic Ransomware + AES-256-GCM Vault + PDF Report, **E** API IDOR `403`, **F** 8-Thread Concurrent Integrity (`DELTA_PAISE = 0`), and **G** Ed25519 Checkpoint + Isolated `0.214s–0.379s` DR Drill. See [`docs/34-demonstration-guide.md`](docs/34-demonstration-guide.md).
- **100k SIEM Processing (`phase13-siem-100k-complete.json`):** `102,001` submitted -> `100,001` accepted (identical, out-of-order & 6h late timestamps) + `1,000` duplicated ignored + `1,000` DLQ rejected; interrupted at `40,000` and restarted from checkpoint -> **`100,001 / 100,001` processed (`0` skipped, `9,115.52 EPS` drain, `20` deduplicated alerts)**.
- **Real TCP Performance (`phase13-performance-soak.json`):** Keep-alive pooled reads (`0` errors, `0` 429s): `5c` `88.43 RPS` (`p95 = 73.11 ms`), `15c` `109.42 RPS` (`p95 = 155.88 ms`), `30c` `113.60 RPS` (`p95 = 359.82 ms`), `50c` `94.68 RPS` (`p95 = 1042.54 ms`); Maker txn creates (`50/50 201`) `p95 = 22.93 ms`; `120.01 s` sustained soak (`1,762` reqs, `0` errors, `p95 = 32.34 ms`, `DELTA_PAISE = 0`).
- **Fraud ML & Experimental Graph ML ([`docs/31-fraud-model-cards.md`](docs/31-fraud-model-cards.md)):** 32 point-in-time features (`FORBIDDEN_LEAKAGE_COLUMNS` guarded), Platt-calibrated XGBoost (`p95 = 3.68 ms`, `47.36 KB`) & Random Forest (`PR-AUC = 0.9983` on synthetic cohort). Graph ML (`network_ml.py`) remains strictly experimental in shadow mode; deterministic contextual rules (`MULE-001`–`015`) govern alerts.
- **Automated Testing & Hygiene:** Full `pytest` (`64` suites incl. Playwright Chrome E2E & Phase 15/15B security regression), Vitest (`10/10`), `tsc -b && vite build`, `Ruff` (`0`), `Bandit` (`0`), `pip check`, `pip-audit` (`0` CVEs), `npm audit` (`0` vulns), `verify_clean_install.py` (`0.265s` DR RTO, `DELTA_PAISE = 0`).

---

## 7. Integration Verification Matrix, Limitations & Production Requirements

See [`release/acceptance-matrix.md`](release/acceptance-matrix.md) and [`release/integration-verification-matrix.json`](release/integration-verification-matrix.json):
- **`LIVE_LAB_VERIFIED` (Profile A):** FastAPI + SQLite WAL + React UI + NetworkX + Fraud ML + SOAR + AES-256-GCM + Ed25519 + authenticated Prometheus `/metrics`.
- **`FIXTURE_VERIFIED`:** Wazuh, OpenSearch, Suricata EVE, Zeek, Keycloak RS256 JWKS, MISP/STIX SSRF feeds.
- **`BLOCKED` on Windows Host (Unverified Live):** PostgreSQL 16, Valkey 8, Neo4j 5 CE, Docker Compose stack (`Profile B`), `OWASP ZAP`, `Semgrep`, `Gitleaks`, `Trivy`, `Grype`, `Syft`, `OSV-Scanner`, `ESLint` CLI.
- **Production Deployment Requirements (Not Satisfied by Profile A Lab):** External KMS/HSM for key wrapping and MFA secret encryption (`BSX-013`), external WORM object lock (`FIND-003`), PostgreSQL HA + strict production secrets, linear-time `google-re2` evaluation, external CA/Sigstore release signing (`FIND-P11-003`), and independent third-party penetration & container testing. See [`docs/39-known-limitations.md`](docs/39-known-limitations.md).

---

## 8. Documentation Index (`docs/`)

- **Executive & Onboarding:** [Project Overview](docs/27-project-overview.md) · [Installation & Operations Guide](docs/28-installation-guide.md) · [Clean-Room Verification](docs/19-clean-installation-verification.md) · [Known Limitations](docs/39-known-limitations.md)
- **Architecture & UI:** [System Architecture](docs/02-system-architecture.md) · [18 Architecture Diagrams](docs/16-architecture-diagrams.md) · [ER Diagram](docs/04-database-er-diagram.md) · [UI Design System](docs/20-enterprise-ui-design-system.md) · [Workspace Guide](docs/21-frontend-workspace-guide.md) · [Visual Audit](docs/26-frontend-visual-audit.md)
- **Operations & Detection:** [SOC Analyst Manual](docs/29-soc-analyst-handbook.md) · [Detection Engineering Handbook (112 Rules)](docs/30-detection-engineering-handbook.md) · [Flagship Scenarios A–G](docs/34-demonstration-guide.md) · [Banking Use Cases](docs/32-banking-use-cases.md) · [API OpenAPI Spec](docs/api/openapi.v1.json)
- **AI, Graph & Security Research:** [Fraud ML Model Cards](docs/31-fraud-model-cards.md) · [Mule Graph & AML](docs/10-graph-mule-aml-and-neo4j.md) · [Technical White Paper (MD)](docs/33-security-whitepaper.md) · [White Paper (PDF)](docs/33-security-whitepaper.pdf) · [Final Security Assessment](docs/37-final-security-assessment.md) · [Publication Review](docs/38-publication-security-review.md)
- **Career & Learning:** [Interview Prep (105 Q&A)](docs/35-interview-preparation.md) · [Source Code Learning Guide](docs/36-source-code-learning-guide.md) · [15-Slide Presentation](docs/presentation/bank-shield-xdr-slides.md) · [Video Plan](docs/video/demo-video-package.md) · [Portfolio & Resume Kit](docs/portfolio/resume-and-linkedin.md)

---

## 9. Contributing & License

Contributions following [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) are welcome. Never report vulnerabilities via public issues—follow [`SECURITY.md`](SECURITY.md).  
Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)). Third-party attribution is documented in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) and [`release/sbom.cdx.json`](release/sbom.cdx.json).
