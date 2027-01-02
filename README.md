<p align="center">
  <img src="assets/logo/bank-shield-logo.svg" alt="BANK-SHIELD XDR Logo" width="520" />
</p>

<h1 align="center">BANK-SHIELD XDR</h1>
<p align="center">
  <strong>Polyglot Cybersecurity &amp; Banking Fraud Intelligence Platform</strong><br/>
  <em>Detect. Correlate. Investigate. Protect.</em>
</p>

<p align="center">
  <a href="https://anurags-007.github.io/bank-shield-xdr/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-0ea5e9" alt="Documentation Website" /></a>
  <a href="https://github.com/anurags-007/bank-shield-xdr/actions/workflows/devsecops.yml"><img src="https://github.com/anurags-007/bank-shield-xdr/actions/workflows/devsecops.yml/badge.svg?branch=main" alt="DevSecOps CI" /></a>
  <a href="https://github.com/anurags-007/bank-shield-xdr/releases/tag/v2.2.0-distributed-lab-rc.1"><img src="https://img.shields.io/badge/release-v2.2.0--distributed--lab--rc.1-blue" alt="Latest Prerelease" /></a>
  <a href="https://github.com/anurags-007/bank-shield-xdr/releases/tag/v1.3.1-profile-a-lab"><img src="https://img.shields.io/badge/stable-v1.3.1--profile--a--lab-green" alt="Stable Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-lightgrey" alt="License: Apache-2.0" /></a>
</p>

> [!WARNING]
> **Laboratory & Research Scope Notice:** BANK-SHIELD XDR (`v2.2.0-distributed-lab-rc.1`) is a **LIVE-first**, optionally **distributed multi-tenant** cybersecurity and banking fraud intelligence **laboratory platform** (`OPERATING_MODE=LIVE`, `SIMULATION_MODE=false` by default). It never connects to live payment switches (UPI/NPCI/SWIFT), core banking networks, or real customer PII. **Profile A** runs standalone on Windows/Linux (SQLite WAL `0001`–`0019`, live Windows Event Log Go Collector/Gateway, and in-process Rust `2.2.0-rust` worker pools) without Docker, while **Profile B** distributed components (**PostgreSQL 16 with Row-Level Security**, **Valkey 8**, **NATS JetStream**, and **OpenSearch 2.18**) are exercised live in GitHub Actions Linux CI (`CI_VERIFIED`) and remain unverified live (`BLOCKED`) locally on this Docker-less Windows host. External enterprise stacks (`OpenBao`, `Keycloak`, `Wazuh`, `Neo4j`, `Suricata`, `Zeek`) remain optional/fixture-tested (`BLOCKED` locally). No production readiness or regulatory certification is claimed.

---

## 1. Project Overview & Problem Statement

Modern financial cybercrime spans both **cyber infrastructure** (brute-force logins, impossible travel, BOLA/IDOR API abuse, rogue endpoint execution, C2 callbacks) and **core banking operations** (cooling-period beneficiary abuse, rapid IMPS/UPI velocity, Maker-Checker bypass attempts, multi-hop mule networks). Traditional stacks trap these signals in separate silos: SIEMs lack ledger balances and beneficiary timelines, while fraud models lack host, authentication, and network intrusion context.

**BANK-SHIELD XDR** unifies a **Rust security engine (`2.2.0-rust`, ABI v3)**, a **Go telemetry collector & edge ingestion gateway**, a **Python FastAPI intelligence plane (`0001`–`0019` with multi-tenancy & OCSF v1.3.0)**, and a **React/TypeScript SOC Command Center (`41` views)** inside one self-hosted open-source platform with **zero mandatory paid APIs**.

### Key Capabilities
- **Distributed Rust Security Engine (`services/rust-security-engine/`):** `#![forbid(unsafe_code)]` PyO3 (`0.29.3`, ABI v3) extension (`bsx-core`, `bsx-forensics`, `bsx-worker`, `bsx-py` `2.2.0-rust`) adding parallel `DetectionWorkerPool`, event-time watermarking + `allowed_lateness_secs`, per-org isolated `StatefulCorrelator`, hot rule reload, checkpoint export/restore, OCSF v1.3.0 normalization (`11+` sources preserving ECS v2.0), standalone `bsx-worker` HTTP daemon (`100` rules, `131,716.0` eps @ `1M`, `99.03 MB` peak RSS), Aho-Corasick IOC scanning, streaming SHA-256 & zero-execution PE/ELF/ZIP inspection, secret zeroization (`zeroize`), and Merkle roots.
- **Distributed Go Collector & Edge Gateway (`services/go-telemetry/`):** Edge `cmd/gateway` + Collector supporting TLS 1.2+/mTLS (`tlscfg`), scoped `bsxag_...` authentication with `403` org-spoof prevention, idempotency LRU/TTL deduplication, `429` rate limiting, disk WAL spooling (`FlushWAL`), optional **NATS JetStream** `BSX_EVENTS`/`BSX_DLQ` streams with per-org subjects, Prometheus `/metrics`, read-only Windows/Linux event adapters, `sysinv` inventory, and FIM hashing.
- **Multi-Tenant Organizations & PostgreSQL RLS (`20270102_0019`):** Server-enforced `org_id` isolation across `12` core tables (`organizations`, `users`, `endpoint_agents`, `security_events`, `security_alerts`, `detection_rules`, `threat_indicators`, `incidents`, `asset_profiles`, `asset_vulnerability_findings`, `forensic_evidence`, `saved_hunt_queries`, `audit_logs`), cross-org header spoof rejection (`403 TENANT_BOUNDARY_VIOLATION`), optional **OpenSearch 2.18** time-based daily indexes + ISM + `SearchIndexOutbox` recovery + SQL fallback, and PostgreSQL native **Row-Level Security (`ENABLE ROW LEVEL SECURITY`)**.
- **File Integrity Monitoring & Asset/Vulnerability Lifecycle (`20261231_0015`–`0016`):** Debounced Rust SHA-256 FIM policies with separation-of-duties baseline approvals (`config:approve` on `soc_manager`, returning `403` to `super_admin` & `auditor`), strict ecosystem + package + SemVer/PEP440 CVE/KEV/EPSS matcher rejecting lookalikes, and per-asset CycloneDX SBOM generation.
- **SIEM, Threat Intel & Unified Correlation:** `100` SIEM detection rules (`42` Phase 3 `BS-*` + `42` Phase 6 `BS6-*` + `16` Phase 6 v2 `BS-ADV-*` with recursive-descent Sigma condition parser) + `28` cross-domain `CORR7-*` rules using `EvidenceDependencyGroup` lineage, CISA KEV + abuse.ch Feodo Tracker feeds, and restricted allowlisted threat hunting.
- **Authoritative Double-Entry Ledger:** Exact `BigInteger` minor units (paise), optimistic `version` locking, creator-scoped idempotency keys, and backend-enforced Maker-Checker dual control (`DELTA_PAISE = 0`).
- **AI Fraud, UEBA, Mule Graph, SOAR & Forensics:** 32 point-in-time fraud features (XGBoost/RF + local SHAP, shadow-gated), NetworkX mule analytics (`MULE-001`–`015`) + Cytoscape explorer, 18 ATO + 10 UEBA peer groups, 17-state NIST CSF SOAR playbooks with TOTP dual control, AES-256-GCM encrypted MFA secrets (Alembic `0013`) and forensics vault, plus offline-verifiable Ed25519 audit checkpoints.

---

## 2. Current Architecture

```mermaid
flowchart TB
    subgraph LIVE["Live & Replay Telemetry Sources"]
        WIN["Windows Event Logs (Application, System - wevtutil.exe)"]
        EXT["External Datasets (Loghub, OTRF, NSL-KDD, CISA KEV, Feodo)"]
    end

    subgraph GO["Go Telemetry Engine (services/go-telemetry)"]
        COL["Allowlisted WinLog & HTTP/Syslog Receiver"] --> SPOOL["Durable WAL Spool + Checkpoints + DLQ"]
    end

    subgraph PY["Python Control Plane & Intelligence (FastAPI, Python 3.12)"]
        MW["Pure ASGI Middleware (CSP, Same-Origin/CORS CSRF, 1 MiB Cap, Rate Limit)"]
        ING["Authenticated Ingestion (Bootstrap / Operator JWT + Scoped bsxag_ Agent Creds)"]
        RUST["Rust Security Engine (bsx-py 2.1.0-rust, PyO3 0.29.3, ABI v2)"]
        CORE["Banking Ledger (Paise, DELTA=0) | Fraud ML (Shadow) | FIM | Asset Vuln | SOAR | Vault"]
        DB["Profile A: SQLite WAL Namespaced (0001-0018) | CI: PostgreSQL 16 + Valkey 8"]
    end

    UI["React 18 + TypeScript SOC Dashboard (38 Views, #101419/#F4F6F8, Bootstrap & Onboarding)"]

    WIN --> COL
    SPOOL -->|Scoped Agent Creds + StrictSchema| MW
    EXT -->|"REPLAY Mode"| ING
    MW --> ING
    ING <-->|"GIL-released Batch Eval & IOC/Syslog/Forensics"| RUST
    ING --> CORE
    CORE --> DB
    DB --> UI
```

*(Schema migrations `0001–0018`, LIVE-first defaults, loopback `.bootstrap_setup_token` TOTP bootstrap, single-use agent enrollment tokens, Go `Proxy: nil` + `BSX_GO_FORWARD_TOKEN_FILE`, and blocking OWASP ZAP CI policy `.zap/rules.tsv` verified on `feat/v2.1-enterprise-soc-evolution`.)*

See all architecture, data-flow, trust-boundary, and deployment diagrams in [`docs/16-architecture-diagrams.md`](docs/16-architecture-diagrams.md) and [`docs/02-system-architecture.md`](docs/02-system-architecture.md).

---

## 3. Operating Modes & Provenance Boundaries

| Mode | Configuration | Data Provenance | Operational Guarantees & Restrictions |
|---|---|---|---|
| **`LIVE`** *(Default)* | `OPERATING_MODE=LIVE` (`SIMULATION_MODE=false`) | `LIVE_TELEMETRY_ONLY` | Default mode (`data/live/`). Zero demo accounts; requires loopback first-run TOTP bootstrap (`8` recovery codes), accepts only authenticated live telemetry (`NO AGENTS CONNECTED` when empty), and blocks synthetic data generation with HTTP `403`. |
| **`REPLAY`** | `OPERATING_MODE=REPLAY` | `EXTERNAL_DATASET_REPLAY` | Evaluates downloaded public cybersecurity datasets (Loghub, OTRF, NSL-KDD) cleanly isolated under `data/replay/`. |
| **`SIMULATION`** | `OPERATING_MODE=SIMULATION` (`SIMULATION_MODE=true`) | `SYNTHETIC_SIMULATION` | Explicit opt-in (`.\scripts\setup.ps1 -Simulation` or `reset-demo.ps1`) isolated under `data/simulation/` running synthetic banking & cyber scenarios (`A`–`G`). |
| **`TEST`** | `OPERATING_MODE=TEST` | `ISOLATED_TEST_FIXTURES` | Isolated ephemeral test execution (`data/test/`) without mutating persistent operational databases. |

**Windows Telemetry Channels & Live Benchmarks (`services/go-telemetry/internal/winlog/winlog_windows.go`):**
- `Application`, `System`, `Defender/Operational`, `PowerShell/Operational`: **LIVE_VERIFIED** (`3660.0s` / `61m31s` continuous LIVE soak in [`benchmarks/v2.1-60m-live-reliability.json`](benchmarks/v2.1-60m-live-reliability.json): `713` events ingested, `10` `/auth/refresh` JWT rotations hot-reloaded, mid-soak Go collector + backend restart recoveries, `DISCONNECTED` zero fake events, `backend_tree_rss_min_max_mb [118.59, 391.97]` MiB, `collector_rss_min_max_mb [19.48, 61.34]` MiB, `119` double-entry transfers, `DELTA_PAISE = 0`; supplemented by `128.8s` cached-`psutil.Process` live CPU & bootstrap/enrollment benchmark in [`benchmarks/v2.1-live-cpu-backpressure.json`](benchmarks/v2.1-live-cpu-backpressure.json): `backend_cpu_pct [0.0, 16.7]%`, `collector_cpu_pct [0.0, 3.5]%`, `credential_persisted=true`, plus Go `TestDefaultQueueCapacity4096Backpressure` saturating `4,096` channel capacity with HTTP `429`/`503`).
- `Security` (`EXIT=5` access denied without elevation) and `Sysmon/Operational` (`EXIT=15007` not installed): **BLOCKED / NOT_INSTALLED** on unprivileged host; probed cleanly without privilege escalation.

---

## 4. Deployment Profiles

| Layer | Profile A — Native Live Lab (Verified Local) | Profile B — Distributed Lab (`docker-compose.yml` / CI) | Profile C — Enterprise HA Reference (`docker-compose.ha.yml`) |
|---|---|---|---|
| **Engines** | Rust `2.2.0-rust` (`PyO3 0.29.3`, ABI v3), Go `1.26` (`collector` + `gateway`), Python `3.12`, React `18` (`41` views) | Same + standalone `bsx-worker` & `go-gateway` containers | Multi-replica stateless gateways & sharded Rust worker pools |
| **Database & Cache** | SQLite WAL (`0001`–`0019`, isolated `live/`/`simulation/`/`replay/`/`test/` namespaces), DPAPI / POSIX `0600` local KEK, in-memory fallback rate limiter | PostgreSQL 16 (with Row-Level Security) + Valkey 8 + NATS JetStream + OpenSearch 2.18 (**CI-verified on Ubuntu 24.04; `BLOCKED` locally without Docker**) | Multi-AZ PostgreSQL HA + Valkey cluster + clustered NATS/OpenSearch + Prometheus/Grafana/OTel |
| **SIEM / Graph / IAM / KMS** | Built-in OCSF v1.3.0 / ECS, `100` SIEM + `28` CORR7 rules, FIM, Asset Vuln, NetworkX, AES-256-GCM MFA/Vault | Wazuh, Neo4j, Suricata, Zeek, Keycloak, OpenBao, MISP, Shuffle (**Fixture-only / `BLOCKED` locally**) | HSM-backed KMS, S3 Object Lock WORM, enterprise SIEM/SOAR |

See [`docs/03-deployment-profiles.md`](docs/03-deployment-profiles.md) and [`docs/22-profile-b-deployment.md`](docs/22-profile-b-deployment.md).

---

## 5. External Dataset Evaluations & ML Governance

| Domain | Dataset / Source (License) | Measured Results & Status |
|---|---|---|
| **UNSW-NB15 Intrusion ML** | `UNSW_NB15_training-set` (`101,269` dedup) -> `testing-set` (`82,332` official, ACCS Academic Use) | **Calibrated `xgboost_sigmoid_calibrated` (`1%` val cap, `thr=0.89`):** `Precision 0.96809`, `Recall 0.90876`, `F1 0.93749`, `FPR 0.03670`, `PR-AUC 0.98929` (uncalibrated `10%` cutoff gave `0.27778` FPR); shadow-only. |
| **ULB Credit Card Fraud** | OpenML `1597` (`284,807` txns, `56,962` sequential holdout / `75` fraud, `ODC-DbCL 1.0`) | **`random_forest_sigmoid_calibrated` (`PR-AUC 0.81606`):** `Precision 0.90476`, `Recall 0.76000`, `FPR 0.00011` (`thr=0.07`); `xgboost_weighted` `0.10%` val cap disjoint deduplicated holdout (`55,240` txns) reaches `Recall 0.71622`, `Precision 0.88333`, `FPR 0.00013`; shadow-only (`NO_GO` auto-block). |
| **NSL-KDD Network Intrusion ML** | `KDDTrain+_20Percent` -> `KDDTest+` (`n=22,544`, UNB CIC) | Validation-calibrated `random_forest_balanced` (`thr=0.05`): Precision `91.245%`, Recall `91.685%`, `F1 91.465%`, `PR-AUC 96.864%`, `FPR 11.626%`. Shadow/recommendation mode only. |
| **OTRF 100-Rule & Loghub SIEM** | `auditpol_evasion` (`13,645`), `psh_httplistener` (`110`, Apache-2.0) & `Loghub` (`4,000`, MIT) | Rust compiled `100` rules evaluated `otrf_auditpol_evasion` at `48,572.5` eps (`105` matches `BS-ADV-004/005/006`); `Loghub` `4,000` lines (`216,233.7` eps); `1,000,000` scale test @ `100,024.2` eps (`384.29 MB` RSS). |

All acquired raw datasets are gitignored under `backend/data/datasets/`; SHA-256 checksums, URLs, and metrics live in [`benchmarks/dataset_manifest.json`](benchmarks/dataset_manifest.json), [`benchmarks/detection-optimization-and-siem-quality.json`](benchmarks/detection-optimization-and-siem-quality.json), [`benchmarks/otrf-modern-dataset-eval.json`](benchmarks/otrf-modern-dataset-eval.json), [`benchmarks/phase7-real-datasets-eval.json`](benchmarks/phase7-real-datasets-eval.json), [`benchmarks/phase7-ml-calibration-review.json`](benchmarks/phase7-ml-calibration-review.json), [`benchmarks/v2.1-scale-and-reliability.json`](benchmarks/v2.1-scale-and-reliability.json), and [`benchmarks/v2.1-60m-live-reliability.json`](benchmarks/v2.1-60m-live-reliability.json).

---

## 6. Security Testing, Audits & Verification Summary

- **Backend, Frontend, Rust & Go Suites:** **`106/106`** backend `pytest` (`410.18s`, including Playwright Chrome E2E, `0012 -> 0013 -> 0019` legacy DB upgrade, LIVE-first isolation & `test_v22_distributed_platform.py`), **`12/12`** Vitest + `tsc --noEmit` + Vite (`6.99s`), **`15/15`** Rust workspace tests (`11` `bsx-core` + `4` `bsx-forensics`) + `cargo clippy` (`0`), **`11/11`** Go packages (`go vet` / `go test -count=1 ./...`) + `go test -race` (Ubuntu 24.04 CI), and `7/7` flagship scenarios (`DELTA_PAISE = 0`, DR RTO `0.278s`).
- **SAST, SCA, DAST & Secret Scanning:** `Ruff` (`0`), `Bandit` (`0`), `pip check` (`0`), `pip-audit` (`0` runtime vulns), `npm audit --omit=dev` (`0` vulns), `Trivy 0.77.0` (`0` HIGH/CRIT across `pip`/`npm`/`gomod`/`cargo` & `0` Dockerfile misconfigs), `OSV-Scanner` (`0` runtime/Rust/Go/npm issues; `1` `MEDIUM` `pillow` offline reporting extra), `cargo-audit` (`118` crates, `0` vulns), `cargo-deny ok`, `Gitleaks` (`0` new/active secrets; `7` historical test/doc dummy matches verified across 56 commits), plus `Semgrep`, `OWASP ZAP Baseline` (`.zap/rules.tsv`), `PostgreSQL 16 + RLS`, `Valkey 8`, `NATS JetStream`, and `OpenSearch 2.18` integration in Ubuntu 24.04 CI (`release/sbom.cdx.json`: **`383`** CycloneDX components).
- **Distributed Benchmarks (`benchmarks/v2.2-distributed-benchmark.json`):** Rust `2.2.0-rust` `DetectionWorkerHandle` across `100` rules measured **`131,716.0` eps** at `1,000,000` events (`7.59s`, `99.03 MB` peak RSS, `p95=78.83ms`), alongside live Go Gateway -> FastAPI + SQLite WAL outage/recovery verification (`1,015` accepted, `51` spooled offline, `0` rejected, `0` DLQ, `DELTA_PAISE = 0`).
- **Architecture & Audit Deliverables:** [`docs/adr/`](docs/adr) (`ADR-001`–`ADR-006`) · [`security/v2.2-distributed-evidence-register.md`](security/v2.2-distributed-evidence-register.md) · [`docs/43-v3-security-audit-and-live-ops-report.md`](docs/43-v3-security-audit-and-live-ops-report.md) · Unified SBOM [`release/sbom.cdx.json`](release/sbom.cdx.json) (`383` CycloneDX components).

---

## 7. Quick-Start Installation & Operations (Windows Profile A)

### Prerequisites
- Windows 11/10 (`16 GB` RAM, `>= 4 GB` free disk; localhost binding `127.0.0.1` by default)
- Python `3.12+`, Node.js `20+`, Go `1.24+`, Rust stable toolchain (`maturin` + MSVC Build Tools if rebuilding `bsx-py`)

### Commands
```powershell
# 1. Clone and initialize clean Profile A environment
git clone https://github.com/anurags-007/bank-shield-xdr.git
cd bank-shield-xdr
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1

# 2. Start Backend (:8000) & Frontend Preview (:4173) bound to localhost
powershell -ExecutionPolicy Bypass -File scripts\start.ps1

# 3. Verify database migrations (0001 -> 0018), Rust engine, DELTA_PAISE = 0, and HTTP health
powershell -ExecutionPolicy Bypass -File scripts\healthcheck.ps1

# 4. Run encrypted backup / stop services / migrate legacy DB / reset explicit simulation DB
powershell -ExecutionPolicy Bypass -File scripts\backup.ps1
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

Linux/macOS helper scripts are also available in [`scripts/`](scripts) (`setup.sh`, `start.sh`, `healthcheck.sh`, `stop.sh`, `backup.sh`). Detailed troubleshooting and Go live collector configuration live in [`docs/28-installation-guide.md`](docs/28-installation-guide.md).

---

## 8. Dashboard Screenshots (Sanitized Lab Data)

| Polyglot SOC Command Center (`v2.0`) | Light Theme Parity (`1920x1080`) |
| :---: | :---: |
| ![Polyglot SOC Command Center](release/playwright-evidence/01-command-center.png) | ![SOC Command Center Light](release/screenshots-v1.2/24-light-theme.png) |

| SIEM Overview (`1366x768`) | Fraud & Mule Account Graph (`1366x768`) |
| :---: | :---: |
| ![SOC Overview](release/screenshots-v1.2/02-security-overview.png) | ![Mule Account Graph](release/screenshots-v1.2/12-mule-account-graph.png) |

All 24 verified screenshots live under [`release/screenshots-v1.2/`](release/screenshots-v1.2) (see [`docs/26-frontend-visual-audit.md`](docs/26-frontend-visual-audit.md)).

---

## 9. Repository Structure

```text
bank-shield-xdr/
├── backend/                     # FastAPI control plane, Alembic (0001-0018), Fraud ML, Graph, FIM, Vuln, SOAR
├── frontend/                    # React 18 + TypeScript + Vite 6 + Tailwind + Cytoscape SOC UI (38 views)
├── services/
│   ├── rust-security-engine/    # Cargo workspace: bsx-core, bsx-forensics, bsx-py (PyO3 0.29.3 / Maturin)
│   └── go-telemetry/            # Go 1.24 collector: HTTP/Syslog ingest, durable WAL spool, winlog_windows.go
├── infrastructure/docker/       # Profile A & Profile B Dockerfiles & compose configurations
├── scripts/                     # setup/start/stop/healthcheck/backup + dataset, DAST, & live WinLog scripts
├── benchmarks/                  # JSON benchmark, DAST, dataset manifest, NSL-KDD, Loghub & OTRF artifacts
├── docs/                        # Architecture, security audit reports (MD/PDF/XLSX), model cards, handbooks
├── release/                     # Unified CycloneDX SBOM, SHA256SUMS.txt, release manifests & advisories
├── .github/                     # DevSecOps CI, Dependabot, CODEOWNERS, Issue & PR templates
└── security/                    # Threat model & findings register
```

---

## 10. Official Documentation Website & Index

- **Live Documentation Portal (Static MkDocs Material):** **https://anurags-007.github.io/bank-shield-xdr/**
- **Setup & Profiles:** [Installation Guide](docs/28-installation-guide.md) · [Deployment Profiles (A/B/C)](docs/03-deployment-profiles.md) · [Profile B Blueprint](docs/22-profile-b-deployment.md) · [Known Limitations](docs/39-known-limitations.md)
- **Architecture & Data:** [System Architecture](docs/02-system-architecture.md) · [Architecture Diagrams](docs/16-architecture-diagrams.md) · [Database ER Diagram](docs/04-database-er-diagram.md) · [API Contract](docs/05-api-contract.md)
- **Polyglot & Security Reports:** [Phase 17A Crypto & KMS](docs/40-phase17a-crypto-and-kms-report.md) · [Polyglot Rust & Go Architecture](docs/41-polyglot-rust-go-architecture-and-benchmark-report.md) · [Rust Security Hardening](docs/42-rust-security-hardening-report.md) · [v2.0.0-live-lab-rc.2 Audit Report](docs/43-v3-security-audit-and-live-ops-report.md) · [Security White Paper](docs/33-security-whitepaper.md)
- **Detection, ML & Operations:** [SOC Handbook](docs/29-soc-analyst-handbook.md) · [Detection Engineering Handbook](docs/30-detection-engineering-handbook.md) · [Fraud Model Cards](docs/31-fraud-model-cards.md) · [Flagship Scenarios A–G](docs/34-demonstration-guide.md)

---

## 11. Known Limitations, Governance & License

- **Limitations Summary:** Profile B enterprise containers (`OpenBao`, `Keycloak`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`) are unverified live locally (`BLOCKED`); Fraud ML is synthetic-only and shadow-gated; local Ed25519 audit anchors lack true S3 Object Lock WORM; and no third-party human pentest has been conducted. See [`docs/39-known-limitations.md`](docs/39-known-limitations.md).
- **Security Policy & Support:** Never report vulnerabilities via public GitHub issues—follow [`SECURITY.md`](SECURITY.md) and [`SUPPORT.md`](SUPPORT.md).
- **Contributing & Roadmap:** See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CHANGELOG.md`](CHANGELOG.md), and [`ROADMAP.md`](ROADMAP.md).
- **License & Author:** Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)). Maintained by [@anurags-007](https://github.com/anurags-007).
