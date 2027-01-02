<div class="bsx-hero" align="center">
  <img src="assets/logo/bank-shield-logo.svg" alt="BANK-SHIELD XDR Logo" width="440" />
  <p><strong>Polyglot Cybersecurity &amp; Banking Fraud Intelligence Platform</strong><br/>
  <em>Detect. Correlate. Investigate. Protect.</em></p>
  <p>
    <code>Latest Candidate: v2.1.0-live-lab-rc.1</code> ·
    <code>Prior RC: v2.0.0-live-lab-rc.2</code> ·
    <code>Stable Baseline: v1.3.1-profile-a-lab</code> ·
    <code>License: Apache-2.0</code>
  </p>
</div>

!!! warning "Laboratory & Research Scope Notice"
    **BANK-SHIELD XDR** is an open-source cybersecurity and fraud intelligence **laboratory platform**. It never connects to live payment switches (UPI/NPCI/SWIFT), core banking infrastructure, or real customer PII. This documentation website hosts **static documentation only** — never deploy or expose the operational SOC backend, databases, or live host telemetry dashboard publicly.

---

## Core Polyglot Architecture

BANK-SHIELD XDR unifies host telemetry, SIEM detection, double-entry financial ledger integrity, Fraud & Network Intrusion ML, Mule Account Graph Analytics, SOAR workflows, and Digital Forensics across four programming languages:

```mermaid
flowchart TB
    subgraph SRC["Live & Replay Telemetry Sources"]
        WIN["Windows Event Logs (Application, System, Defender, PowerShell - LIVE Verified; Security/Sysmon Probed)"]
        EXT["External Open Datasets (NSL-KDD, Loghub, OTRF, CISA KEV, Feodo)"]
    end

    subgraph GO["Go Telemetry Collector (services/go-telemetry)"]
        COL["Allowlisted WinLog & HTTP/Syslog Receiver"] --> SPOOL["Durable WAL Spool + Checkpoints + DLQ"]
    end

    subgraph PY["Python Control Plane (FastAPI, Python 3.12)"]
        MW["Pure ASGI Middleware (CSP, Same-Origin/CORS CSRF, 1 MiB Cap, Rate Limit)"]
        ING["Authenticated Ingestion + Mode Namespace Isolation (LIVE/SIMULATION/REPLAY/TEST)"]
        RUST["Rust Security Engine (bsx-py 2.1.0-rust, PyO3 0.29.3, ABI v2)"]
        DOM["Double-Entry Ledger (DELTA=0) · 100 SIEM + 28 CORR7 Rules · FIM + CVE/SBOM · Shadow ML · SOAR · Vault"]
        DB["Profile A: SQLite WAL (0001-0018) | CI: PostgreSQL 16 + Valkey 8"]
    end

    UI["React 18 + TypeScript SOC Dashboard (38 Views, Dark/Light Themes)"]

    WIN --> COL
    SPOOL -->|Bearer Auth| MW
    EXT -->|REPLAY Mode| ING
    MW --> ING
    ING <-->|GIL-Released Batch Eval / IOC / Syslog / Forensics| RUST
    ING --> DOM
    DOM --> DB
    DB --> UI
```

---

## Actual SOC Dashboard Screenshots (Sanitized Lab)

| Polyglot Command Center (`v2.0`) | Light Theme Parity |
| :---: | :---: |
| ![SOC Command Center Dark](assets/screenshots/01-command-center.png) | ![SOC Command Center Light](assets/screenshots/24-light-theme.png) |

| SIEM Operations Overview | Mule Account Network Graph |
| :---: | :---: |
| ![SIEM Overview](assets/screenshots/02-security-overview.png) | ![Mule Graph](assets/screenshots/12-mule-account-graph.png) |

---

## Quick-Start Installation (Windows Profile A — Zero Docker Required)

```powershell
git clone https://github.com/anurags-007/bank-shield-xdr.git
cd bank-shield-xdr
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\start.ps1        # Binds 127.0.0.1:8000 & 127.0.0.1:4173 only
powershell -ExecutionPolicy Bypass -File scripts\healthcheck.ps1  # Verifies Alembic 0017 & DELTA_PAISE = 0
```

---

## Verified Key Metrics (`v2.1.0-live-lab-rc.1` / `PR #29`)

- **Multi-Language Test & Verification:**
  - **100-Rule Rust Engine Scaling:** `10k` (`94,038.0` eps, `22.08x` vs Python with exact equivalence), `100k` (`99,033.4` eps), `1,000,000` events (`9,997.58 ms` = `100,024.2` eps, `384.29 MB` peak RSS on `15.43 GB` RAM host).
  - **Multi-Scanner Security Closure:** `0` Ruff/Bandit/Trivy/OSV-Scanner/`pip-audit`/`npm audit`/`cargo-audit`/`cargo-deny`/`gosec`/`govulncheck`/`staticcheck` issues, `0` real secrets in `Gitleaks`, plus `12/12` GitHub Actions PR #29 checks including `CodeQL` (`0` alerts), `Semgrep`, `OWASP ZAP Baseline`, `go test -race`, and `PostgreSQL 16` + `Valkey 8` integration.
- **Live Windows Collection (`LIVE` Mode, `3660.0s` Continuous 61-Min Soak):** Verified `Application`, `System`, `Defender/Operational`, and `PowerShell/Operational` probing (`Security` denied `EXIT=5` without elevation, `Sysmon` `EXIT=15007` not installed), Go collector & backend mid-soak restart recoveries (`backend` tree RSS `118.59–391.97 MB`, `collector` RSS `19.48–61.34 MB`), `713` ingested events, `10` `/auth/refresh` JWT rotations via `BSX_GO_FORWARD_TOKEN_FILE`, `0` fake events when `DISCONNECTED`, FIM approval SoD, `probe_errors_count = 0`, and `DELTA_PAISE = 0`.
- **External Dataset Benchmarks (`REPLAY` / Shadow Only):**
  - **UNSW-NB15 (`82,332` official test flows):** Validation-calibrated `xgboost_sigmoid_calibrated` (`1%` val FPR cap, `thr=0.89`) achieved `Precision 0.96809`, `Recall 0.90876`, `F1 0.93749`, `FPR 0.03670`, `PR-AUC 0.98929` (uncalibrated `10%` cutoff gave `0.27778` FPR); shadow only.
  - **ULB Credit Card Fraud (`OpenML 1597`, `56,962` sequential holdout rows):** `random_forest_sigmoid_calibrated` achieved `PR-AUC 0.81606`, `Precision 0.90476`, `Recall 0.76000`, `FPR 0.00011` (`TN=56881, FP=6, FN=18, TP=57`); `0.50%` val cap raised recall to `0.81333` (`Precision 0.64211`); shadow only.
  - **NSL-KDD, Loghub & OTRF:** `KDDTest+` `91.685%` recall (`random_forest_balanced`); `Loghub` `4,000` lines (`216,233.7` eps); `OTRF` `auditpol` `13,645` records across 100 rules (`48,572.5` eps, `105` hits).
