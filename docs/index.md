<div class="bsx-hero" align="center">
  <img src="assets/logo/bank-shield-logo.svg" alt="BANK-SHIELD XDR Logo" width="440" />
  <p><strong>Polyglot Cybersecurity &amp; Banking Fraud Intelligence Platform</strong><br/>
  <em>Detect. Correlate. Investigate. Protect.</em></p>
  <p>
    <code>Latest Candidate: v2.0.0-live-lab-rc.2</code> ·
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
        WIN["Windows Event Logs (Application, System - LIVE Verified; Security/Defender/PS Pending)"]
        EXT["External Open Datasets (NSL-KDD, Loghub, OTRF, CISA KEV, Feodo)"]
    end

    subgraph GO["Go Telemetry Collector (services/go-telemetry)"]
        COL["Allowlisted WinLog & HTTP/Syslog Receiver"] --> SPOOL["Durable WAL Spool + Checkpoints + DLQ"]
    end

    subgraph PY["Python Control Plane (FastAPI, Python 3.12)"]
        MW["Pure ASGI Middleware (CSP, 1 MiB Cap, 429 Rate Limit)"]
        ING["Authenticated Ingestion + Operating-Mode Isolation"]
        RUST["Rust Security Engine (bsx-py 2.1.0-rust, PyO3 0.29.3, ABI v2)"]
        DOM["Double-Entry Ledger (DELTA=0) · 84 SIEM + 28 CORR7 Rules · Shadow ML · SOAR · Vault"]
        DB["Profile A: SQLite WAL (0001-0013) | CI: PostgreSQL 16 + Valkey 8"]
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
powershell -ExecutionPolicy Bypass -File scripts\healthcheck.ps1  # Verifies Alembic 0013 & DELTA_PAISE = 0
```

---

## Verified Key Metrics (`v2.0.0-live-lab-rc.2`)

- **Multi-Language Test Suites:** `86/86` backend `pytest` (incl. Playwright Chrome E2E), `10/10` Vitest + `tsc` + Vite, `9/9` Rust tests + `clippy` + `cargo-deny` + `cargo-audit` (`0` vulns), Go `vet/test/staticcheck/gosec/govulncheck` + CI `go test -race` + Go `FuzzNormalizeAndRedact` (`72,958` execs, `0` crashes), and `7/7` flagship scenarios (`DELTA_PAISE = 0`).
- **Multi-Scanner Security Closure:** `0` open GitHub CodeQL alerts (`13/14` fixed in source + Alert #5 dismissed as verified false positive), `0` runtime `pip-audit` vulnerabilities (`pillow 13.0.0` `CVE-2026-137940` isolated outside runtime `.venv`), `Trivy 0.77.0` (`0` vulns & `0` Dockerfile misconfigs), `OSV-Scanner` (`0` lockfile issues), `Grype` (`0` vulns), `Gitleaks` (`0` real secrets), `343`-operation OpenAPI multi-role audit (`0` 5xx), plus GitHub Actions **Semgrep**, **OWASP ZAP Baseline**, **PostgreSQL 16 + Valkey 8**, and verified **GitHub Pages (`0` 404s)**.
- **Live Windows Collection (`LIVE` Mode):** Collected `["Application", "System"]` channels end-to-end via Go `wevtutil.exe` -> WAL spool -> FastAPI -> Rust -> SQLite (`846.83 ms` E2E, `17 -> 88` events across collector restart, `0` replay duplicates, `0` fake events when `DISCONNECTED`).
- **External Dataset Benchmarks (`REPLAY` Mode):**
  - **NSL-KDD (`KDDTrain+_20Percent` -> `KDDTest+`, `n=22,544`):** Precision `91.245%`, Recall `91.685%`, F1 `91.465%`, PR-AUC `96.864%`, FPR `11.626%`, FNR `8.315%` (shadow/recommendation mode).
  - **Loghub (`OpenSSH_2k` + `Linux_2k`, `4,000` lines):** `216,233.7` eps Rust SIEM evaluation, `1,747` real failed-auth detections (`BS-AUTH-001`).
  - **OTRF Security-Datasets (`empire_mimikatz_logonpasswords`):** `6,026` real records evaluated at `98,580.0` eps (`243` `BS-INS-001` matches).
  - **CISA KEV + Feodo Tracker IOCs:** `759,243.8` lines/sec Aho-Corasick matching.
