# BANK-SHIELD XDR v1.0 — Phase 10 Validation, Security Assessment & Deployment Guide

> **Scope & Compliance Statement:** BANK-SHIELD XDR is a self-hosted, open-source banking cyber-defense, fraud intelligence, SIEM/XDR, and SOAR research & simulation platform operating exclusively on synthetic data. It does **not** connect to real banking switches (NPCI/UPI/IMPS/NEFT/RTGS/SWIFT) and does **not** claim RBI, CERT-In, DPDP, PCI DSS, or ISO/IEC 27001 certification or production banking readiness.

---

## 1. Host Environment & Deployment Inventory

Measured on the local development host:
- **Operating System:** Windows 11 Home (`10.0.26300`), CPU-only execution (`16` physical cores / `22` logical processors)
- **Memory & Storage:** `15.43 GB` RAM, `312.17 GB` free disk
- **Available Tooling:** Python 3.12 (`.venv`), Node.js + npm, Google Chrome (`C:\Program Files\Google\Chrome\Application\chrome.exe`), Microsoft Edge
- **Unavailable on Local Host (Transparently Reported):** `docker`, `psql`, `semgrep`, `gitleaks`, `trivy`, `grype`, `playwright`, `locust` CLI binaries are **not** installed (`NOT_FOUND`). Consequently:
  - **Profile A (Lightweight Standalone Lab):** **LIVE_LAB_VERIFIED**
  - **Profile B (Docker Enterprise Lab: PostgreSQL 16, Valkey, Wazuh, OpenSearch, Neo4j CE, Shuffle, Keycloak, OpenBao, Grafana/OTel):** **CONFIGURED / NOT_LIVE_VERIFIED** (Compose manifests and `scripts/migrate_sqlite_to_postgres.py` delivered, pending execution on a Linux/Docker Engine host)
  - **Profile C (Multi-AZ HA Reference Architecture):** **REFERENCE_DESIGN_ONLY**

---

## 2. Phase 9 Remediation Gate Summary

All 10 items from the Phase 9 Remediation Gate (`20261225_0010`) were implemented and verified:

1. **Ed25519 Asymmetric Audit Checkpoints (`FIND-003`):**
   - `AuditCheckpoint` extended with `ed25519_signature_b64`, `signing_key_id`, `signing_algorithm="Ed25519"`, `signed_at`, and signed manifest payloads. Private keys are AES-256-GCM wrapped (`AUDIT_ED25519`) with key rotation (`POST /api/v1/audit/checkpoints/rotate-signing-key`), public key export (`GET /api/v1/audit/checkpoints/public-keys`), and standalone offline verification (`scripts/verify_checkpoint.py`).
   - Legacy HMAC-SHA256 checkpoints retain explicit HMAC labeling (`algorithm="HMAC-SHA256"`) and are never relabeled as asymmetric signatures.
2. **Evidence Anchoring Honesty:**
   - Local anchor files remain explicitly tagged `is_true_worm=False` and `external_worm_status="NOT_LIVE_VERIFIED"`. Missing or tampered anchor receipts fail verification explicitly.
3. **13-Stage Full Application DR Benchmark:**
   - Separated **DB-restore-only duration** from **complete 13-stage application RTO** (`run_full_application_recovery_drill`): backup preparation, consistent SQLite snapshot, AES-256-GCM encryption, SHA-256 verification, dual-control restore approval, isolated DB restoration, encrypted evidence decryption, key availability, FastAPI ASGI boot, auth store verification, double-entry ledger reconciliation (`delta_paise=0`), security module health checks, and `/api/v1/system/health` readiness.
   - Observed in `scripts/run_demo.py`: `full_dr_rto_seconds = 0.43s`, `ledger_delta_paise = 0`.
4. **Live Runtime Zero Trust Enforcement (`FIND-004`):**
   - Enforced directly inside `app/core/rbac.py` on protected endpoints:
     - 8-hour maximum session age (`HTTP 401`).
     - Read-only `auditor` denial on mutating HTTP verbs (`HTTP 403`).
     - Step-up MFA block when `SecurityEntityProfile.latest_risk_score >= 85.0` on unverified-MFA mutating requests (`HTTP 403`).
5. **OIDC JWKS Signature & PKCE Verification (`FIND-005`):**
   - `verify_oidc_id_token` enforces `ALLOWED_OIDC_ALGS = ("RS256", "ES256", "EdDSA")` (rejects `alg=none` and HS256 key confusion), JWKS `kid` lookup with key-rotation refresh, `iss`/`aud`/`exp`/`nbf`/`nonce`/`state` validation, and S256 PKCE code verification.
6. **Compliance 5-Track Status Separation (`FIND-006`):**
   - All 110 compliance controls maintain independent fields: `technical_status`, `lab_verification_status`, `org_assessment_status`, `audit_status`, and `formal_compliance_status` (`NOT_CLAIMED`). Automated evidence collectors cover technical controls only (`100` links generated during full lifecycle run) without fabricating organizational compliance.
7. **TOTP Step Replay Prevention & Log Sanitization (`FIND-001`, `FIND-002`):**
   - Fixed field lookup from legacy `totp_secret`/`totp_enabled` to `mfa_secret`/`mfa_enabled` in `soar_api.py` and `enterprise_api.py`, removed `totp_digest` from audit logs, and enforced atomic single-use step tracking via `totp_used_steps` unique constraint `(user_id, time_step, purpose)`.
8. **SSRF DNS Pinning & TLS Integrity:**
   - Verified IPv4 loopback, RFC 1918, IPv6 (`::1`), link-local metadata (`169.254.169.254`), `file://` schemes, userinfo `@` bypasses, and redirect/size bounds in `validate_external_url_safe` and `_PinnedPublicSyncBackend` (`trust_env=False`).
9. **Graph Shadow-Mode Restraint:**
   - Graph ML remains strictly in **experimental shadow mode** (`EXPERIMENTAL_SYNTHETIC_ONLY`) and never auto-restricts customer accounts.
10. **Cryptographic & SQLite Concurrency Hardening:**
    - Resolved `QueuePool` saturation discovered during 30/50-worker load testing by configuring SQLite `NullPool`, `timeout=30.0`, `PRAGMA busy_timeout=15000`, and `PRAGMA journal_mode=WAL` in `app/core/database.py`.

---

## 3. Empirical Validation & Benchmark Results

### 3.1 Security, Concurrency, and Functional Automated Suite
- **`test_phase10_security_rbac_crypto.py`:** Passed (`4 passed`) — Ed25519 signing/rotation/offline CLI verification/anchor tamper detection/legacy HMAC check; OIDC RS256 JWKS + PKCE + `alg=none` rejection; runtime Zero Trust 8h TTL + auditor read-only + entity risk >=85 block + atomic TOTP zero OTP log leakage; 12-role permission matrix & Enterprise Registry endpoints.
- **`test_phase10_concurrency_integrity.py`:** Passed (`2 passed`) — 5-thread concurrent double-entry debit race preserving balance non-negativity + duplicate reversal rejection (`ledger_delta_paise = 0`); 13-stage full DR recovery + 84-rule SIEM evaluation.
- **`scripts/run_demo.py` (Scenarios 1–8 End-to-End):** Exited `0` — Maker self-approval blocked (`HTTP 403`), checker approval succeeded (`HTTP 200`), SIEM batch ingest -> correlation -> graph sync -> incident -> SOAR TOTP containment -> AES-256-GCM forensics encryption -> Ed25519 checkpoint verified (`True`) -> compliance collection (`100` links) -> PDF executive report -> full 13-stage DR recovery (`0.43s`, `ledger_delta_paise=0`).

### 3.2 SIEM Detection Coverage (`benchmarks/phase10_validation_metrics.json`)
- **Total Enabled SIEM Rules Tested:** `84`
- **Positive Synthesized Rule Matches:** `84 / 84` (`100%`)
- **Negative Benign Baseline False Hits:** `0 / 84` (`0.0%`)

### 3.3 Multi-Prevalence Fraud ML Comparison (Profile `small`, Seed `20261231`)

| Prevalence | Recommended Default | Model | Precision | Recall | F1 | PR-AUC | Brier Score | Inference p95 (ms) |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `0.1%` | `xgboost` | Logistic Regression | 0.8000 | 1.0000 | 0.8889 | 0.9500 | 0.00089 | 10.16 |
| `0.1%` | `xgboost` | Random Forest | 0.5714 | 1.0000 | 0.7273 | 1.0000 | 0.00104 | 212.44 |
| `0.1%` | `xgboost` | XGBoost (Calibrated) | 0.6667 | 1.0000 | 0.8000 | 1.0000 | 0.00029 | 3.02 |
| `0.5%` | `logistic_regression` | Logistic Regression | 1.0000 | 0.7143 | 0.8333 | 0.9683 | 0.00196 | 9.82 |
| `0.5%` | `logistic_regression` | XGBoost (Calibrated) | 0.7500 | 0.8571 | 0.8000 | 0.9478 | 0.00188 | 4.31 |
| `1.0%` | `logistic_regression` | Logistic Regression | 0.7500 | 0.7500 | 0.7500 | 0.9245 | 0.00277 | 12.83 |
| `1.0%` | `logistic_regression` | XGBoost (Calibrated) | 0.9091 | 0.8333 | 0.8696 | 0.9099 | 0.00316 | 3.47 |
| `2.0%` | `xgboost` | Logistic Regression | 0.7037 | 1.0000 | 0.8261 | 0.9693 | 0.00255 | 9.24 |
| `2.0%` | `xgboost` | Random Forest | 0.9444 | 0.8947 | 0.9189 | 0.9754 | 0.00162 | 205.83 |
| `2.0%` | `xgboost` | XGBoost (Calibrated) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.00015 | 5.59 |

### 3.4 Unseen-Community Graph Shadow Evaluation (`EXPERIMENTAL_SYNTHETIC_ONLY`)
- **Seed `20261230` (`1,500` accounts, `316` holdout accounts, `35` holdout mules):**
  - Contextual `deterministic_graph_rules`: Precision `0.1481 -> 0.5500`, Recall `0.9429`, F1 `0.6947`, FPR `0.6548 -> 0.0961`, Legitimate Hub FPR `0.8833 -> 0.0333`, Stealth Mule Recall `0.7143`.
  - Experimental `combined_txn_graph_xgboost`: Precision `1.0000`, Recall `0.9714`, Stealth Mule Recall `0.8571` (retained strictly in shadow mode).
- **Seed `20261231` (`1,500` accounts, `268` holdout accounts, `28` holdout mules):**
  - Contextual `deterministic_graph_rules`: Precision `0.1436 -> 0.5400`, Recall `0.9643`, F1 `0.6923`, FPR `0.6458 -> 0.0958`, Legitimate Hub FPR `0.8636 -> 0.0227`, Stealth Mule Recall `0.6667`.
  - Experimental `combined_txn_graph_xgboost`: Precision `1.0000`, Recall `0.9643`, Stealth Mule Recall `0.6667`.

### 3.5 HTTP API Concurrent Load Tiers & DoS Rate-Limit Check (`benchmarks/phase10_validation_metrics.json`)
Executed in-process via `httpx.ASGITransport` with SQLite `NullPool` + WAL pragma across distinct simulated client IPs (`1,475` load requests total, `0` errors) plus a single-IP DoS burst check:

| Load Tier | Concurrency | Requests | Errors | HTTP 429 Blocked | Error Rate | Throughput (RPS) | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Smoke (distinct IP) | 5 | 50 | 0 | 0 | 0.00% | 16.05 | 285.98 | 678.51 | 742.43 |
| Normal Lab (distinct IP) | 15 | 225 | 0 | 0 | 0.00% | 12.76 | 1086.09 | 2559.41 | 2945.68 |
| Elevated Lab (distinct IP) | 30 | 450 | 0 | 0 | 0.00% | 12.46 | 2505.35 | 4826.30 | 6264.35 |
| Stress Lab (distinct IP) | 50 | 750 | 0 | 0 | 0.00% | 12.67 | 4442.79 | 7875.45 | 10205.60 |
| DoS Single-IP Burst | 15 | 225 | 105 | 105 | 46.67% | 6.32 | 11.31 | 29092.44 | 30040.24 |

*Bottleneck Diagnosis:* Under single-process SQLite `NullPool` on Windows, throughput plateaus around ~12.5–16 RPS for authenticated Zero Trust + RBAC + Compliance DB reads due to per-request connection setup and SQLite file locking. Multi-worker **Profile B (PostgreSQL 16 + Valkey)** deployment removes this serialization limit.

### 3.6 30-Second Resource Soak & Failure Injection (`benchmarks/phase10_soak_and_failures.json`)
- **30-Second Soak Loop:** `10,652` requests processed in `30.0s`, `0` non-rate-limit errors.
- **Process Memory Stability (Working Set):** Start `376.36 MB`, Peak `377.66 MB`, End `377.66 MB` (**`+1.30 MB`** net growth).
- **Failure Injections (`4/4` Passed):**
  - Corrupted backup archive rejected cleanly (`"Ciphertext tampered."`).
  - SSRF egress blocked cleanly on `169.254.169.254`, `127.0.0.1`, `[::1]`, and `file:///etc/passwd` (`4/4`).
  - Missing ML artifact metadata rolled back cleanly without impacting balances.
  - Double-entry ledger parity after all fault injections: `delta_paise = 0`.

### 3.7 Live Chrome Browser E2E Verification
- Tested real React + Vite UI served against Uvicorn on Chrome:
  - Login flow (`soc.admin@bankshield.local`), Command Center KPIs & Integration Verification Registry (`18` components), CISO & Enterprise GRC (`16` frameworks / `110` controls), Zero Trust & Crypto (`4` active keys), Observability & DR (`3` SLO rows + `10` BCP functions), Banking Overview, SIEM Events, and Security Alerts.
  - Identified and remediated during browser testing: (1) SLO field mismatch causing duplicate React key warning in `ObservabilityDrView.tsx`, (2) `/favicon.ico` 404 via inline SVG icon in `index.html`, and (3) collapsible mobile drawer in `SocLayout.tsx` verified at `501x844` width.
  - Post-fix re-verification confirmed **`0` console errors**, **`0` 404/500 responses**, and clean responsive drawer behavior.

---

## 4. Operations Runbook & PostgreSQL Migration

- **Local Profile A Scripts (`scripts/`):**
  - Windows PowerShell: `setup.ps1`, `start.ps1`, `stop.ps1`, `healthcheck.ps1`, `backup.ps1`, `run-demo.ps1`, `verify-release.ps1`
  - Linux/macOS Bash: `setup.sh`, `start.sh`, `stop.sh`, `healthcheck.sh`, `backup.sh`, `run-demo.sh`, `verify-release.sh`
- **Offline Ed25519 Checkpoint Verifier:**
  - `python scripts/verify_checkpoint.py --bundle <bundle.json>`
- **SQLite-to-PostgreSQL Migration (Profile B Transition):**
  - `python scripts/migrate_sqlite_to_postgres.py --sqlite-path backend/data/bankshield_xdr.db --postgres-url postgresql+psycopg://...` (supports `--dry-run`, topological FK ordering, and ledger parity verification).
- **Hardened Container Lab:**
  - `docker-compose.yml` (Profile A) and `docker-compose.enterprise-lab.yml` (Profile B optional overlays using `no-new-privileges`, `cap_drop: [ALL]`, non-root users, healthchecks, and memory caps).

---

## 5. Technical Highlights & Portfolio Summary

- **Architecture:** 32 cohesive cybersecurity & financial fraud modules across 10 incremental phases with `10` versioned Alembic migrations (`20261225_0001`..`20261225_0010`), `12`-role RBAC, and strict double-entry integer-paise financial invariants.
- **Security Controls Demonstrated:** Argon2id + atomic single-use TOTP replay lock, Ed25519 signed Merkle audit checkpoints, AES-256-GCM encrypted forensics/backups, OIDC RS256/ES256/EdDSA JWKS + PKCE, runtime Zero Trust risk/session enforcement, Maker-Checker separation of duties, and DNS-pinned SSRF egress defense.
- **AI & Graph Engineering:** Point-in-time 32-feature pipeline preventing future data leakage, SHAP explainability, PSI/KS drift tracking, 15 contextual mule detection rules, and shadow-mode graph ML evaluation across multiple fraud prevalences (`0.1%`–`2%`).
