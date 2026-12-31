# BANK-SHIELD XDR — Known Limitations & Scope Boundaries (`v2.0.0-live-lab-rc.2`)

**Document ID:** `DOC-39`  
**Updated:** `2026-12-31` (`release/v2.0.0-live-lab-rc.2`)

---

## 1. Operational Telemetry & Windows Channel Boundaries
- **Verified Live Windows Channels (`Application`, `System`):** Verified end-to-end through `bsx-collector.exe` (`wevtutil.exe`) -> durable WAL spool (with startup WAL replay & atomic checkpointing) -> authenticated FastAPI ingestion -> Rust detection -> SQLite (`846.83 ms` E2E, `17 -> 88` events across collector restart, `0` replay duplicates, and `0` fake events when `DISCONNECTED`).
- **Pending Elevated Channels:** `Security`, `Microsoft-Windows-Windows Defender/Operational`, and `Microsoft-Windows-PowerShell/Operational` are allowlisted in `winlog_windows.go`, but live verification remains **pending** elevated Windows laboratory execution without altering audit policies.
- **Sustained Soak Duration:** Automated multi-phase Windows live collection + restart verification completed (`~30s` cycle, `45` events); a multi-hour (`>= 60` min) continuous burn-in run has not yet been executed in this session.

## 2. Dataset & Machine Learning Boundaries
- **Network Intrusion ML (`NSL-KDD`):** Validation-calibrated `random_forest_balanced` achieved `Recall=0.91685`, `Precision=0.91245`, `F1=0.91465`, `PR-AUC=0.96864`, `FPR=0.11626`, `FNR=0.08315` on `KDDTest+` (`n=22,544`). Because `KDDTest+` has now been inspected/evaluated, future model development must acquire an independent holdout (e.g., `CICIDS2017` / `UNSW-NB15`). Novel `R2L` attack recall remains `66.205%`, so Network Intrusion ML remains in **shadow/recommendation mode**.
- **Fraud ML & Graph ML:** Customer accounts, balances, transactions, and mule cohorts remain **synthetic** (`Faker` + `NumPy`); high synthetic PR-AUC reflects synthetic separability and does **not** establish real-world banking generalization. Both Fraud ML and Graph ML (`network_ml.py`) remain **shadow-gated (`NO_GO` for autonomous financial blocking)**.
- **OTRF Credential Telemetry:** `6,026` real records from `empire_mimikatz_logonpasswords` yielded `243` `BS-INS-001` rule matches; these represent per-event rule triggers requiring alert aggregation/correlation rather than `243` distinct confirmed incidents.

## 3. Infrastructure, Profile B Containers & Security Tool Boundaries
- **PostgreSQL 16 & Valkey 8 (`CONDITIONAL_GO`):** Verified on **GitHub Actions Ubuntu 24.04 CI** (`alembic upgrade head` `0001 -> 0013`, 8-thread concurrent ledger reads with `DELTA_PAISE = 0`, audit-chain integrity, and behavioral Valkey `INCR`/`EXPIRE`/`DEL`). Local persistent deployment on this Windows host remains **`BLOCKED`** due to absent Docker Engine / WSL2 / local `postgres` / `valkey`.
- **Enterprise Profile B Stack (`BLOCKED` locally):** `OpenBao`, `Keycloak`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`, `MISP`, and `Shuffle` remain **`FIXTURE_VERIFIED` / `BLOCKED`** on the Windows workstation.
- **Security Scanners & Runtime CVE Isolation:**
  - `CodeQL` reports **`0` open alerts** (`13/14` fixed in source; Alert #5 on `canonical_sha256` audit-chain metadata verified and dismissed as `false positive`).
  - `pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`, CVSS `5.7`, no patched PyPI release available) is not used in runtime code and has been removed from `.venv` into an offline reporting-only requirements file (`scripts/requirements-reporting.txt` / `.venv-reports/`), leaving runtime `pip-audit` at **`0` vulnerabilities**.
  - `Semgrep`, `OWASP ZAP Baseline`, and `go test -race` execute on **GitHub Actions Ubuntu 24.04 CI**. Passive OWASP ZAP Baseline (`[10049]` cache notice on non-storable API responses only) does **not** constitute an exhaustive active penetration test.
  - Native Windows `OWASP ZAP` and `cargo-fuzz`/`libFuzzer` remain unavailable natively on Windows (`Go` `FuzzNormalizeAndRedact` `72,958+` execs and `Rust` `proptest` ran natively on Windows).
  - **No Independent Human Pentest:** All source and DAST reviews were agent/automated; no independent third-party human penetration test has been performed.
  - **Python Warnings Clarification:** The `20` pytest warnings (`StarletteDeprecationWarning` on `httpx2`, `mlflow` Pydantic v1 validators, `uvicorn`/`websockets.legacy`, and `joblib` Windows physical-core query) originate inside third-party dependencies (`backend/app/` emits `0` deprecation warnings).

## 4. Cryptography, Key Custody, Storage & GitHub Repository Settings
- **Phase 17A / `BSX-013` Boundary:** Active `User.mfa_secret` is encrypted at rest (`AES-256-GCM`, Alembic `20261230_0013`), wrapped under Windows DPAPI / POSIX `0600` local KEK in Profile A. However, **legacy pre-migration backups/WAL pages/SSD blocks** may still contain historical plaintext secrets (`ACCEPTED_RESIDUAL_RISK`), and **Rust `zeroize` cannot clear Python heap copies or OS swap**.
- **Audit WORM Immutability (`FIND-003`):** Local Ed25519 audit anchors report `is_true_worm=False` until integrated with S3 Object Lock / hardware WORM.
- **GitHub Repository Settings:** `.github/dependabot.yml` is configured and automated CI runs on every PR/push; `gh api .../branches/main/protection` returns `404 Branch not protected` (and `rulesets` = `[]`), reflecting free/unconfigured public repository settings requiring repository-admin enablement if enforced branch protection is desired.
- **Non-Certification:** Technical controls remain strictly **`NOT_CERTIFIED_LAB_ONLY`** (`NO_GO` for banking production deployment and enterprise pilot).
