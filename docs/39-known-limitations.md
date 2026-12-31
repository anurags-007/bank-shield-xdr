# BANK-SHIELD XDR — Known Limitations & Scope Boundaries (`v2.1` Development Evolution)

**Document ID:** `DOC-39`  
**Updated:** `2026-12-31` (`feat/v2.1-enterprise-soc-evolution`, preserving `v1.3.1-profile-a-lab` & `v2.0.0-live-lab-rc.2`)

---

## 1. Operational Telemetry & Windows Channel Boundaries
- **Verified Live Windows Channels (`Application`, `System`, `Defender/Operational`, `PowerShell/Operational`):** Probed and collected cleanly without privilege escalation (`EXIT=0` via `wevtutil.exe`), alongside registered Go agent heartbeats (`ONLINE`/`STALE`/`OFFLINE`), `120` software packages inventory, FIM scans, and `0` fake events when `DISCONNECTED`.
- **Blocked / Absent Host Channels (`Security`, `Sysmon`):** Windows `Security` returns `EXIT=5` (access denied without elevated privilege), and `Microsoft-Windows-Sysmon/Operational` returns `EXIT=15007` (Sysmon not installed on this workstation). Neither audit policies nor privileged services were altered.
- **Sustained Live Soak Duration (`183.8s` vs `>= 60 min`):** Continuous `183.8s` LIVE Windows soak (`benchmarks/v2.1-scale-and-reliability.json`) verified mid-soak Go collector restart (`18.68–60.88 MB` RSS), mid-soak backend restart, `153` ingested events, `1` online agent across all 14 samples, `14` double-entry transfers, and `DELTA_PAISE = 0`. Note that Windows `.venv\Scripts\python.exe` wrapper PID reported `4.23–4.27 MB` launcher shim RSS (child Uvicorn worker RSS was not aggregated); an unattended `>= 60`-minute burn-in remains recommended prior to extended deployment.

## 2. Dataset & Machine Learning Boundaries
- **UNSW-NB15 Intrusion Detection (`benchmarks/phase7-real-datasets-eval.json`):** `xgboost` achieved `PR-AUC 0.98905`, `ROC-AUC 0.98527`, `Recall 0.98837`, `F1 0.89240` across `82,332` official test flows (`101,269` dedup training), with `0.27778` Normal FPR reflecting train/test distribution shift. Remains **`SHADOW_RECOMMENDATION_ONLY`**.
- **ULB Credit Card Fraud (`OpenML 1597`, `ODC-DbCL 1.0`):** `284,807` anonymized transactions evaluated sequentially (`time_column_present: false` because OpenML 1597 omits the `Time` field). On `56,962` holdout rows (`75` fraud): `random_forest` reached `PR-AUC 0.80817`, `Precision 0.87692`, `Recall 0.76000`, `FPR 0.00014` (`TN=56879, FP=8, FN=18, TP=57`); `xgboost` reached `PR-AUC 0.78689`. Remains **`SHADOW_RECOMMENDATION_ONLY`** (`NO_GO` for autonomous ledger blocking).
- **OTRF 100-Rule Evaluation & NSL-KDD Prior Note:** `otrf_auditpol_evasion` (`13,645` records) produced `105` matches (`BS-ADV-004`/`005`/`006`) at `48,572.5` eps, while `otrf_psh_httplistener` (`110` Sysmon/WFP records lacking PS 4104 `CommandLine`/`EncodedCommand`) yielded `0` matches. Synthetic banking simulation data remains strictly isolated from `LIVE` mode.

## 3. Infrastructure, Profile B Containers & Security Tool Boundaries
- **PostgreSQL 16 & Valkey 8 (`CI_VERIFIED` on Ubuntu 24.04; `BLOCKED` locally):** `alembic upgrade head` (`0001 -> 0016`), app-level concurrent banking/agent/FIM/vuln workflows, and Valkey 8 HTTP rate-limiting (`CorrelationAndSecurityMiddleware` with automatic fail-open local deque fallback) are wired in `.github/workflows/devsecops.yml`. Docker/WSL2/`postgres`/`valkey` remain unavailable locally on this Windows host.
- **Enterprise Profile B Stack (`OpenBao`, `Keycloak`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`, `MISP`, `Shuffle`):** Fixture/client blueprint adapters implemented (`OpenBao` listed honestly as `IMPLEMENTED_OPTIONAL` in `compliance_grc.py`), remaining **`BLOCKED`** live on the Docker-less Windows workstation.
- **Security Scanners & Runtime CVE Isolation:**
  - Locally executed & passing: `Ruff`, `Bandit -ll -ii` (`0` issues), `pip check`, `pip-audit` (`0` vulns), `npm audit --omit=dev` (`0` vulns), `Trivy 0.77.0` (`0` vulns & `0` Dockerfile misconfigs), `OSV-Scanner` (`0` lockfile issues), `cargo audit` (`117` crates, `0` vulns), `cargo deny check`, `cargo clippy`, `govulncheck` (`0` vulns), `gosec` (`0` issues), `staticcheck` (`0` issues), and `Gitleaks` (`0` real secrets; 6 test/doc dummy matches verified across 50 commits).
  - Linux CI / Optional Tools: `Semgrep`, `OWASP ZAP Baseline`, `CodeQL`, and `go test -race` run in GitHub Actions Ubuntu CI; passive ZAP and agent source/API reviews do **not** replace an independent third-party human penetration test.
  - Uninstalled/not executed locally: `schemathesis` CLI (`NOT_TESTED` for v2.1 routes; covered via `test_phase10_security_audit_matrix.py`), `cargo-fuzz`/`libFuzzer` (`proptest` + Go native fuzzing used instead).

## 4. Cryptography, Key Custody, Storage & Governance
- **Phase 17A / `BSX-013` Boundary:** Active `User.mfa_secret` is encrypted (`AES-256-GCM`, Alembic `20261230_0013`) via Windows DPAPI / POSIX `0600` local KEK (`OpenBao` optional). Legacy backups/WAL blocks created prior to migration retain historical exposure risk (`ACCEPTED_RESIDUAL_RISK`).
- **Audit WORM Immutability (`FIND-003`):** Local Ed25519 audit anchors report `is_true_worm=False` without external S3 Object Lock WORM.
- **Non-Certification:** Technical controls remain strictly **`NOT_CERTIFIED_LAB_ONLY`** (`NO_GO` for production banking deployment or regulatory sign-off).
