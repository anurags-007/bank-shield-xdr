# BANK-SHIELD XDR — Flagship Demonstration Guide (Scenarios A–G)

**Document ID:** `DOC-34`  
**Automated Execution Script:** [`scripts/run_flagship_scenarios.py`](../scripts/run_flagship_scenarios.py)  
**Observed Machine-Readable Results:** [`benchmarks/phase13-scenarios-results.json`](../benchmarks/phase13-scenarios-results.json)

---

## Running All 7 Flagship Scenarios End-to-End

```powershell
.\.venv\Scripts\python.exe scripts\run_flagship_scenarios.py
```

All 7 scenarios execute live HTTP requests against FastAPI (`TestClient`), SQLite WAL, double-entry ledger, ML fraud scorer, NetworkX graph, correlation engine, SOAR approvals (with TOTP step-up), AES-256-GCM vault, and Ed25519 checkpoint verifier—reporting `PASSED` across Scenarios A–G with **`ledger_delta_paise = 0`**.

---

## Scenario A — Account Takeover & Banking Fraud
- **Objective:** Correlate anomalous login + unfamiliar device + new beneficiary addition + high-value IMPS transfer into a unified cyber-fraud incident and execute a human-approved TOTP hold.
- **Prerequisites:** Seeded RBAC/users, active ML suite, victim savings account (`2,000,000` paise).
- **Executed Steps:** `POST /api/v1/beneficiaries` (`201`) -> `POST /api/v1/security-events/ingest/batch` (`AUTH_LOGIN_SUCCESS`, `unfamiliar_device=true`, `impossible_travel=true`) -> `POST /api/v1/transactions` (`1,500,000` paise IMPS) -> `POST /api/v1/fraud/predict` (`200`) -> `POST /api/v1/correlation/jobs` (`200`) -> `POST /api/v1/incidents` -> `POST /api/v1/response/requests` (`HOLD_SYNTHETIC_TXN`) -> `POST .../approve` (TOTP) -> `POST .../execute`.
- **Actual Outcome Observed:** `status: PASSED`, `fraud_risk_level: MEDIUM`, `composite_score: 45`, `soar_hold_verified: true`.
- **Detection Rules:** `BS-AUTH-005`, `ATO-001`..`ATO-018`, `CORR7-ATO-001`.
- **Response Controls & Limitations:** Simulated hold requires dual control + monotonic TOTP; does not integrate with live core-banking switches.

---

## Scenario B — Mule Account Network vs Legitimate Merchant Hub
- **Objective:** Trace multi-hop pass-through fund flows (`a_vic -> a_mule1 -> a_mule2`) while separating a legitimate `CORPORATE` merchant hub (`a_merch`) to prevent false-positive AML escalations.
- **Executed Steps:** Multi-hop transactions submitted by Maker (`200`), approved by Checker (`200`), cleared by Fraud Analyst (`transactions:risk_review`, `CLEAR_AND_EXECUTE`) -> `POST /api/v1/graph/sync` (`full_rebuild=true`) -> `POST /api/v1/graph/analytics/run` -> `POST /api/v1/aml/cases`.
- **Actual Outcome Observed:** `status: PASSED`, AML case `AML-2026-CCCE44` created with explicit merchant alternative explanation (`merchant_hub_account_type: CORPORATE`).
- **Detection Rules:** `MULE-001`..`MULE-015` (Graph ML remains shadow-mode).

---

## Scenario C — Insider Threat & Maker-Checker Abuse
- **Objective:** Detect privileged employee abnormal telemetry + maker self-approval policy violation, open an insider case, and enforce independent supervisory review.
- **Executed Steps:** Ingest `MAKER_SELF_APPROVAL_ATTEMPT` (`employee_id`) -> `POST /api/v1/security-analytics/insider/evaluate` -> `POST /api/v1/security-analytics/insider/cases` -> `POST .../review` (`CONFIRMED_SYNTHETIC_INCIDENT` by `soc.manager@bankshield.local`).
- **Actual Outcome Observed:** `status: PASSED`, insider case `INSC-235BD7B7`, `review_status: CLOSED`.
- **Detection Rules:** `BS-INS-001`..`008`, `INS-10` (privacy-minimized without keystroke logging).

---

## Scenario D — Potential Ransomware Activity (Harmless Synthetic Telemetry)
- **Objective:** Correlate benign synthetic endpoint file-burst telemetry (`sim_encrypter_test.bin`) + Suricata C2 alert into an incident, preserve encrypted forensic evidence, and export a PDF report.
- **Executed Steps:** `POST /api/v1/security-analytics/endpoint/ingest` -> `POST /api/v1/security-analytics/network/ingest` -> `POST /api/v1/incidents` -> `POST /api/v1/forensics/evidence` -> `POST /api/v1/crypto/evidence/{id}/encrypt` -> `POST /api/v1/reports/generate` (`PDF`).
- **Actual Outcome Observed:** `status: PASSED`, `evidence_encrypted_aes256_gcm: true`, `pdf_report_status: 201`. Zero actual malware executed.

---

## Scenario E — API Security Incident (Unauthorized Access Probe)
- **Objective:** Verify backend BOLA/IDOR enforcement rejects unauthorized customer object access (`HTTP 403`) and records API security analytics telemetry.
- **Executed Steps:** `customer.demo@bankshield.local` calls `GET /api/v1/accounts/{victim_account_id}` -> `POST /api/v1/security-analytics/api-security/analyze`.
- **Actual Outcome Observed:** `status: PASSED`, `unauthorized_object_access_http: 403`.

---

## Scenario F — Financial Integrity Protection
- **Objective:** Verify idempotency deduplication, NSF handling, Maker-Checker separation (`super_admin` and `maker` blocked from `transactions:risk_review` / self-approval), and 8-thread concurrent ledger race safety.
- **Executed Steps:** Replay `idempotency_key="scen-a-txn-01"`, submit oversized NSF transfer, execute 8 concurrent transfer approval threads (`ThreadPoolExecutor(max_workers=8)`), run `reconcile_ledger`.
- **Actual Outcome Observed:** `status: PASSED`, optimistic concurrency resolved cleanly across 8 threads (`5 x 200 OK`, `3 x 409 Conflict`), **`ledger_balanced: true`**, **`ledger_delta_paise: 0`**.

---

## Scenario G — Disaster Recovery & Asymmetric Audit Verification
- **Objective:** Create an Ed25519 signed audit Merkle checkpoint, verify its signature cryptographically, execute the 13-stage isolated backup + restore recovery drill, and confirm zero ledger drift.
- **Executed Steps:** `POST /api/v1/audit/checkpoints` -> `GET /api/v1/audit/checkpoints/{id}/verify` -> `POST /api/v1/disaster-recovery/drills/full-recovery`.
- **Actual Outcome Observed:** `status: PASSED`, `ed25519_verified: true`, `dr_passed: true`, **`complete_rto_seconds: 0.379`**, **`ledger_delta_paise: 0`**.
