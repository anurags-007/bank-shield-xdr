# BANK-SHIELD XDR — Phase 9: Enterprise Security Hardening, GRC, Zero Trust, Cryptographic Assurance, Observability & DR

> [!WARNING]
> **Laboratory & Regulatory Disclaimer:** BANK-SHIELD XDR operates strictly on synthetic banking data in authorized local laboratory setups. Technical verification in this repository (`VERIFIED_IN_LAB`, automated `pytest`/`vitest`, encrypted SQLite DR drills) does **not** constitute RBI approval, PCI DSS validation, ISO/IEC 27001 certification, SOC 2 attestation, or legal compliance readiness.

---

## 1. Authoritative Regulatory & Standards Inventory

| Code | Framework / Obligation | Authority / Body | Official / Published Reference |
|---|---|---|---|
| `RBI_IT_GOV_2023` | RBI Master Direction on IT Governance, Risk, Controls and Assurance Practices (Issued Nov 7, 2023; Effective Apr 1, 2024) | Reserve Bank of India | `https://rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=12562` |
| `RBI_CYBER_SEC` | RBI Cyber Security Framework in Banks | Reserve Bank of India | `https://rbi.org.in` |
| `RBI_FRAUD_2024` | RBI Master Directions on Fraud Risk Management in Commercial Banks & AIFIs (July 2024) | Reserve Bank of India | `https://rbi.org.in/Scripts/BS_ViewMasterDirections.aspx` |
| `CERT_IN_2022` | CERT-In Cyber Security Directions No. 20(3)/2022-CERT-In (April 28, 2022 — 6h reporting, 180-day log retention) | CERT-In (MeitY) | `https://www.cert-in.org.in` |
| `DPDP_2023` | Digital Personal Data Protection Act, 2023 | MeitY, Government of India | `https://www.meity.gov.in/writereaddata/files/Digital%20Personal%20Data%20Protection%20Act%2C%202023.pdf` |
| `ISO_27001_2022` | ISO/IEC 27001:2022 & ISO/IEC 27002:2022 | ISO/IEC | Laboratory technical mapping |
| `NIST_CSF_2_0` | NIST Cybersecurity Framework 2.0 | NIST | `https://www.nist.gov/cyberframework` |
| `NIST_800_53_R5` | NIST SP 800-53 Rev. 5 | NIST | `https://csrc.nist.gov` |
| `PCI_DSS_4_0` | PCI DSS v4.0 / v4.0.1 Reference Controls | PCI SSC | Simulated payment scope |
| `OWASP_ASVS` | OWASP ASVS & API Security Top 10 (2023) | OWASP | `https://owasp.org` |
| `MITRE_ATT_CK` | MITRE ATT&CK v16.1 | MITRE | `https://attack.mitre.org` |
| `SWIFT_CSP` | SWIFT Customer Security Controls Framework Reference | SWIFT | Reference cross-border controls |
| `AML_PMLA` | PMLA / FIU-IND AML Recordkeeping Reference | FIU-IND | 5-year regulatory retention override over erasure |

---

## 2. Database Schema Expansion (Migration `20261225_0009`)

Adds 50 Phase 9 tables in `backend/app/models/enterprise_grc.py`:
- **Compliance & Regulatory:** `compliance_frameworks`, `compliance_requirements`, `compliance_controls` (110 non-duplicated controls across 22 domains), `control_mappings`, `control_assessments`, `control_evidence_links`, `compliance_exceptions`, `compliance_findings`, `regulatory_obligations`, `regulatory_report_drafts`.
- **Enterprise Risk & Policy GRC:** `enterprise_risks`, `risk_assessments`, `risk_treatments`, `risk_acceptances`, `security_policy_docs`, `security_policy_versions`, `policy_approvals`, `third_party_risks`.
- **Zero Trust & PAM:** `access_requests`, `access_reviews`, `privileged_access_grants`, `service_account_inventory`.
- **Cryptography & Evidence Integrity:** `secret_metadata`, `encryption_key_versions`, `evidence_encryption_metadata`, `audit_checkpoints`, `evidence_anchor_records`.
- **DPDP Privacy & Assurance:** `data_classification_rules`, `data_processing_inventory`, `privacy_assessments`, `privacy_subject_requests`, `retention_policy_versions`, `retention_execution_records`, `enterprise_assets`, `vulnerability_remediation_records`, `configuration_baselines`, `configuration_drift_findings`, `control_test_results`.
- **Observability, DR & DevSecOps:** `service_level_objectives`, `operational_alerts`, `backup_jobs`, `backup_artifacts`, `backup_verifications`, `restore_requests`, `restore_executions`, `recovery_plans`, `recovery_drills`, `business_impact_records`, `security_scan_runs`, `sbom_artifacts`.

---

## 3. Core Phase 9 Capabilities

1. **Deterministic Zero Trust & Separation of Duties:** Policy evaluation (`ALLOW`, `STEP_UP_REQUIRED`, `MANUAL_REVIEW_REQUIRED`, `DENY`) uses explicit RBAC, TOTP MFA verification, session age limits (<= 480m), device trust, and contextual entity risk without letting ML bypass deterministic security controls. Self-approval is blocked on compliance reviews, exception approvals, risk acceptances, policy activation, PAM JIT/break-glass approvals, and DR restores.
2. **Envelope Encryption, Key Rotation & Merkle Anchoring:** Vault evidence and SQLite backups use `AES-256-GCM` with 96-bit unique nonces and AAD binding (`evidence_id` or `backup_code`). Key rotation retains archived `key_id` versions so historical artifacts remain decryptable while new objects use the rotated key. `AuditCheckpoint` computes deterministic SHA-256 Merkle roots signed with `HMAC-SHA256`. Local filesystem anchors are explicitly labeled `is_true_worm=False`.
3. **DPDP Act 2023 Legal-Hold Governance:** Erasure requests deterministically check active `ForensicEvidence.legal_hold` and banking ledger records, rejecting premature deletion (`BLOCKED_LEGAL_HOLD` / `BLOCKED_REGULATORY_RETENTION`).
4. **Sanitized Prometheus Observability, Backups & Isolated DR:** `/api/v1/observability/prometheus` exports operational gauges/counters with zero PII or high-cardinality labels. Encrypted backups snapshot consistent SQLite state (`sqlite3.Connection.backup()`), and dual-control restores write strictly into isolated staging directories (`data/dr_restore_isolated/`) verifying double-entry parity (`debits == credits`).

---

## 4. Profile B & Profile C Reference Architectures

- **Profile B (Docker Reference Templates — Not Live Executed on Windows Host):**
  - `docker-compose.enterprise-lab.yml` defines segmented bridge networks (`edge_net`, `app_net`, `data_net`, `iam_net`, `obs_net`) for Nginx TLS, PostgreSQL 16, Valkey 8, Prometheus, Grafana (10-dashboard JSON bundle in `observability/grafana/`), OpenTelemetry Collector, Keycloak, and OpenBao.
  - `.github/workflows/devsecops.yml` defines CI SAST, `pip-audit`, `npm audit --omit=dev`, Pytest, Vitest, and build gates.
- **Profile C (Enterprise HA Reference Design — Designed Only, Not Deployed):**
  - Active-active stateless FastAPI pods behind mTLS/WAF ingress, synchronous PostgreSQL streaming replication + external immutable WORM S3/Object-Lock audit/vault archival, dedicated HSM/OpenBao KMS cluster, hardware FIDO2/WebAuthn PAM bastion, cross-region failover drills, and multi-site RPO/RTO validation.

---

## 5. Planned Phase 10 Roadmap (E2E Validation & Pen-Testing Prep)

- Full-stack Playwright browser tests, Locust sustained load & soak tests, OWASP ZAP DAST active scans against running container profiles, PostgreSQL live row-locking suite, and independent security assessment checklist.
