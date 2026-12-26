# BANK-SHIELD XDR v1.0 — Release Acceptance Matrix

**Release Assessment:** `v1.0.0-profile-a-lab` (**Profile A Standalone Laboratory Release Verified**; **Profile B/C Containerized Lab Pending Linux/Docker Host Execution** — equivalent to multi-profile `v1.0.0-rc.1`).

> **Compliance & Readiness Notice:** No regulatory certification (RBI, CERT-In, PCI DSS, ISO/IEC 27001) or production banking readiness is claimed. All banking, customer, ledger, and telemetry operations are synthetic.

| ID | Module | Phase | Scope | Honest Status | Verification Evidence |
| :--- | :--- | :---: | :--- | :--- | :--- |
| M01 | Auth (Argon2id + TOTP MFA + Replay Lock) | 1/10 | Profile A | `LIVE_LAB_VERIFIED` | `test_phase1` + `test_phase10_security_rbac_crypto` |
| M02 | 12-Role RBAC & BOLA Enforcement | 1/10 | Profile A | `LIVE_LAB_VERIFIED` | 12-role matrix test + Chrome E2E |
| M03 | Hash-Chained Audit Log | 1 | Profile A | `LIVE_LAB_VERIFIED` | Chain tamper detection tests |
| M04 | Virtual Banking Simulator (UPI/IMPS/NEFT/RTGS) | 2 | Profile A | `LIVE_LAB_VERIFIED` | Phase 2 regression suite + `run_demo.py` |
| M05 | Double-Entry Ledger (Integer Paise) | 2/10 | Profile A | `LIVE_LAB_VERIFIED` | 5-thread race test + reversal check (`delta=0`) |
| M06 | Maker-Checker Transaction Authorization | 2/10 | Profile A | `LIVE_LAB_VERIFIED` | Self-approval `403` + payload binding tests |
| M07 | Synthetic Banking Data Generator | 2/4 | Profile A | `LIVE_LAB_VERIFIED` | Seeded Faker + NumPy generator |
| M08 | SIEM Ingestion, Normalizer v2.0 & DLQ | 3 | Profile A | `LIVE_LAB_VERIFIED` | 18 sources + recursive secret redaction |
| M09 | SIEM Rule Engine (84 YAML/JSON/Sigma Rules) | 3/6/10 | Profile A | `LIVE_LAB_VERIFIED` | 84-rule positive/negative harness (`0` benign FP) |
| M10 | SIEM Correlation & MITRE ATT&CK v16.1 | 3 | Profile A | `LIVE_LAB_VERIFIED` | 6 correlation rules + alert dedup/suppression |
| M11 | Fraud Feature Pipeline (32 Point-in-Time) | 4 | Profile A | `LIVE_LAB_VERIFIED` | Zero future leakage (`FORBIDDEN_LEAKAGE_COLUMNS`) |
| M12 | Fraud ML Multi-Prevalence (`0.1%`–`2%`) | 4/10 | Profile A | `LIVE_LAB_VERIFIED` | `run_phase10_load_and_eval.py` |
| M13 | Hybrid Risk Engine & SHAP Explainability | 4 | Profile A | `LIVE_LAB_VERIFIED` | 0–100 score + SHA-256 verified Joblib artifacts |
| M14 | Financial Graph Projection (NetworkX) | 5 | Profile A | `LIVE_LAB_VERIFIED` | Zero reconciliation discrepancy vs ledger |
| M15 | Mule Detection (15 Rules) & Shadow Graph ML | 5/9/10 | Profile A | `LIVE_LAB_VERIFIED` | Low-prevalence unseen community evaluation |
| M16 | AML Cases & Simulated SAR Reports | 5 | Profile A | `LIVE_LAB_VERIFIED` | Cytoscape graph + watermarked reports |
| M17 | Account Takeover (18) & UEBA (10 Peer Groups) | 6 | Profile A | `LIVE_LAB_VERIFIED` | VPN/travel context + non-merging identity guard |
| M18 | Insider Threat Dual-Control Investigation | 6 | Profile A | `LIVE_LAB_VERIFIED` | Dual-review closure + privacy minimization |
| M19 | OWASP API Top 10 & DNS-Pinned SSRF Guard | 6–10 | Profile A | `LIVE_LAB_VERIFIED` | IPv4/IPv6/link-local/metadata/scheme tests |
| M20 | Open TI, Suricata/Zeek/Wazuh/CVE Adapters | 6 | Fixtures | `FIXTURE_VERIFIED` | Lab fixture replay verified; live feeds offline |
| M21 | Unified Correlation Engine (28 `CORR7-*` Rules) | 7 | Profile A | `LIVE_LAB_VERIFIED` | Anti-double-counting lineage + watermarks |
| M22 | Unified Risk Scoring & Consolidated Investigations | 7 | Profile A | `LIVE_LAB_VERIFIED` | Integer-paise exposure + SOAR hand-off |
| M23 | 17-State NIST CSF 2.0 Incident Lifecycle | 8 | Profile A | `LIVE_LAB_VERIFIED` | SLA + closure tasks + RCA/PIR |
| M24 | SOAR (15 Playbooks) & Dual-Control TOTP Executor | 8/10 | Profile A | `LIVE_LAB_VERIFIED` | `run_demo.py` Scenario 8 + atomic TOTP |
| M25 | Forensics Vault (AES-256-GCM) & PDF/ZIP Export | 8/9 | Profile A | `LIVE_LAB_VERIFIED` | Multi-page PDF + legal hold + custody chain |
| M26 | Enterprise GRC (16 Frameworks, 110 Controls) | 9/10 | Profile A | `LIVE_LAB_VERIFIED` | 5-track status honesty (`formal=NOT_CLAIMED`) |
| M27 | Ed25519 Audit Checkpoints & Offline Verifier | 10 | Profile A | `LIVE_LAB_VERIFIED` | Key rotation + offline CLI + anchor checks |
| M28 | Live Zero Trust Gate & OIDC JWKS Verifier | 10 | Profile A | `LIVE_LAB_VERIFIED` | 8h TTL + auditor block + RS256/PKCE verified |
| M29 | 13-Stage Complete DR Drill & Soak Resilience | 10 | Profile A | `LIVE_LAB_VERIFIED` | DB restore vs full RTO + 30s soak + fault checks |
| M30 | React SOC Command Center & Chrome E2E | 10 | Profile A | `LIVE_LAB_VERIFIED` | Live Chrome headless/interactive pass (`0` errors) |
| M31 | PostgreSQL 16, Valkey & Docker Compose | 10 | Profile B | `NOT_LIVE_VERIFIED` | Templates & migration script ready; Docker absent |
| M32 | Wazuh/OpenSearch/Neo4j/Shuffle/Keycloak/OTel | 10 | Profile B/C | `NOT_CONFIGURED` | Config overlays delivered; external stack offline |
