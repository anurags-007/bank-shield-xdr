# BANK-SHIELD XDR — Software Requirements Specification (SRS)

**Tagline:** Detect. Correlate. Investigate. Protect.  
**Version:** 0.1.0 (Phase 1 Foundation)  
**Date:** 2026-12-25  

> [!IMPORTANT]
> **Simulation & Compliance Notice:** BANK-SHIELD XDR is an open-source research, education, and SOC lab platform. It operates exclusively on **synthetic banking data** and isolated lab environments. It does **not** connect to real banking rails (NPCI, RBI, CBS, SWIFT) and does **not** carry RBI, PCI DSS, ISO/IEC 27001, or legal compliance certification.

---

## 1. Purpose & Scope

BANK-SHIELD XDR unifies cybersecurity telemetry (SIEM, XDR, API, network, endpoint) with financial fraud intelligence (double-entry banking simulation, ML fraud scoring, mule graph analytics, UEBA, maker-checker enforcement) into a single correlation, risk-scoring, and SOAR-assisted incident response platform tailored to simulated Indian banking channels.

### Supported Simulated Indian Banking Channels
- **UPI** (Unified Payments Interface — synthetic VPA formats only, e.g., `*.simupi`)
- **IMPS** (Immediate Payment Service)
- **NEFT** (National Electronic Funds Transfer)
- **RTGS** (Real-Time Gross Settlement)
- **Internet Banking & Mobile Banking**
- **ATM Transactions** (synthetic terminal events)
- **Corporate Banking & Maker-Checker Workflows**
- **Internal Banking Operations & Core Banking System (CBS) Simulation**

---

## 2. Functional Requirements (FR)

| ID | Module | Requirement Summary | Target Phase |
|---|---|---|---|
| FR-01 | Auth & RBAC | Local OIDC-compatible JWT + TOTP MFA + 12-role RBAC with separation of duties and session revocation | Phase 1 |
| FR-02 | Foundation DB | Normalized schema with Alembic migrations, UTC timestamps (`Asia/Kolkata` display), integer minor-unit (`paise`) / `NUMERIC(18,2)` balances | Phase 1 |
| FR-03 | Banking Simulator | Synthetic customers, KYC, savings/current accounts, double-entry ledger (`ledger_accounts`, `ledger_entries`), idempotent transfers | Phase 2 |
| FR-04 | Maker-Checker | Server- & DB-enforced state machine (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`), no self-approval, replay protection | Phase 2 |
| FR-05 | Synthetic Generator | Reproducible Faker + NumPy data & event generator (default 5k customers, 100k txns, 250k events; benchmark 100k customers, 1M+ txns) | Phase 2 |
| FR-06 | SIEM | Versioned event normalization schema, search, filtering, Sigma-compatible rules, MITRE ATT&CK mapping, Wazuh & OpenSearch connectors | Phase 3 |
| FR-07 | Fraud ML & XAI | Baseline Logistic Regression, Random Forest, XGBoost, Isolation Forest; time-split evaluation; SHAP explanations; model versioning/drift | Phase 4 |
| FR-08 | Mule Intelligence | Graph representation (NetworkX / Neo4j CE) for fan-in/fan-out, circular flows, shared devices, PageRank & community detection | Phase 5 |
| FR-09 | ATO, UEBA & Insider | Brute-force/spraying/impossible-travel ATO detection, behavioural baselines, peer-group employee anomaly monitoring with data minimization | Phase 6 |
| FR-10 | API, Net & EDR | OWASP API Top 10 telemetry & controls, Suricata/Zeek log ingestion, Wazuh endpoint inventory & simulated isolation | Phase 6 |
| FR-11 | Correlation & Risk | Time-window & entity/sequence correlation engine; 0–100 configurable weighted risk engine with deterministic control overrides | Phase 7 |
| FR-12 | Cases, SOAR & DFIR | Incident workflow, simulation-mode playbooks with mandatory human approval gates, SHA-256 hash-chained evidence vault | Phase 8 |
| FR-13 | Compliance & Ops | Control mappings (RBI, CERT-In, DPDP, ISO 27001, NIST CSF 2.0, PCI DSS, AML/KYC, SWIFT CSCF), Prometheus/OTel observability | Phase 9 |
| FR-14 | SOC Command Center | 20-view enterprise React + TypeScript dashboard backed strictly by real backend APIs and live SSE/WebSocket updates | Phases 1–10 |

---

## 3. Non-Functional Requirements (NFR)

1. **Zero Proprietary/Paid Dependencies:** 100% FOSS stack, runnable completely offline for core detection.
2. **Resource Target (Profile A):** Runs smoothly within **16 GB RAM** on Linux, macOS, or Windows development environments.
3. **Financial Integrity:** Double-entry accounting where every balance change corresponds to balanced debit/credit ledger entries; zero floating-point arithmetic for monetary values.
4. **Fail-Safe Security:** If ML/risk scoring is unavailable, high-risk/sensitive transactions enter `RISK_REVIEW` or `ON_HOLD` rather than failing open.
5. **Human-in-the-Loop:** Account freezes, financial holds, employee restrictions, and endpoint isolation default to simulation mode and require explicit authorized human approval.
6. **Latency & Accuracy Targets (Engineering Goals, Profile-Dependent):**
   - Risk scoring p95 latency < 500 ms under documented test load.
   - Critical alert generation < 5 s under normal lab load.
   - Synthetic benchmark fraud recall >= 90% and FPR < 5% (clearly labeled synthetic).
7. **Auditability & Tamper Evidence:** Comprehensive structured audit logs with hash chaining, correlation IDs, and PII/secret redaction in logs and telemetry.
8. **Security by Design:** OWASP ASVS / API Top 10 protections, non-root containers, SAST/SCA/secret scanning (`ruff`, `bandit`, `semgrep`, `gitleaks`, `syft`, `grype`).
