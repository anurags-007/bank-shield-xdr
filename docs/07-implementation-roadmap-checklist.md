# BANK-SHIELD XDR — Phased Implementation Checklist & Phase 1 Acceptance Criteria

## Phased Roadmap Checklist

- [x] **Phase 1: Foundation** *(Completed & Verified)*
  - [x] Requirements specification, system architecture, STRIDE threat model
  - [x] Technology & license inventory, deployment profiles, ER diagram, API contract
  - [x] Monorepo structure & Docker Profile A (`docker-compose.yml`) + `.env.example`
  - [x] Core FastAPI app, security headers, correlation IDs, structured logging
  - [x] SQLAlchemy models + Alembic initial migration (`users`, `roles`, `permissions`, `sessions`, `login_events`, `audit_logs`, `system_health`, `notifications`)
  - [x] Auth & 12-role RBAC + TOTP MFA + refresh token rotation + hash-chained audit verification
  - [x] React + TypeScript + Vite + Tailwind + TanStack Query foundation + Login/MFA + SOC Shell + System Health + Admin/RBAC + Audit Log Integrity UI
  - [x] Automated backend & frontend tests + security checks (`ruff`, `bandit`)

- [x] **Phase 2: Banking Simulator & Maker-Checker** *(Completed & Verified)*
  - [x] Customers, KYC, bank accounts, beneficiaries, devices
  - [x] Double-entry ledger (`ledger_accounts`, `ledger_entries`), atomic transfers (UPI/IMPS/NEFT/RTGS/Corporate/ATM/Internal)
  - [x] Server- & DB-enforced Maker-Checker state machine (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`) with DEV-ONLY Phase 2 Risk Review Gate
  - [x] Reproducible Faker + NumPy synthetic banking data generator (`micro`, `small`, `standard`)
  - [x] Structured banking security event generation (`security_events`) & SOC UI integration

- [x] **Phase 3: SOC & SIEM** *(Completed & Verified Locally)*
  - [x] Versioned normalized event schema (`v2.0`), multi-source ingestion + DLQ, safe YAML/Sigma-subset rule engine (42 rules)
  - [x] Deterministic multi-event correlation, deduplicated alert management, MITRE ATT&CK v16.1 mapping, Wazuh/OpenSearch adapters (fixtures/mock verified; live server integration pending Docker/Linux lab)

- [x] **Phase 4: Fraud Intelligence & XAI** *(Completed & Verified Locally)*
  - [x] Point-in-time 32-feature pipeline with zero future leakage (`FORBIDDEN_LEAKAGE_COLUMNS`), reproducible 15-scenario synthetic datasets (`micro`/`small`/`standard`), 5-model chronological evaluation (Logistic Regression, Random Forest, XGBoost, Isolation Forest, Deterministic Rule Baseline)
  - [x] Real-time hybrid scoring engine (`0–100`, `DEFAULT_HYBRID_V1`) replacing Phase 2 DEV-ONLY risk gate with payload-hash binding, SHAP local/global explanations, local MLflow + SHA-256 verified artifacts, PSI/JS/KS drift monitoring, governed analyst feedback, and React Fraud/XAI/Models UI

- [x] **Phase 5: Mule Account Intelligence** *(Completed & Verified Locally)*
  - [x] Phase 4 generalization & security remediation (`unseen_accounts` holdout cohort, Platt XGBoost calibration, restricted failure simulation)
  - [x] Idempotent NetworkX (Profile A) + optional parameterized Neo4j CE (Profile B) graph sync, entity resolution, 15 mule rules (`MULE-001`..`MULE-015`), Louvain/PageRank/bounded-path analytics, shadow-mode integration, experimental graph ML, AML workflow & Cytoscape.js UI

- [x] **Phase 6: Advanced Security Analytics** *(Completed & Verified Locally)*
  - [x] Phase 5 Graph false-positive & dependency security remediation gate (`npm audit` 0, contextual graph FPR reduction)
  - [x] Account takeover engine (18 indicators), UEBA baselines & 10 role-aware peer cohorts, privacy-minimized insider threat workflow with dual-control closure
  - [x] OWASP API Top 10 (2023) inventory + SSRF guard, Suricata/Zeek & Windows/Linux/Wazuh/CVE-KEV fixtures, STIX 2.1/open TI adapters, 42 additional SIEM rules (84 total), and lazy-loaded Phase 6 React UI

- [x] **Phase 7: Unified Cyber-Fraud Correlation & Risk Scoring** *(Completed & Verified Locally)*
  - [x] Phase 6 Remediation Gate (contextual graph FPR drop, Pillow `CVE-2026-137940` removal -> `0` `pip-audit` CVEs, hardened SSRF IPv4-mapped/DNS/redirect guards)
  - [x] Evidence lineage & anti-double-counting (`root_event_id` dependency groups, circular dead-lettering), 28 `CORR7-*` cross-domain event-time rules with watermarks & crash recovery
  - [x] 0–100 configurable unified risk + separate confidence + Maker-Checker/ledger hard overrides + dual-control policy governance, exact integer-paise financial exposure, Cytoscape evidence graphs, merge/split, threat hunting & Phase 8 SOAR hand-off contract

- [x] **Phase 8: Incident Response, SOAR & Digital Forensics** *(Completed & Verified Locally)*
  - [x] Phase 7 Remediation Gate (stealth mule recall `0.1250 -> 0.6250`, 10k DB E2E benchmark, persistent multi-domain demo, socket-level SSRF DNS pinning)
  - [x] 17-state NIST CSF 2.0 incident lifecycle, SLAs, mandatory closure tasks, exact financial impact, RCA & PIR, 15 DAG SOAR playbooks (`PB-001`..`PB-015`), durable crash-recoverable queue, dual-control + TOTP step-up approvals, verification & compensation
  - [x] SHA-256 forensics vault, hash-chained custody records, legal holds, tamper detection, PDF/JSON/CSV/HTML reports, verified ZIP evidence export & lazy React workspaces

- [x] **Phase 9: Enterprise Controls & Observability** *(Completed & Verified Locally)*
  - [x] Phase 8 Remediation Gate (warnings cleanup, unseen graph evaluation, 12-step DB-backed SOAR benchmark, multi-page PDF, TOTP replay defense, SSRF `trust_env=False`)
  - [x] Compliance & GRC engine (16 frameworks, 110 non-duplicated controls, automated evidence collection, 5×5 risk register, 16 security policies, human-reviewed RBI/CERT-In/DPDP drafts)
  - [x] Deterministic Zero Trust & PAM break-glass, AES-256-GCM vault encryption & key rotation, HMAC-SHA256 Merkle audit checkpoints, DPDP erasure legal-hold enforcement, sanitized Prometheus metrics, encrypted SQLite backups & isolated dual-control DR drills, CycloneDX 1.5 SBOM, and Profile B infra/CI templates (reference/not live executed)

- [x] **Phase 10: Final Validation, Hardening, Operations & v1.0 Profile A Lab Release** *(Profile A Verified Locally; Profile B/C Pending Containerized Linux Lab)*
  - [x] Phase 9 Remediation Gate (`20261225_0010`): Ed25519 asymmetric checkpoints & offline CLI (`scripts/verify_checkpoint.py`), honest anchor status, 13-stage full application DR benchmark, runtime Zero Trust enforcement, OIDC RS256/ES256/EdDSA JWKS + PKCE verifier, 5-track compliance status separation, and atomic `totp_used_steps` replay lock (`FIND-001`..`FIND-006`)
  - [x] Security, 5-thread concurrency, 84-rule SIEM, multi-prevalence ML (`0.1%`..`2%`), concurrent HTTP API load tiers, 30s soak + failure injection, and live Google Chrome browser E2E verification
  - [x] Cross-platform automation scripts (`setup`, `start`, `stop`, `healthcheck`, `backup`, `verify-release`, `run-demo`), SQLite-to-PostgreSQL migration script (`scripts/migrate_sqlite_to_postgres.py`), hardened `docker-compose.enterprise-lab.yml`, 18 Mermaid architecture diagrams (`docs/16-architecture-diagrams.md`), assessment docs, and signed release bundle (`release/`)
  - [ ] External Profile B / CLI tooling not installed on this Windows host (`Docker`, `PostgreSQL`, `Wazuh`, `OpenSearch`, `Neo4j`, `Shuffle`, `Semgrep`, `Gitleaks`, `Trivy`, `Grype`, `OWASP ZAP`, `Locust`) — tracked transparently in `release/acceptance-matrix.json` and the Integration Verification Registry

---

## Phase 1 Acceptance Criteria

1. Monorepo structure matches specification with `.env.example`, `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`, `THIRD_PARTY_LICENSES.md`, and `docker-compose.yml` (Profile A).
2. Alembic migrations run cleanly from scratch (`alembic upgrade head`) creating IAM, session, login event, hash-chained audit log, notification, and system health tables.
3. Seed script populates all 12 roles, granular permissions, and clearly marked synthetic demo users without hardcoded production secrets (reads configurable dev seed or generates safe random/env-configured credentials).
4. Auth API supports login (Argon2id), brute-force lockout, TOTP MFA enrollment & verification, short-lived JWT access tokens, rotating refresh tokens, logout/session revocation, and `/api/v1/auth/me`.
5. RBAC enforces separation of duties and least privilege on `/api/v1/users`, `/api/v1/roles`, and `/api/v1/system/audit-logs`.
6. Every critical auth/admin operation appends a hash-chained `audit_logs` entry; `/api/v1/system/audit-logs/verify` validates chain integrity and detects tampering.
7. React + TypeScript + Vite frontend builds cleanly, connects to live FastAPI backend, supports dark/light SOC theme, Login + MFA flow, live System Health view, RBAC Users/Roles explorer, and Audit Log & Integrity verification page (zero hardcoded dashboard metrics).
8. Backend `pytest` suite, `ruff`, `bandit`, frontend `vitest` / TypeScript typecheck & production build all pass cleanly after final edits.
