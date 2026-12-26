# Changelog

## [0.9.0] - 2026-12-26 (Phase 9: Enterprise Security Hardening, GRC, Zero Trust, Vault Crypto & DR)
### Added
- **Phase 8 Remediation Gate:** Resolved `pytest_asyncio` loop scope warning in `pyproject.toml`; independently validated graph detection on unseen seed `20261229` (`precision: 0.5667`, `recall: 0.9714`, `stealth_mule_recall: 0.9091`, `legitimate_hub_fpr: 0.02`); executed complete 12-step DB-backed SOAR benchmark (25 workflows, `8.54 workflows/s`, machine p95 `132.35 ms`); upgraded PDF builder to multi-page `INR` wrapped rendering; implemented 90s TOTP replay protection; and enforced `trust_env=False` proxy isolation on pinned SSRF feeds.
- **Alembic Migration `20261225_0009`:** Added 50 enterprise tables (`app/models/enterprise_grc.py`) for compliance frameworks, 110 controls, risk register, policies, PAM JIT/break-glass, AES-256-GCM key versioning & vault encryption, signed Merkle checkpoints, DPDP privacy, config drift, SLOs, backups, isolated DR drills, third-party risks & CycloneDX SBOM.
- **Compliance, GRC, Zero Trust, Cryptography & Resilience (`app/enterprise/*`, `enterprise_api.py`, `resilience_api.py`):** 16 regulatory frameworks (RBI IT Gov 2023, CERT-In 2022, DPDP 2023, ISO 27001, NIST CSF 2.0/800-53, PCI DSS 4.0, OWASP, MITRE, SWIFT, PMLA), dual-control GRC workflows, deterministic Zero Trust gate, AES-256-GCM encryption & key rotation, HMAC-SHA256 Merkle checkpoints, sanitized Prometheus exposition, consistent encrypted SQLite backup & isolated DR drills with ledger parity verification (`delta == 0`), CycloneDX 1.5 SBOM, and Profile B infra templates (`docker-compose.enterprise-lab.yml`, `nginx/nginx.conf`, `observability/`, `.github/workflows/devsecops.yml`).
- **Lazy-Loaded Phase 9 UI (`features/enterprise/*`):** `EnterpriseOverviewGrcView`, `ZeroTrustCryptoPrivacyView`, and `ObservabilityDrView`.

## [0.8.0] - 2026-12-26 (Phase 8: SOAR, Incident Response, Dual Control & Digital Forensics)
### Added
- **Phase 7 Remediation Gate:** Contextual stealth mule graph detection improved (`20261226`: stealth recall `0.8571`; `20261227`: stealth recall `0.1250 -> 0.6250`, Hub FPR `0.0000`; `20261228`: `1.0000`); added DB-backed 10,000-event E2E benchmark (`6.209s`, `1,610.5 eps`) + persistent multi-domain scenario (`CUST-DEMO-MD01` -> `INV7-B9D2E03B`) + `_PinnedPublicSyncBackend` SSRF DNS rebinding prevention (`api_security.py`, `threat_intel_feeds.py`).
- **Alembic Migration `20261225_0008`:** Added 39 tables (`app/models/soar_forensics.py`) for incident lifecycle, tasks, SLAs, financial impact, RCA/PIR, DAG playbooks, durable job queues/leases/checkpoints, dual-control response approvals/verifications/compensations, forensic vault, custody chain, legal holds, reports & export bundles.
- **Incident Response Engine (`app/soar/incidents_engine.py`):** 17-state NIST CSF 2.0 governed lifecycle, SLA policies (`5m`/`15m`/`30m`/`2h`), deterministic control lock, mandatory closure task checks, integer-paise financial impact, RCA/PIR, and draft-only communications.
- **SOAR Playbook & Dual-Control Execution (`playbook_engine.py`, `response_policy.py`, `response_executor.py`):** `yaml.safe_load` DAG cycle/allowlist validator, 15 seeded banking playbooks (`PB-001`..`PB-015`), dry-run mode, crash-recoverable durable job queue, no-self-approval + TOTP MFA step-up + immutable `params_sha256` approval binding + post-action verification + reversible compensation + simulation-default Shuffle/Wazuh adapters.
- **Digital Forensics Vault & Reporting (`app/forensics/vault_engine.py`, `reports_and_export.py`):** Path-traversal-safe vault (`data/forensic_vault/`), SHA-256 integrity + legacy IOC hashes, safe static pattern inspection, canonical custody hash chain, legal hold enforcement, tamper detection blocking unsafe exports, pure-Python PDF 1.4 / JSON / CSV / HTML reports, and `.zip` evidence packages.
- **APIs, RBAC & Lazy UI (`incidents_api.py`, `soar_api.py`, `forensics_api.py`, `features/soar/*`):** 20 granular Phase 8 permissions and 4 lazy-loaded React workspaces (`IncidentsWorkspaceView`, `SoarPlaybooksView`, `ResponseApprovalsView`, `ForensicsReportsView`).

## [0.7.0] - 2026-12-26 (Phase 7: Unified Cyber-Fraud Correlation, Evidence Graphs & Enterprise Risk)
### Added
- **Phase 6 Remediation Gate:** Reduced graph false-positive rates via corporate/merchant hub context and topology sensitivity (`network_ml.py`), removed transitive `matplotlib`/`pillow` (`CVE-2026-137940` eliminated -> `0` `pip-audit` advisories), and hardened SSRF checks (`api_security.py`, `threat_intel_feeds.py`) against IPv4-mapped IPv6, DNS rebinding, userinfo `@`, unsafe redirects, and >2 MiB feeds.
- **Alembic Migration `20261225_0007`:** Added 29 Phase 7 tables (`app/models/correlation.py`) for unified signals, evidence dependency lineage, cross-domain links, dead-letter records, 28 `CORR7-*` rules & checkpoints, dual-control unified risk policies/assessments, consolidated investigations, exact integer-paise financial exposure, threat hunting, and correlation benchmarks.
- **Unified Signal Normalization & Anti-Double-Counting Lineage (`app/correlation/signals_and_lineage.py`):** Ingests Phase 2–6 outputs, blocks circular derived inputs (`FORBIDDEN_CIRCULAR_SOURCES`), groups derived alerts by `root_event_id`, and tracks confirmed vs suggested cross-domain links without auto-merging identities.
- **Event-Time Temporal Correlation (`app/correlation/correlation_engine.py`):** 28 cross-domain rules across 6 families (`ATO`, `MULE`, `INSIDER`, `API`, `NETWORK`, `INTEGRITY`), watermark tracking, bounded late-event reprocessing without duplicate cases, and fail-safe crash recovery checkpoints.
- **Unified Risk Scoring & Consolidated Investigations (`unified_risk_engine.py`, `investigations_engine.py`, `evaluation_engine.py`):** 0–100 configurable weights with separate confidence score/tier, deterministic Maker-Checker/ledger `BLOCK_BY_EXISTING_POLICY` precedence, dual-control policy activation, Phase 8 `soar_recommendations` hand-off contract, exact integer-paise transaction exposure, merge/split workflows, bounded Cytoscape evidence graphs, and multi-seed ablation benchmarking.
- **Lazy-Loaded Phase 7 UI & RBAC (`app/core/rbac.py`, `features/correlation/*`):** 13 granular Phase 7 permissions and 3 React workspaces (`UnifiedCorrelationView`, `InvestigationsHubView`, `ThreatHuntingPolicyView`).

## [0.6.0] - 2026-12-26 (Phase 6: Advanced Security Analytics, UEBA, ATO, Insider, API, Network & TI)
### Added
- Phase 5 Remediation Gate: eliminated `cycle_participation` label leakage and added noisy overlapping cohorts in `app/graph/network_ml.py`; added corporate/merchant hub context & multi-evidence corroboration in `app/graph/analytics.py` (legitimate hub FPR dropped `0.9130 -> 0.0652`); resolved all 8 frontend `npm audit` dev advisories (`vitest@4.1.12`, `jsdom@31.3.0`) and 50/51 Python `pip-audit` CVEs (`fastapi@0.168.5`, `PyJWT@2.15.1`, `python-multipart@0.0.37`).
- Alembic migration `20261225_0006` creating 29 security entity profile, unified risk, behavioural baseline/peer group, ATO, insider investigation, OWASP API inventory/telemetry/finding, Suricata/Zeek network flow, endpoint/CVE/KEV vulnerability, TI source/match, and analytics benchmark tables (`app/models/security_analytics.py`).
- Reproducible multi-domain synthetic telemetry generator (`app/security_analytics/synthetic_telemetry.py`), 18-indicator Account Takeover engine (`ato_engine.py`), privacy-minimized UEBA + 10 peer cohorts + Z-score/MAD/IQR/EWMA/Isolation Forest/LOF comparator (`ueba_engine.py`), and dual-control Insider Threat investigation workflow (`insider_engine.py`).
- OWASP API Security Top 10 (2023) inventory, redacted middleware telemetry (`app/core/middleware.py`), preventive SSRF validator (`api_security.py`), Suricata EVE / Zeek JSON / Windows / Linux / Wazuh / CVE-KEV-EPSS analytics (`network_endpoint.py`), STIX 2.1 + open TI adapters (`threat_intel_feeds.py`), and 42 new SIEM rules (`BS6-*`, 84 total) + 0–100 Unified Entity Risk Engine (`entity_risk_and_rules.py`).
- Lazy-loaded Phase 6 React workspaces (`App.tsx`, `features/analytics/*`), reducing initial JS bundle chunk from 778.00 kB to 230.78 kB.

## [0.5.0] - 2026-12-26 (Phase 5: Graph Mule Account Intelligence, AML & Financial Networks)
### Added
- Phase 4 Generalization & Security Remediation Gate: dedicated 15% unseen customer/account holdout + cold-start cohorts (`dataset_engine.py`), chronological 20% Platt sigmoid calibration for `XGBClassifier` (`model_lifecycle.py`), `models:admin` + `simulation_mode` guard on `simulate_model_failure` (`fraud_api.py`), and `npm audit --omit=dev` clean verification.
- Alembic migration `20261225_0005` adding 26 graph projection, checkpoint, snapshot, community, mule detection, entity resolution, graph risk policy, AML case workflow, simulated report, and performance telemetry tables (`app/models/graph.py`).
- Idempotent graph projection & reconciliation engine (`app/graph/ingestion.py`), non-auto-merging entity resolution (`SHARED_IDENTIFIER`, `SHARED_IP`, `SHARED_BENEFICIARY`, shared device context), and temporal point-in-time snapshots.
- CPU-bounded NetworkX analytics engine (`app/graph/analytics.py`) with 15 mule detection categories (`MULE-001`..`MULE-015`), Louvain communities, PageRank/betweenness/closeness, bounded cycles/paths (`max_depth <= 5`), shadow-mode Phase 4 integration (`risk_engine.py`), and fail-safe outage simulation (`graph:admin`).
- Optional Neo4j Community Edition adapter (`app/graph/neo4j_adapter.py`) with allowlisted Cypher identifiers & strict parameterization, experimental community-isolated Graph ML comparator (`app/graph/network_ml.py`), AML workflow & watermarked simulated SAR reports (`app/graph/aml_workflow.py`), `/api/v1/graph|mule|aml` APIs (`app/api/v1/graph_api.py`), and interactive Cytoscape.js React workspaces.

## [0.4.0] - 2026-12-26 (Phase 4: AI Fraud Detection, Risk Scoring & Explainable AI)
### Added
- Alembic migration `20261225_0004` introducing 19 Fraud ML, XAI, Hybrid Risk Policy, Model Registry, Dataset Versioning, Drift Monitoring, and Analyst Feedback tables (`app/models/fraud.py`).
- Point-in-time feature pipeline (`app/fraud/features.py`, `FEATURE_SCHEMA_VERSION = "1.0.0"`, 32 features) with strict `< cutoff` queries and `FORBIDDEN_LEAKAGE_COLUMNS` runtime assertions.
- Reproducible 15-scenario + 4 hard-legitimate-decoy synthetic fraud dataset generator (`app/fraud/dataset_engine.py`) with chronological 70/15/15 splitting and dataset SHA-256 fingerprinting.
- 5-model training & comparison suite (`app/fraud/model_lifecycle.py`: Logistic Regression, Random Forest, XGBoost, Isolation Forest, Deterministic Rule Baseline) with local `mlflow-skinny` tracking and canonical SHA-256 verified Joblib artifacts (`load_verified_artifact`).
- Real-time hybrid 0–100 risk engine (`app/fraud/risk_engine.py`, `FRD-001`..`FRD-008`, `DEFAULT_HYBRID_V1` versioned policy) replacing the Phase 2 DEV-ONLY risk review gate with payload-hash binding, stale score invalidation on modification, `ON_HOLD` critical risk containment, SIEM integration, and model-failure fail-safe handling.
- Local SHAP attribution engine (`app/fraud/explainability.py`), drift monitor (`app/fraud/drift.py` PSI/JS/KS), governed analyst feedback separation (`analyst_feedback`), REST APIs (`app/api/v1/fraud_api.py`), and React Fraud Intelligence, XAI & Fraud Review Queue, and ML Models & Drift dashboards.

## [0.3.0] - 2026-12-26 (Phase 3: SOC & SIEM Integration)
### Added
- Alembic migration `20261225_0003` extending `security_events` to ECS/OCSF-inspired v2.0 and adding 20 SIEM, rule versioning, alert, suppression, MITRE ATT&CK, threat indicator, and integration health tables.
- Event normalization engine (`app/siem/normalizer.py`) with 18 source types (including Wazuh, Suricata EVE, Zeek, Linux auditd, Windows Event Log), UTC normalization, recursive secret/PII redaction, log-injection sanitization, and SHA-256 dedup hashing.
- Safe YAML/JSON/Sigma-subset detection engine (`app/siem/rule_engine.py`) with 42 banking/auth/insider/API/network rules (`app/siem/rules_catalog.py`), rule versioning, dry-run testing, historical replay, critical-control disable protection, and multi-event SIEM correlation (`app/siem/correlation.py`).
- Persistent Alert Management (`app/siem/alerts_service.py`, `app/api/v1/alerts.py`), deduplication, suppression rules, MITRE ATT&CK v16.1 mapping (`app/siem/mitre_catalog.py`), local TI indicator matching (`app/siem/threat_intel.py`), optional Wazuh/OpenSearch adapters (`app/siem/adapters.py`), authenticated SSE stream (`/api/v1/siem/stream`), and CSV-injection-safe export.
- Frontend SOC Overview, SIEM Event Explorer, Alerts Investigation Workspace, Detection Rules & Replay, MITRE ATT&CK Coverage, and Sources & Integrations pages.

## [0.2.0] - 2026-12-25 (Phase 2: Banking Simulator, Ledger & Maker-Checker)
### Added
- Alembic migration `20261225_0002` adding `customers`, `customer_profiles`, `devices`, `employees`, `bank_accounts`, `ledger_accounts`, `beneficiaries`, `transactions`, `ledger_entries`, `transaction_approvals`, `transaction_holds`, and `security_events`.
- Double-entry integer-paise ledger engine (`app/ledger/service.py`) with balanced `DEBIT`/`CREDIT` journal batches, optimistic concurrency (`version`), PostgreSQL `FOR UPDATE` support, idempotency keys, compensating reversals, and automated reconciliation tamper alerts.
- Backend-enforced Maker-Checker state machine (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`) with self-approval blocking, dual-approval for >= INR 2,00,000, MFA step-up enforcement, approval replay protection, payload modification invalidation, and explicitly labeled DEV-ONLY Risk Review Gate.
- Structured banking security event emitter (`app/core/events.py`) and query/stats endpoints (`/api/v1/security-events`).
- Reproducible Faker + NumPy synthetic banking data generator (`app/banking/synthetic_generator.py` and `simulation/data-generator/generate_dataset.py`) with `micro`, `small`, and `standard` profiles and labelled cyber-fraud scenarios.
- Frontend views for Banking Overview, Customers/Accounts/Beneficiaries, Live Transactions & Investigation, Maker-Checker Queue, Ledger Explorer & Reconciliation, Security Event Monitor, and Synthetic Data Generator.

## [0.1.0] - 2026-12-25 (Phase 1: Foundation)
### Added
- Complete Phase 1 specifications: SRS, System Architecture, STRIDE Threat Model, Deployment Profiles, DB ER Diagram, `/api/v1` Contract, Repository Layout, Roadmap & Phase 1 Acceptance Criteria.
- Monorepo scaffolding, Docker Compose Profile A (`postgres`, `valkey`, `backend`, `frontend`), `.env.example`, `Makefile`, `.gitignore`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `THIRD_PARTY_LICENSES.md`.
- FastAPI modular backend with security headers, correlation IDs, structured JSON logging, Prometheus `/metrics`, and exception handling.
- SQLAlchemy 2.0 + Alembic migrations for Phase 1 IAM, sessions, login events, hash-chained `audit_logs`, `system_health`, and `notifications`.
- Argon2id password hashing, JWT access tokens, rotating refresh tokens with reuse detection, TOTP MFA, brute-force lockout, and 12-role RBAC.
- React 18 + TypeScript + Vite + Tailwind CSS SOC Command Center foundation with dark/light themes, Login + MFA flow, System Health, Users & Roles RBAC explorer, Audit Log & Hash-Chain Verification console, and navigation shell for all 20 SOC modules.
- Automated `pytest` suite and `vitest` frontend checks.
