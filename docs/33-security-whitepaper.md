# BANK-SHIELD XDR: Unified Cyber-Fraud Intelligence for Banking Security Operations

**Authoring Project:** BANK-SHIELD XDR Open-Source Laboratory (`v1.3.0-profile-a-lab`)  
**Tagline:** *Detect. Correlate. Investigate. Protect.*  
**License:** Apache License 2.0  
**Status Notice:** *Non-peer-reviewed technical laboratory white paper. No regulatory certification or production banking readiness is claimed.*

---

## Abstract

Financial cybercrime against digital payment systems rarely respects organizational boundaries between Security Operations Centers (SOCs) and Financial Fraud Management teams. Account takeovers, insider collusion, malicious API automation, and ransomware reconnaissance routinely converge directly onto real-time payment rails (`UPI`, `IMPS`, `NEFT`, `RTGS`, and corporate transfers). **BANK-SHIELD XDR** demonstrates a modular, self-hosted, open-source cyber-fraud laboratory uniting double-entry integer-paise banking integrity, an 84-rule ECS/OCSF-inspired SIEM/XDR engine, point-in-time SHAP Fraud ML, bounded NetworkX mule account graph analytics, 28 anti-double-counting cross-domain correlation rules (`CORR7-*`), dual-control TOTP SOAR orchestration, and AES-256-GCM digital forensics. Grounded strictly in synthetic Indian banking simulations and verifiable code telemetry, this paper details the platform architecture, mathematical and cryptographic invariants, empirical benchmarks, and explicit production transition boundaries.

---

## 1. Banking Cybersecurity Challenges & Silo Limitations

Modern retail and corporate banking operates across instant settlement channels. Traditional deployments split controls into two decoupled stacks:
1. **IT/Security SIEM & XDR:** Processes authentication failures, OS endpoint alerts, firewall drops, and API errors, but lacks knowledge of beneficiary cooling states, integer ledger balances, or Maker-Checker dual approvals.
2. **Payment Fraud Scoring:** Evaluates monetary velocity or amount anomalies, but ignores preceding impossible-travel authentications, unfamiliar devices, unauthorized IDOR probes, or Suricata network indicators.

Bridging these domains without sacrificing transaction ACID guarantees, explainability, or human accountability requires an integrated architecture where **deterministic financial controls remain authoritative** over probabilistic scoring.

---

## 2. Proposed Unified Architecture

BANK-SHIELD XDR organizes nine functional subsystems inside a modular Python 3.12 / FastAPI monolith paired with a React / TypeScript Wazuh-and-Splunk-inspired SOC interface:

1. **Authoritative Core Banking & Double-Entry Ledger:** Uses `BigInteger` minor units (paise), optimistic account `version` locking, idempotency keys, and backend-enforced Maker-Checker workflows (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`) verified to maintain zero reconciliation drift (`DELTA_PAISE = 0`).
2. **ECS/OCSF-Inspired SIEM (`v2.0`) & Safe YAML Detection:** Normalizes 18 source types while redacting secrets (`redact_sensitive_dict`), separating `occurred_at` from `ingestion_timestamp`, persisting malformed payloads into `DeadLetterEvent`, evaluating 84 YAML rules without `eval()`, and draining events with a deterministic `(coalesce(ingestion_timestamp, occurred_at), id)` keyset cursor.
3. **Point-in-Time Fraud ML & SHAP Attribution:** Extracts 32 strictly `< txn.created_at` features guarded by `FORBIDDEN_LEAKAGE_COLUMNS`, trains Logistic Regression, Random Forest, Platt-calibrated XGBoost, and Isolation Forest locally via `mlflow-skinny`, verifies SHA-256 model checksums before loading, and explains individual predictions using `shap.TreeExplainer`.
4. **Analytical Mule Account Graph Intelligence:** Projects relational transfers and shared devices into NetworkX (Profile A) or optional Neo4j CE (Profile B) without mutating balances, evaluates `MULE-001`–`015` with corporate/merchant context filters to curb legitimate hub false positives, enforces human review prior to customer entity merges, and caps Cytoscape renderings at `<= 80` nodes.
5. **Security Analytics (`ATO`, `UEBA`, `Insider`, `API`, `Network`, `Endpoint`, `TI`):** Combines 18 ATO indicators, 10 UEBA peer cohorts, privacy-minimized employee insider dual-control investigations, OWASP API Top 10 telemetry, DNS-pinned SSRF egress guards (`_PinnedPublicSyncBackend` with `trust_env=False`), and local STIX 2.1 threat feeds.
6. **Unified Cyber-Fraud Correlation (`CORR7-*`):** Normalizes signals across domains, blocks circular derived inputs, groups derived triggers by `root_event_id` via `EvidenceDependencyGroup` to stop risk score inflation, runs checkpointed event-time correlation across 28 rules, and assigns exact integer-paise financial exposure alongside human-readable evidence graphs.
7. **Human-Approved SOAR & Digital Forensics:** Manages incidents through a 17-state NIST CSF 2.0 lifecycle, executes cycle-checked DAG playbooks (`PB-001`–`015`), enforces immutable `params_sha256` and global monotonic single-use TOTP step-up approvals (`20261225_0012`), preserves SHA-256 / AES-256-GCM vault artifacts under legal holds, and renders multi-page PDF 1.4 / ZIP packages.
8. **Enterprise GRC, Zero Trust & Disaster Recovery:** Maps 16 frameworks / 110 controls across 5 independent assurance tracks (`NOT_CERTIFIED_LAB_ONLY`), signs Merkle audit checkpoints via AES-256-GCM wrapped **Ed25519** keys (`scripts/verify_checkpoint.py`), and validates encrypted backups through isolated 13-stage recovery drills.

---

## 3. Financial Integrity, Privacy & Threat Model

Modeled against STRIDE (`security/threat-model/STRIDE-threat-model.md`), critical system invariants include:
- **Spoofing & Replay Mitigation:** Argon2id passwords, 8-hour session TTL, immediate RBAC cache flush on account lock/unlock, global monotonic TOTP `(user_id, time_step)` lock, and OIDC algorithm allowlisting (`RS256`, `ES256`, `EdDSA`) with PKCE S256.
- **Privilege Escalation Prevention:** `auditor` mutation blocks, `simulated_customer` object-level isolation (`HTTP 403`), segregation between `super_admin` and `transactions:risk_review`, and Maker self-approval rejection.
- **Tampering & Repudiation:** Immutable `payload_hash` on submitted transactions, hash-chained `AuditLog` entries + Ed25519 signed checkpoints, canonical vault path verification, and `StrictSchema` (`extra="forbid"`).
- **Information Disclosure & Injection:** Recursive event field redaction, `_parse_restricted_hunt_query` allowlist (`HTTP 400` on unsafe syntax), and SSRF IP/DNS pinning.

---

## 4. Evaluation Methodology & Verified Results

Verification spans deterministic backend `pytest` suites (`61+` tests), frontend Vitest (`10/10`), real Chromium Playwright automation (`24` screenshots across `5` responsive viewports with `0` console/page/500 errors), 7 end-to-end flagship Scenarios (`A`–`G`, including 8-thread concurrent ledger contention), a `102,001`-event SIEM stress/interruption/late-event test (`0` skipped events), pure-ASGI HTTP load and soak suites (`0` unexpected errors, `DELTA_PAISE = 0`), static analysis (`Ruff`, `Bandit`), dependency SCA (`pip-audit`, `npm audit --omit=dev`), and clean-room fresh installation (`scripts/verify_clean_install.py`).

---

## 5. Limitations & Future Work

1. **Synthetic Data Boundary:** Simulated prevalence (`0.5%–2%`) and rule scenarios test engineering rigor, not live banking fraud accuracy or adversarial evasion under real payment volume.
2. **Infrastructure & Scanner Coverage on Windows Host:** Live containerized Profile B stacks (`PostgreSQL 16`, `Valkey`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`, `Keycloak`, `OpenBao`, `Shuffle`, `MISP`) and external CLIs (`OWASP ZAP`, `Semgrep`, `Gitleaks`, `Trivy`, `Grype`) remain `BLOCKED` or `FIXTURE_VERIFIED` until executed on an authorized Linux/Docker host.
3. **Trust Anchoring:** Local vault anchors carry `is_true_worm=False` and Ed25519 release manifest signing proves integrity under the shipped public key (`FIND-P11-003`), requiring external KMS/HSM/Sigstore PKI and cloud WORM storage for production readiness.
4. **Regulatory Posture:** Automated compliance evidence aids engineering readiness but never substitutes for formal organizational governance and accredited external audits.

---

## 6. Authoritative Documentation References
- System Architecture & 18 Diagrams: [`docs/02-system-architecture.md`](02-system-architecture.md), [`docs/16-architecture-diagrams.md`](16-architecture-diagrams.md)
- STRIDE Threat Model & Findings Register: [`security/threat-model/STRIDE-threat-model.md`](../security/threat-model/STRIDE-threat-model.md), [`security/findings-register.json`](../security/findings-register.json)
- Model Cards & Detection Engineering: [`docs/31-fraud-model-cards.md`](31-fraud-model-cards.md), [`docs/30-detection-engineering-handbook.md`](30-detection-engineering-handbook.md)
- Clean-Room & Security Assessments: [`docs/19-clean-installation-verification.md`](19-clean-installation-verification.md), [`docs/37-final-security-assessment.md`](37-final-security-assessment.md)
