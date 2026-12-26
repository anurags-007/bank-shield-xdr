# BANK-SHIELD XDR — 15-Slide Technical Presentation (`v1.3.0-profile-a-lab`)

*(Marp / Markdown Presentation Format — Exportable via Marp CLI or browser HTML print)*

---

## Slide 1: BANK-SHIELD XDR
**AI-Powered Banking Cyber Defense & Fraud Intelligence Platform**  
*Detect. Correlate. Investigate. Protect.*

- **Release:** `v1.3.0-profile-a-lab` (Open-Source Apache-2.0 Laboratory)
- **Scope:** Strictly synthetic banking data (`UPI` / `IMPS` / `NEFT` / `RTGS` / `CORPORATE` / `ATM`)
- **Screenshot Reference:** [`01-login.png`](../../release/screenshots-v1.2/01-login.png)

---

## Slide 2: Banking Cybersecurity Challenges
- Modern banking fraud is **cyber-enabled**: phishing/ATO, malicious API automation, rogue endpoints, and insider Maker-Checker abuse directly precede unauthorized payouts.
- Siloed defense tools leave blind spots:
  - **SIEMs** lack ledger context, beneficiary cooling state, and transaction velocity baselines.
  - **Fraud engines** miss credential stuffing, impossible travel, or Suricata/Wazuh alerts.
  - **Response playbooks** risk accidental financial disruption without dual control.

---

## Slide 3: Problem Statement
How can a self-hosted, open-source engineering platform **correlate multi-domain security telemetry with financial ledger activity** in near real time—with zero paid APIs, strict financial correctness, explainable AI, and human-governed response?

---

## Slide 4: Proposed Solution — BANK-SHIELD XDR
A modular monolith with background workers integrating:
1. **Virtual Banking Simulator + Double-Entry Integer-Paise Ledger**
2. **84-Rule SIEM/XDR + Restricted Threat Hunting**
3. **Calibrated Fraud ML + SHAP XAI + NetworkX Mule Graph Intelligence**
4. **28-Rule Unified Cyber-Fraud Correlation (`CORR7-*`)**
5. **17-State Incident Management, Dual-Control TOTP SOAR & AES-256-GCM Forensics**
6. **16-Framework / 110-Control GRC, Zero Trust & Isolated DR**

---

## Slide 5: System Architecture
- Single authoritative relational ledger (`SQLite WAL` / `PostgreSQL` compatible)
- Pure ASGI security middleware -> ECS/OCSF-inspired normalizer -> Composite keyset SIEM drain -> Unified signals (`EvidenceDependencyGroup`) -> Correlation -> Unified Risk (`0–100`) -> Human-approved SOAR
- Diagram Reference: [`docs/16-architecture-diagrams.md`](../16-architecture-diagrams.md)

---

## Slide 6: Open-Source Technology Stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2 (`extra="forbid"`), SQLAlchemy 2.0, Alembic (`0001`–`0012`), Argon2id, PyOTP, `cryptography` (AES-256-GCM + Ed25519)
- **AI / Graph:** Scikit-learn, XGBoost, SHAP, NetworkX, Pandas, NumPy, local MLflow
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, TanStack Query, Cytoscape.js, Lucide Icons
- **Profile B Ready Blueprint:** PostgreSQL 16, Valkey 8, Wazuh, OpenSearch, Neo4j CE, Suricata, Zeek, Keycloak, Shuffle CE, Prometheus, Grafana

---

## Slide 7: SIEM & Restricted Threat Hunting
- **18 Supported Source Adapters:** Banking App, Auth, Suricata EVE, Zeek, Wazuh JSON, Auditd, Windows Event, Syslog
- **84 Safe YAML/JSON Rules:** Zero `eval()`, regex safety bounds, MITRE ATT&CK mapping
- **Composite Keyset Cursor:** `(coalesce(ingestion_timestamp, occurred_at), id)` prevents equal-timestamp skips and late-event drops
- **Threat Hunting:** Server-side `_parse_restricted_hunt_query` with bucketed histograms and HTTP `400` injection rejection
- **Screenshots:** [`02-security-overview.png`](../../release/screenshots-v1.2/02-security-overview.png), [`03-threat-hunting.png`](../../release/screenshots-v1.2/03-threat-hunting.png)

---

## Slide 8: Explainable AI Fraud Detection
- **32 Point-in-Time Features:** Zero future label or post-transaction leakage
- **15 Synthetic Fraud Scenarios:** Unseen 15% customer holdout cohort evaluation with Wilson 95% confidence intervals
- **Model Comparison:** Logistic Regression, Random Forest, Platt-calibrated XGBoost, Isolation Forest, Deterministic Fallback
- **Explainability:** Local SHAP value decomposition + human review gate (never mutates balances automatically)
- **Screenshots:** [`10-fraud-overview.png`](../../release/screenshots-v1.2/10-fraud-overview.png), [`11-fraud-investigation.png`](../../release/screenshots-v1.2/11-fraud-investigation.png)

---

## Slide 9: Mule Account Graph Intelligence & AML
- **Analytical Projection Only:** Reconciled to authoritative ledger with `0 paise` delta
- **15 Deterministic Rules (`MULE-001`–`015`)** with corporate/merchant hub context to suppress legitimate high-volume false positives
- **Bounded Visualization (`<= 80` nodes):** Cytoscape.js interactive exploration + NetworkX community detection
- **Entity Resolution Governance:** Never auto-merges unrelated customer identities by shared IP/device
- **Screenshot:** [`12-mule-account-graph.png`](../../release/screenshots-v1.2/12-mule-account-graph.png)

---

## Slide 10: Unified Cyber-Fraud Correlation
- **28 Cross-Domain Rules (`CORR7-*`)** spanning ATO + Fraud, Mule, Insider, API, Network, and Integrity
- **Anti-Double-Counting Provenance:** Derived alerts grouped by `root_event_id` via `EvidenceDependencyGroup`
- **Deterministic Precedence:** Existing Maker-Checker holds and ledger blocks override ML suggestions cleanly
- **Screenshot:** [`13-unified-investigation.png`](../../release/screenshots-v1.2/13-unified-investigation.png)

---

## Slide 11: Human-Approved SOAR & Digital Forensics
- **17-State NIST CSF 2.0 Incident Lifecycle** with SLA timers and closure task enforcement
- **15 Versioned YAML DAG Playbooks (`PB-001`–`015`):** Cycle validation, allowlisted actions, simulation-mode default
- **Dual Control + TOTP Step-Up:** Global monotonic `(user_id, time_step)` lock + immutable `params_sha256` binding
- **Digital Forensics Vault:** SHA-256 chain of custody, legal holds, AES-256-GCM encryption, multi-page PDF 1.4 / ZIP exports
- **Screenshots:** [`16-soar-playbooks.png`](../../release/screenshots-v1.2/16-soar-playbooks.png), [`18-digital-forensics.png`](../../release/screenshots-v1.2/18-digital-forensics.png)

---

## Slide 12: Security Architecture & Financial Integrity
- **12-Role Separation Matrix** (`super_admin` separated from `transactions:risk_review`; read-only `auditor`)
- **Zero Trust Runtime Enforcement:** 8h session TTL, high-risk entity step-up block, lock/unlock immediate cache flush
- **Audit Integrity:** SHA-256 hash chain + AES-256-GCM wrapped **Ed25519** checkpoints (`scripts/verify_checkpoint.py`)
- **Financial Invariants:** Integer paise (`BigInteger`), optimistic concurrency locks (`409` on contention), `DELTA_PAISE = 0`

---

## Slide 13: Automated Testing & Performance Verification
- **Automated Suites:** Backend `pytest` (`61+` tests incl. Scenarios A–G, Playwright Chrome E2E across 5 viewports) + Frontend Vitest (`10/10`)
- **Static & SCA Hygiene:** Ruff (`0` errors), Bandit (`0` issues), `pip check`, `pip-audit` (`0` CVEs), `npm audit --omit=dev` (`0` vulns)
- **Measured Performance:** Pure ASGI HTTP middleware + composite index/cursor optimizations verified in benchmark suites (`benchmarks/phase12-*.json`, `benchmarks/phase13-*.json`)

---

## Slide 14: Deployment Profiles & Honest Limitations
- **Profile A (`LIVE_LAB_VERIFIED`):** Runs completely locally on 16 GB RAM without Docker, GPUs, or paid APIs
- **Profile B (`BLOCKED` / `FIXTURE_VERIFIED` on Windows Host):** Docker Compose 7-profile stack authored (`docker-compose.enterprise-lab.yml`), pending Linux/Docker CI runner
- **Non-Certification Notice:** Not regulatory compliant out-of-the-box; requires independent audit, external HSM/PKI signing (`FIND-P11-003`), and true external WORM anchors before any non-lab use

---

## Slide 15: Future Roadmap
1. Execute live multi-node Profile B stack (`PostgreSQL 16`, `Valkey`, `Wazuh`, `OpenSearch`, `Neo4j CE`, `Keycloak`) on dedicated Linux CI host.
2. Connect Ed25519 release signing and audit anchors to external Sigstore / OpenBao KMS / immutable S3 Object Lock WORM storage.
3. Run 30m–60m Locust continuous soak + OWASP ZAP baseline scan against containerized staging environment.
