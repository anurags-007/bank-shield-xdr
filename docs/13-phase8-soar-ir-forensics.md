# Phase 8: Security Orchestration, Automation & Response (SOAR), Incident Response, Digital Forensics & Evidence Management

> [!IMPORTANT]
> **Simulation & Laboratory Notice:** BANK-SHIELD XDR Phase 8 runs under Profile A (Windows 11 / Python 3.12 / SQLite) in **simulation-default mode**. All containment actions (transaction holds, session revocations, account restrictions, endpoint isolations) affect only synthetic database records and never interact with real banking infrastructure. Optional integrations (Shuffle CE, Wazuh Active Response, YARA/ClamAV, Velociraptor/osquery) use local fixtures or safe pattern stubs and remain unverified against live external servers.

---

## 1. Phase 7 Remediation Gate Outcomes

| Gate Item | Before (Phase 7) | After Phase 8 Gate | Verification Evidence |
|---|---|---|---|
| **Stealth Mule Detection (Seed `20261226`)** | Det Rec `0.9259`, Stealth Rec `0.7143`, Hub FPR `0.0652`, PR-AUC `0.8514` | Det Rec **`0.9630`**, Stealth Rec **`0.8571`**, Hub FPR **`0.0652`**, PR-AUC **`0.9219`**, Precision `0.5200` (`CM: tn=211, fp=24, fn=1, tp=26`) | `network_ml.py` (`neighbor_alert_avg`, `flow_symmetry`, `two_hop_pass_through`); Graph ML stays `EXPERIMENTAL_SYNTHETIC_ONLY` |
| **Stealth Mule Detection (Seed `20261227`)** | Det Rec `0.7419`, Stealth Rec `0.1250`, Hub FPR `0.0000`, PR-AUC `0.8155` | Det Rec **`0.9032`**, Stealth Rec **`0.6250`** (**5× improvement**), Hub FPR **`0.0000`** (`merchant=0.0`, `corp=0.0`), PR-AUC **`0.8643`**, Precision `0.5000` (`CM: tn=237, fp=28, fn=3, tp=28`) | Same as above |
| **Stealth Mule Detection (Seed `20261228`)** | — *(new independent topology)* | Det Rec **`1.0000`**, Stealth Rec **`1.0000`**, Hub FPR **`0.0577`**, PR-AUC **`0.9866`**, Precision `0.5507` (`CM: tn=242, fp=31, fn=0, tp=38`) | Same as above |
| **End-to-End DB Correlation Benchmark (`10,000` events)** | Standalone numpy ablation loop (`118.97 ms`) | Full DB-backed pipeline (`SecurityEvent` persist → `UnifiedSecuritySignal` lineage → `CorrelationMatch` → `CyberFraudInvestigation` → `soar_recommendations`): **`6.209 s` wall-clock (`5.156 s` CPU)**, **`1,610.5 events/s`**, peak tracemalloc **`30.74 MB`**, p50 **`3.64 ms`**, p95 **`30.26 ms`**, p99 **`34.11 ms`**, risk p95 **`37.0 ms`** | `run_e2e_db_correlation_benchmark` (`evaluation_engine.py`) |
| **Persistent Multi-Domain Demonstration** | `490` dev signals with `0` cross-domain overlaps | Reproducible pipeline ingestion (`seed_persistent_multidomain_demo` on `CUST-DEMO-MD01`) generated `10` correlation matches (`332.18 ms`), investigation `INV7-B9D2E03B` (`score=100.0`, `CRITICAL`), and `3` Phase 8 SOAR recommendations | Live SQLite `bankshield_xdr.db` |
| **SSRF DNS Rebinding Pinning** | `validate_external_url_safe` pre-check only | Added `_PinnedPublicSyncBackend` (`httpcore.SyncBackend`) pinning TCP connection IPs at `connect_tcp` + fail-closed `OSError` DNS checks; verified blocking `127.0.0.1`, `[::ffff:169.254.169.254]`, DNS failure & simulated rebinding | `api_security.py`, `threat_intel_feeds.py` |

---

## 2. Phase 8 Architecture & Components

```text
Unified Investigations / Alerts / Fraud / ATO / Mule / Insider / Endpoint / Network
                                       |
                                       v
       Incident Lifecycle Engine (NIST CSF 2.0: DE / RS / RC, SLA, Impact, RCA, PIR)
                                       |
                                       v
         Versioned DAG SOAR Playbook Engine (15 Playbooks PB-001..PB-015)
        (yaml.safe_load, Kahn DAG Check, Dry-Run Mode, Durable Job Queue & Leases)
                                       |
                                       v
           Allowlisted Response Policy & Dual-Control Approval Gate
        (No Self-Approval, TOTP MFA Step-Up, Immutable Params SHA-256, TTL)
                                       |
                                       v
    Simulated Action Executor, Verification & Compensation + Forensics Vault
     (Post-Action DB Check, SHA-256 Vault, Custody Hash Chain, Reports & ZIP)
```

- **Alembic Migration `20261225_0008`** adds 39 relational tables in `backend/app/models/soar_forensics.py`.
- **RBAC (`app/core/rbac.py`):** 20 granular Phase 8 permissions (`incidents:*`, `soar:*`, `response:*`, `forensics:*`, `report:*`) enforcing strict separation of duties between requestors (`response:request`) and approvers (`response:approve`), playbook authors (`soar:playbook_write`) and activators (`soar:playbook_activate`), and keeping `auditor` read-only.
- **Incident Lifecycle (`app/soar/incidents_engine.py`):** 17 states (`NEW`..`CLOSED`, `FALSE_POSITIVE`, `INCONCLUSIVE`, `ESCALATED`, `REOPENED`, `RESPONSE_FAILED`, `AWAITING_EXTERNAL_TEAM`), deterministic integrity lock preventing downgrading control incidents below `HIGH`, mandatory task completion check before closure, integer-paise Financial Impact calculation, RCA (`Five Whys`), PIR, and draft-only communications.
- **15 Banking Playbooks (`app/soar/playbook_engine.py`):** `PB-001` Account Takeover, `PB-002` Suspicious Transaction, `PB-003` Mule Account, `PB-004` Insider Threat, `PB-005` Maker-Checker Violation, `PB-006` Potential Ransomware, `PB-007` API Security, `PB-008` Suspicious Network, `PB-009` Endpoint Compromise, `PB-010` Potential Data Exposure, `PB-011` Privileged Account Compromise, `PB-012` Threat Intel Match, `PB-013` Ledger Integrity, `PB-014` Security Monitoring Failure, `PB-015` Unified Multi-Domain Incident.
- **Digital Forensics Vault & Reporting (`app/forensics/vault_engine.py`, `reports_and_export.py`):** Restricted storage under `backend/data/forensic_vault/` with path-traversal rejection, `5 MiB` cap, SHA-256 integrity + legacy MD5/SHA-1 IOC hashes, local static pattern scan (never executing files), tamper-evident `EvidenceCustodyRecord` chain, legal holds & retention barriers, verified `.zip` evidence export bundles (`manifest.json`, `incident-summary.pdf`, `timeline.csv`, `chain-of-custody.json`, `evidence/`, `evidence-hashes.sha256`, `verification-instructions.txt`), and PDF/JSON/CSV/HTML reporting.

---

## 3. Observed SOAR Benchmark (`SOARBM-3AE275A5`)

- **Scale:** `1,000` synthetic incidents, `5,000` playbook execution records, `10,000` evidence SHA-256 computations.
- **Wall-Clock / CPU:** **`1.84 s`** wall-clock, **`1.766 s`** CPU time, **`14.28 MB`** peak tracemalloc memory.
- **Latencies & Throughput:** Incident creation p95 **`0.137 ms`**, execution queueing p95 **`0.194 ms`**, queue throughput **`4,105.4 exec/s`**, SHA-256 evidence throughput **`27,286.3 hashes/s`**.

---

## 4. Known Limitations & Pending Phase 9 Work

- **Local Storage Chain Scope:** Local DB custody chains (`EvidenceCustodyRecord`) and vault hashes establish application-level tamper-evidence only; an attacker with host root + DB superuser access could rewrite both. External WORM/object-lock anchoring is planned for **Phase 9**.
- **PostgreSQL & External Services:** Tested exclusively on Windows 11 + Python 3.12.10 + SQLite. PostgreSQL concurrent worker leases, Docker Compose, Shuffle CE live webhooks, Wazuh Active Response, ClamAV daemon, and compliance packs (RBI/CERT-In/DPDP/ISO 27001/PCI DSS) remain pending live execution.
