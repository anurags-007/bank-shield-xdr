# BANK-SHIELD XDR — Project Overview (`v1.3.1-profile-a-lab`)

**Document ID:** `DOC-27`  
**Tagline:** *Detect. Correlate. Investigate. Protect.*  
**Subtitle:** *AI-Powered Banking Cyber Defense & Fraud Intelligence Platform*  
**License:** Apache License 2.0 ([`LICENSE`](../LICENSE))

---

## 1. Mission & Problem Statement

Financial cybercrime spans both **cyber telemetry** (credential stuffing, impossible travel, API BOLA/IDOR probing, suspicious endpoint activity, C2 beacons) and **core banking state** (new beneficiary additions, cooling-period abuse, rapid UPI/IMPS/NEFT/RTGS velocity, Maker-Checker bypass attempts, multi-hop mule networks). When SIEM and fraud engines run as disconnected silos, subtle attacks slip between teams.

**BANK-SHIELD XDR** unifies SIEM/XDR, AI/ML Fraud Risk, NetworkX Mule Graph Intelligence, UEBA/ATO/Insider analytics, 28 cross-domain correlation rules, human-approved SOAR, digital forensics, and GRC compliance in one self-hosted open-source laboratory—using **strictly synthetic banking and security telemetry**.

---

## 2. Verified Platform Architecture Summary

| Layer | Implemented Engine | Key Verified Facts |
|---|---|---|
| **Virtual Banking & Ledger** | Double-entry integer-paise (`BigInteger`) accounting + Maker-Checker | `DELTA_PAISE = 0`, `10^13`/`10^14` int64 ceilings (`422`), actor-scoped idempotency (`409`), atomic reversal locks, `CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED` |
| **IAM & Zero Trust** | Argon2id + 12-role RBAC + Global monotonic TOTP step lock (`20261225_0012`) | Step-up MFA reset + sibling-session revocation, atomic refresh rotation (8h TTL), `super_admin` separated from `transactions:risk_review`, read-only `auditor` |
| **SIEM / XDR** | ECS/OCSF-inspired `v2.0` normalizer, 18 adapters, 84 YAML rules, MITRE ATT&CK | Safe YAML & ReDoS structural regex guard (zero `eval()`), 30s single-use SSE stream tickets, SSRF/TLS adapter guards, composite `(coalesce(ingestion_timestamp, occurred_at), id)` cursor |
| **Fraud ML & XAI** | 32 point-in-time features, XGBoost/RF/LogReg/IsoForest, SHAP | Unseen 15% customer holdouts, local SHAP attribution, deterministic controls never bypassed |
| **Mule Graph & AML** | NetworkX (`Profile A`) / optional Neo4j CE (`Profile B`), `MULE-001`–`015` | Bounded `<= 80`-node Cytoscape views, corporate/merchant context filters, zero balance auto-mutation |
| **Security Analytics** | 18 ATO indicators, 10 UEBA peer groups, Insider dual-control, OWASP API, Suricata/Zeek/STIX | DNS-pinned SSRF egress controls (`trust_env=False`), privacy-minimized insider workflow |
| **Correlation & Hunting** | 28 `CORR7-*` rules + `EvidenceDependencyGroup` + `_parse_restricted_hunt_query` | Prevents double-counting derived alerts; HTTP `400` on unsafe hunt expressions |
| **SOAR & Forensics** | 17-state NIST CSF 2.0 incidents, 15 DAG playbooks, AES-256-GCM Vault, multi-page PDF/ZIP | Dual-control TOTP `params_sha256` binding, reversible compensation, legal hold enforcement |
| **GRC, Crypto & DR** | 16 frameworks, 110 controls (5-track), Ed25519 audit checkpoints, AES-256-GCM backups | Isolated clean-room DR tested (`0.265s` RTO), authenticated `/metrics`, formal compliance honestly `NOT_CERTIFIED_LAB_ONLY` |
| **Enterprise UI** | React 18, TypeScript, Vite, Tailwind CSS, Dark (`#101419`) + Light (`#F4F6F8`) | Wazuh/Splunk-inspired 38 views, `OnboardingGuide`, 24 Chrome screenshots (`0` errors / overflow) |

---

## 3. Strict Laboratory Boundaries

- **No Real Customer Data:** Every identity, PAN, account number (`SIMB...`), and transaction is synthetic (`Faker` + `NumPy` deterministic seeds).
- **No Paid APIs or Proprietary SaaS:** 100% self-hosted open-source runtime for Profile A.
- **No Regulatory Certification Claimed:** Mapped controls (`RBI`, `CERT-In`, `DPDP`, `PCI DSS`, `ISO 27001`, `NIST`, `SWIFT`) are technical laboratory prototypes requiring independent audit and organizational governance before production consideration.
