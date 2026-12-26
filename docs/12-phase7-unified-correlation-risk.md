# Phase 7: Unified Cyber-Fraud Correlation, Temporal Intelligence, Evidence Graphs & Explainable Enterprise Risk Scoring

> [!IMPORTANT]
> **Simulation & Evaluation Disclaimer:** BANK-SHIELD XDR Phase 7 operates exclusively inside an authorized local laboratory on Windows/SQLite (Profile A). All unified risk scores (`0–100`) are **prioritization metrics**, not calibrated financial-fraud probabilities. Financial exposure figures (`estimated_exposure_paise`) are simulated accounting metrics across unique linked transactions. Phase 8 SOAR payloads are structural hand-off recommendations only; Phase 8 playbooks are **not** executed automatically.

---

## 1. Phase 6 Remediation Gate Results

| Gate Item | Before (Phase 6) | After Remediation (Phase 7 Gate) | Verification Evidence |
|---|---|---|---|
| **Graph FPR & Coverage (Seed `20261226`, `small`)** | Prec `0.1387`, Rec `0.8889`, F1 `0.24`, FPR `0.634`, FNR `0.1111`, Legit Hub FPR `0.913`, Merchant Hub FPR `0.9167`, Corp FPR `0.9091`, Stealth Recall `0.7143` | Prec `0.5952`, Rec `0.9259`, F1 `0.7246`, PR-AUC `0.8514`, FPR `0.0723`, FNR `0.0741`, Legit Hub FPR `0.0652`, Merchant Hub FPR `0.0833`, Corp FPR `0.0455`, Stealth Recall `0.7143` | `backend/app/graph/network_ml.py` |
| **Graph FPR & Coverage (Seed `20261227`, `small`)** | Prec `0.1443`, Rec `0.9032`, F1 `0.2489`, FPR `0.6264`, FNR `0.0968`, Legit Hub FPR `0.8333`, Merchant Hub FPR `0.8889`, Corp FPR `0.7917`, Stealth Recall `0.625` | Prec `0.5111`, Rec `0.7419`, F1 `0.6053`, PR-AUC `0.8155`, FPR `0.083`, FNR `0.2581`, Legit Hub FPR `0.0`, Merchant Hub FPR `0.0`, Corp FPR `0.0`, Stealth Recall `0.125` *(trade-off noted: conservative hub filtering reduces stealthy single-account recall on seed `20261227`)* | `backend/app/graph/network_ml.py`; Graph ML stays `EXPERIMENTAL_SYNTHETIC_ONLY` in shadow mode |
| **Pillow CVE-2026-137940** | `pillow 13.0.0` flagged as sole `pip-audit` advisory (transitive via `matplotlib 3.10.0`) | Removed `matplotlib==3.10.0`, `pillow`, `contourpy`, `cycler`, `fonttools`, `kiwisolver`; `shap 0.46.0` confirmed `have_matplotlib = False` | `pip check` (`No broken requirements found`), `pip-audit` (`No known vulnerabilities found`), `test_phase4_fraud_ml_xai.py` (`4 passed`) |
| **SSRF Bypass Hardening** | Checked host literal & basic IP ranges | Added `ip_obj.ipv4_mapped`, loopback/link-local/RFC1918/multicast checks, `socket.getaddrinfo` DNS rebinding check, userinfo `@` rejection, `.local`/`.internal`/`.localhost` blocking, `allowed_hosts`, `follow_redirects=False` + bounded 3-hop redirect re-validation, `MAX_EXTERNAL_FEED_BYTES = 2 * 1024 * 1024` | `backend/app/security_analytics/api_security.py`, `threat_intel_feeds.py`; tested against `[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`, `[fe80::1]`, `[fc00::1]`, `file:///etc/passwd`, `admin:secret@example.com` |
| **NPM Audit Status** | 0 vulnerabilities | 0 vulnerabilities (`npm audit` & `npm audit --omit=dev`) | Verified post-Phase 7 UI build |

---

## 2. Unified Correlation Architecture & Pipeline

```text
Phase 2-6 Engines (SIEM, Fraud ML, ATO, UEBA, Insider, Maker-Checker, API, Network, Endpoint, TI, Mule Graph)
                                            |
                                            v
                    Unified Signal Normalization & Circularity Guard
                     (UnifiedSecuritySignal + CorrelationDeadLetterRecord)
                                            |
                                            v
                 Evidence Lineage & Cross-Domain Entity Resolution
                   (EvidenceDependencyGroup by root_event_id + SignalEntityLink)
                                            |
                                            v
              Event-Time Temporal Correlation Engine (28 CORR7 Rules)
             (Watermarks, Bounded Out-of-Order Late Updates, Crash Recovery)
                                            |
                                            v
                  Unified Risk & Confidence Engine (0-100 Score)
             (Root-Evidence Dedup, Hard-Control Precedence, Dual-Control Policy)
                                            |
                                            v
            Consolidated Cyber-Fraud Investigations & Evidence Graphs
             (Exact Integer-Paise Exposure, Timeline, Merge/Split, Hunt, SOAR Contract)
```

---

## 3. Schema, Lineage & Anti-Double-Counting Guarantees

- **Alembic Migration `20261225_0007`** adds 29 tables in `backend/app/models/correlation.py`:
  - Signals & Lineage: `unified_security_signals`, `evidence_dependency_groups`, `evidence_lineage`, `signal_entity_links`, `correlation_dead_letters`.
  - Correlation & Checkpoints: `correlation_rules`, `correlation_rule_versions`, `correlation_processing_checkpoints`, `correlation_jobs`, `correlation_matches`, `correlation_match_signals`.
  - Unified Risk & Governance: `unified_risk_policies`, `unified_risk_policy_versions`, `unified_risk_assessments`, `unified_risk_contributions`.
  - Consolidated Investigations: `cyber_fraud_investigations`, `investigation_signals`, `investigation_entities`, `investigation_timeline`, `investigation_evidence`, `investigation_notes`, `investigation_assignments`, `investigation_status_history`, `investigation_merge_split_history`, `investigation_feedback`, `financial_exposure_assessments`.
  - Hunting & Benchmarks: `saved_hunt_queries`, `hunt_query_executions`, `correlation_benchmark_metrics`.
- **Circularity Protection:** `FORBIDDEN_CIRCULAR_SOURCES = {"UNIFIED_CORRELATION", "UNIFIED_RISK", "INVESTIGATION"}` blocks derived outputs from re-entering as primary evidence (`CorrelationDeadLetterRecord` audit capture).
- **Evidence Lineage Grouping:** Signals sharing the same `root_event_id` belong to one `EvidenceDependencyGroup`, preventing noisy multi-tool alert cascades (Scenario G: 4 derived signals from 1 root -> 3 duplicates removed -> 1 independent group) from falsely inflating correlation matches or risk confidence.
- **Exact Financial Exposure (`FinancialExposureAssessment`):** Iterates strictly over `set(signal.transaction_id)` (`unique_txn_count`), summing `amount_paise` into integer-paise totals (`total_suspicious_paise`, `held_paise`, `reversed_paise`, `executed_paise`, `net_unresolved_paise`). Never uses floating-point balances or counts linked signals multiple times for one transaction.

---

## 4. Correlation Rules (28 `CORR7-*` Rules across 6 Families)

1. **Account Takeover & Financial Fraud (`CORR7-ATO-001`..`005`):** Auth anomalies + fraud risk, new device + account change + financial anomaly, credential reset + beneficiary change, session anomaly + high-risk txn, TI match + identity anomaly.
2. **Mule Account Intelligence (`CORR7-MULE-001`..`005`):** High-risk txn linked to mule network, ATO + mule beneficiary, multi-txn graph evidence, mule cluster + independent SIEM evidence, network anomaly + compromised identity.
3. **Insider & Approval Abuse (`CORR7-INS-001`..`005`):** Employee UEBA anomaly + approval abuse, privilege escalation + sensitive access, abnormal employee access + txn risk, Maker-Checker violation + identity anomaly, insider finding linked to banking entities.
4. **API & Application Security (`CORR7-API-001`..`005`):** Auth failures + account risk, abnormal API usage + business-flow anomaly, service account + privileged ops, API abuse + financial transfer, OWASP API finding + SIEM alert.
5. **Network & Endpoint Security (`CORR7-NET-001`..`004`):** Endpoint finding + C2/network flow, TI match + endpoint compromise, internal lateral movement + privileged identity, endpoint host compromise + banking app activity.
6. **Integrity & Multi-Domain (`CORR7-INT-001`..`004`):** Audit tampering + privileged activity, >=3 independent domain findings on one entity, dormant activation + ATO + mule flow, dual-control violation + multi-domain anomaly.

---

## 5. Unified Risk Formula, Hard Controls & Dual-Control Governance

- **Default Weights (`DEFAULT_UNIFIED_V1`):** `financial_fraud: 0.25`, `identity_ato: 0.20`, `mule_graph: 0.15`, `insider_approval: 0.10`, `api_security: 0.10`, `endpoint: 0.08`, `network: 0.07`, `threat_intel: 0.05`.
- **Hard-Control Precedence:** Deterministic banking policy controls (`MAKER_CHECKER` violations, `LEDGER_ENGINE` reconciliation errors) enforce minimum `unified_risk_score >= 85.0` and `BLOCK_BY_EXISTING_POLICY`, regardless of lower ML scores.
- **Policy Dual Control:** Draft (`unified_risk:policy_write`) -> Shadow Evaluation -> Activation/Rollback (`unified_risk:policy_review` with `author_user_id != reviewer_user_id`).
- **Phase 8 SOAR Contract:** Each assessment computes a `soar_recommendations` payload mapping decision (`BLOCK_BY_EXISTING_POLICY`, `TEMPORARY_HOLD_RECOMMENDED`, `REVIEW`, `MONITOR`, `ALLOW`) to `requires_human_approval: true` proposed playbook tags — ready for Phase 8 orchestration.

---

## 6. Observed Verification, Benchmark & Scenario Results

- **100,000-Event Standard Benchmark (`CEVAL-0F74251A`, 2 seeds, total duration `118.97 ms`):**
  - **Seed `20261226`:**
    - `independent_alerts_baseline`: Prec `0.0992`, Rec `0.656`, F1 `0.1723`, FPR `0.6618`, Consolidation `1.0x`
    - `phase3_siem_correlation`: Prec `0.6502`, Rec `1.0`, F1 `0.788`, FPR `0.0598`, Consolidation `7.77x`
    - `phase7_without_dedup_ablation`: Prec `0.8744`, Rec `0.752`, F1 `0.8086`, FPR `0.012`, Consolidation `13.89x`
    - `phase7_without_graph_ablation`: Prec `0.8606`, Rec `1.0`, F1 `0.9251`, FPR `0.018`, Consolidation `20.56x`
    - `phase7_unified_correlation_full`: Prec `0.9025`, Rec `1.0`, F1 `0.9488`, FPR `0.012`, Consolidation `21.56x` (p95 `0.09 ms`)
  - **Seed `20261227`:**
    - `independent_alerts_baseline`: Prec `0.0977`, Rec `0.642`, F1 `0.1696`, FPR `0.6591`, Consolidation `1.0x`
    - `phase3_siem_correlation`: Prec `0.6345`, Rec `1.0`, F1 `0.7764`, FPR `0.064`, Consolidation `7.65x`
    - `phase7_without_dedup_ablation`: Prec `0.8598`, Rec `0.748`, F1 `0.8`, FPR `0.0136`, Consolidation `13.85x`
    - `phase7_without_graph_ablation`: Prec `0.8532`, Rec `1.0`, F1 `0.9208`, FPR `0.0191`, Consolidation `20.56x`
    - `phase7_unified_correlation_full`: Prec `0.885`, Rec `1.0`, F1 `0.939`, FPR `0.0144`, Consolidation `21.33x` (p95 `0.045 ms`)
- **Latency Measurements (SQLite local dev):**
  - Unified Risk Assessment (`30` customers): p50 `8.87 ms`, p95 `12.33 ms` (target `< 500 ms`).
  - Bounded Cytoscape Evidence Graph (`5` Scenario investigations): p95 `3.12 ms`.
- **Synthetic Scenarios A–G Verification:**
  - `A` (ATO+Fraud+TI): `77.9` (`HIGH`, conf `0.961`, `3` groups, `REVIEW`)
  - `B` (ATO+Mule+SIEM): `46.6` (`MEDIUM`, conf `0.96`, `3` groups, `MONITOR`)
  - `C` (Insider+Maker-Checker): `85.0` (`CRITICAL`, conf `0.862`, `2` groups, `BLOCK_BY_EXISTING_POLICY`)
  - `D` (API+Fraud): `46.3` (`MEDIUM`, conf `0.85`, `2` groups, `MONITOR`)
  - `E` (Endpoint+Network+TI): `52.93` (`MEDIUM`, conf `0.959`, `3` groups, `MONITOR`)
  - `F` (Legitimate UEBA false positive): `24.7` (`LOW`, conf `0.712`, `1` group, `ALLOW`)
  - `G` (Noisy 4-alert cascade on 1 root): `46.8` (`MEDIUM`, conf `0.737`, `1` group, `3` duplicates removed, `MONITOR`)

---

## 7. Known Limitations & Pending Verification

- All Phase 7 verification ran on **Windows 11 + SQLite (`backend/data/bankshield_xdr.db`) + Profile A Python runtime**.
- PostgreSQL 16, Docker Compose containers, Wazuh, OpenSearch, Suricata, Zeek, MISP, and Neo4j Community Edition were **not** executed live in this environment and remain pending container/Linux verification.
- Phase 8 SOAR execution is out of scope for Phase 7; only structural payload recommendations are emitted.
