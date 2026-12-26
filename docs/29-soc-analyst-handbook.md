# BANK-SHIELD XDR — SOC Analyst User Manual (`v1.3.0-profile-a-lab`)

**Document ID:** `DOC-29`  
**Audience:** SOC L1/L2/L3 Analysts, Fraud Investigators, Incident Commanders

---

## 1. Starting a Shift & Checking Platform Health

1. Navigate to the login view ([`01-login.png`](../release/screenshots-v1.2/01-login.png)) and authenticate with your operator credentials and 6-digit TOTP MFA token (`MFA & Sessions` lets operators enroll/verify TOTP).
2. Review the dismissible **First-Time Operator Guide** banner or click **Guide** in the top utility bar to jump directly to any module.
3. Start in **Command Center** (`#command-center`, [`23-dark-theme.png`](../release/screenshots-v1.2/23-dark-theme.png)):
   - Confirm **`Ledger Delta = 0 p`** (verifies balanced double-entry accounting).
   - Inspect **Integration Verification Breakdown** (`LIVE_LAB_VERIFIED` vs `FIXTURE_VERIFIED` vs `BLOCKED` vs `NOT_CONFIGURED`) and check **`Sources & Integrations`** (`#siem-integrations`, [`21-integration-health.png`](../release/screenshots-v1.2/21-integration-health.png)) before trusting optional Profile B feeds.
4. Set your global **Time Range Picker** (`Last 1 hour`, `Last 24 hours`, `Last 7 days`, or `Custom`) and display timezone (**`IST`** default / **`UTC`** toggle) in the top utility bar.

---

## 2. Alert Triage, Prioritization & Raw Log Inspection

1. Open **SOC Overview** (`#soc-overview`, [`02-security-overview.png`](../release/screenshots-v1.2/02-security-overview.png)):
   - Click any bar or donut slice in **Alert Severity & Lifecycle Distribution** or **Top Triggering Rules** to pivot directly into **Security Alerts**.
   - Note metrics with `0` acknowledged or classified items display `Unavailable` cleanly instead of fake values.
2. In **Security Alerts** (`#security-alerts`, [`05-incident-review.png`](../release/screenshots-v1.2/05-incident-review.png)):
   - Prioritize `CRITICAL` and `HIGH` deduplicated alerts (`occurrence_count` tracks repeated triggers sharing `dedup_fingerprint`).
   - Open an alert to inspect **MITRE ATT&CK technique IDs** ([`06-mitre-attack.png`](../release/screenshots-v1.2/06-mitre-attack.png)), **investigation recommendations**, and linked account/transaction IDs.
   - Assign ownership, record investigation notes, and classify (`TRUE_POSITIVE` / `FALSE_POSITIVE` / `BENIGN`). Use **Suppression Rules** strictly with expiration dates and audit reasons.
3. In **SIEM Events** (`#siem-events`, [`04-security-events.png`](../release/screenshots-v1.2/04-security-events.png)):
   - Filter by severity, category, source adapter, or free text; toggle **Compact / Comfortable** density.
   - Click **`Expand row details`** on any log row to inspect normalized ECS/OCSF `v2.0` fields alongside the redacted raw JSON payload and SHA-256 `raw_event_hash`.

---

## 3. Threat Hunting & Entity Investigation

1. Open **Threat Hunting & Policy** (`#threat-hunting`, [`03-threat-hunting.png`](../release/screenshots-v1.2/03-threat-hunting.png)) or type an entity/IP/rule ID into the header **Global Search** bar (`Enter`).
2. Run structured restricted hunt expressions such as:
   - `severity=CRITICAL AND source_module=FRAUD`
   - `severity=HIGH OR source=AUTH`
   - `customer_id=<id>` or `risk_score>=80`
   > **Note:** Unsafe SQL/code tokens (`;`, `--`, `eval(`, unknown fields) are blocked server-side with HTTP `400`.
3. Examine the bucketed event **Histogram**, top field distributions, and **Save Query** for shift handoff.

---

## 4. Investigating Fraud Risk, Mule Graphs & Avoiding False Positives

1. Open **Fraud Intelligence** (`#fraud-intelligence`, [`10-fraud-overview.png`](../release/screenshots-v1.2/10-fraud-overview.png)) and click **`Inspect XAI`** on any flagged transaction to open **XAI & Fraud Reviews** (`#fraud-investigation`, [`11-fraud-investigation.png`](../release/screenshots-v1.2/11-fraud-investigation.png)).
2. Inspect:
   - **Composite Score (`0–100`)** vs **ML Probability**, **Isolation Forest Anomaly**, and **Deterministic Rule Points**.
   - **SHAP Local Attribution Bars** (positive risk drivers vs mitigating factors).
   - **Correlated SIEM Alerts** and submit an analyst feedback disposition (`CONFIRMED_SYNTHETIC_FRAUD` or `FALSE_POSITIVE`).
3. Pivot into **Mule Account Graph** (`#mule-graph`, [`12-mule-account-graph.png`](../release/screenshots-v1.2/12-mule-account-graph.png)):
   - Select any `ACCOUNT` or `DEVICE`, inspect the bounded `<= 80`-node Cytoscape neighborhood, and verify **Ledger Parity (`RECONCILED`)**.
   - Always check **`legitimate_alternatives`** and **`CORPORATE` / merchant hub context** on `MULE-*` findings before escalating to an **AML Case** (`#aml-cases`).
   - Remember: Graph Entity Resolution **never auto-merges customer identities** simply for sharing an IP or device; suspected links remain in the analyst review queue.

---

## 5. Escalation, Dual-Control SOAR, Forensics & Shift Handover

1. Review **Unified Investigations** (`#investigations-hub`, [`13-unified-investigation.png`](../release/screenshots-v1.2/13-unified-investigation.png)) for cross-domain cyber-fraud matches (`CORR7-*`), exact integer-paise financial exposure, and recommended SOAR actions.
2. Escalate or create an incident in **Incident Management** (`#incidents`, [`17-incident-response.png`](../release/screenshots-v1.2/17-incident-response.png)). Complete mandatory containment/recovery checklist tasks across the 17-state lifecycle.
3. In **SOAR Playbooks** (`#soar-playbooks`, [`16-soar-playbooks.png`](../release/screenshots-v1.2/16-soar-playbooks.png)) and **Response Approvals** (`#response-approvals`):
   - Sensitive containment actions (`HOLD_SYNTHETIC_TXN`, `RESTRICT_SYNTHETIC_ACCOUNT`, `SIMULATE_ENDPOINT_ISOLATION`) enter dual-control pending review.
   - An independent `soc_manager` / authorized approver must confirm with a valid single-use **TOTP MFA code** (`params_sha256` immutably bound).
4. In **Digital Forensics** (`#digital-forensics`, [`18-digital-forensics.png`](../release/screenshots-v1.2/18-digital-forensics.png)):
   - Attach logs/artifacts to the Vault, trigger **AES-256-GCM Encryption**, verify SHA-256 integrity, enable **Legal Hold** if warranted, and export multi-page PDF / ZIP packages.
5. Before ending a shift: verify no unacknowledged `CRITICAL` alerts or stalled background jobs (`#observability-dr`), save key hunt queries, and record handoff notes in the open investigation timeline.
