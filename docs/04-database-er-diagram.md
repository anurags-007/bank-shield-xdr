# BANK-SHIELD XDR — Database Architecture & ER Diagram

## 1. Design Standards

- **Monetary Values:** Stored as `NUMERIC(18, 2)` and/or `BIGINT` minor units (`paise`). Floating-point types (`FLOAT`, `DOUBLE`) are **strictly prohibited** for balances and ledger entries.
- **Timestamps:** All database timestamps are stored in **UTC** (`TIMESTAMP WITH TIME ZONE`). UI and reports convert to configured display timezone (default: `Asia/Kolkata`).
- **Retention & Classification:** Every table carries an explicit data classification (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED_PII`, `FORENSIC_EVIDENCE`) and retention window.
- **Migrations:** Managed via **Alembic** (`backend/migrations/`).

---

## 2. Entity Relationship Diagram (Core & Extended Domains)

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : assigned
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : belongs
    users ||--o{ sessions : owns
    users ||--o| customers : maps_to
    users ||--o| employees : maps_to

    customers ||--|| customer_profiles : has
    customers ||--o{ bank_accounts : owns
    customers ||--o{ beneficiaries : registers
    customers ||--o{ devices : uses

    bank_accounts ||--|| ledger_accounts : backs
    ledger_accounts ||--o{ ledger_entries : records
    transactions ||--o{ ledger_entries : posts
    transactions ||--o{ transaction_approvals : requires
    transactions ||--o{ transaction_holds : subject_to

    users ||--o{ login_events : generates
    employees ||--o{ employee_activity : generates

    security_events ||--o{ alert_evidence : supports
    security_alerts ||--o{ alert_evidence : contains
    detection_rules ||--o{ rule_versions : versions
    detection_rules ||--o{ security_alerts : triggers

    transactions ||--o{ fraud_predictions : scored_by
    model_versions ||--o{ fraud_predictions : produces
    model_versions ||--o{ model_metrics : evaluated_by

    incidents ||--o{ incident_alerts : groups
    security_alerts ||--o{ incident_alerts : linked_to
    incidents ||--o{ incident_notes : tracks
    incidents ||--o{ incident_timeline : logs
    incidents ||--o{ incident_evidence : attaches

    response_playbooks ||--o{ playbook_executions : runs
    playbook_executions ||--o{ response_approvals : gated_by
    compliance_controls ||--o{ compliance_evidence : backed_by
```

---

## 3. Complete Table Catalog (45 Required Tables)

| Domain | Tables | Classification | Retention |
|---|---|---|---|
| **IAM & Auth** | `users`, `roles`, `permissions`, `user_roles`, `role_permissions`, `sessions`, `login_events` | `RESTRICTED_PII` / `CONFIDENTIAL` | 365 days (sessions 30d) |
| **Virtual Banking & Ledger** | `customers`, `customer_profiles`, `bank_accounts`, `ledger_accounts`, `ledger_entries`, `transactions`, `transaction_approvals`, `transaction_holds`, `beneficiaries`, `devices` | `RESTRICTED_PII` / `CONFIDENTIAL` | 7–10 years (simulated financial retention) |
| **Insider & UEBA** | `employees`, `employee_activity`, `behaviour_profiles` | `RESTRICTED_PII` | 365 days (access-minimized) |
| **SIEM & Telemetry** | `security_events`, `network_events`, `endpoint_events`, `api_events`, `detection_rules`, `rule_versions`, `security_alerts`, `alert_evidence` | `CONFIDENTIAL` | 180–365 days |
| **Fraud, Risk & Models** | `fraud_predictions`, `risk_scores`, `threat_indicators`, `model_versions`, `model_metrics` | `INTERNAL` / `CONFIDENTIAL` | 365 days |
| **Incidents & SOAR** | `incidents`, `incident_alerts`, `incident_notes`, `incident_timeline`, `incident_evidence`, `response_playbooks`, `playbook_executions`, `response_approvals` | `FORENSIC_EVIDENCE` / `CONFIDENTIAL` | 5–7 years |
| **Governance & Ops** | `audit_logs`, `compliance_controls`, `compliance_evidence`, `system_health`, `notifications` | `FORENSIC_EVIDENCE` / `INTERNAL` | `audit_logs`: 7 years; `system_health`: 90 days |

---

## 4. Implemented Schema Migrations

- **Phase 1 (`20261225_0001`):** `users`, `roles`, `permissions`, `user_roles`, `role_permissions`, `sessions`, `login_events`, `audit_logs`, `system_health`, `notifications`.
- **Phase 2 (`20261225_0002`):** `customers`, `customer_profiles`, `devices`, `employees`, `bank_accounts`, `ledger_accounts`, `beneficiaries`, `transactions`, `ledger_entries`, `transaction_approvals`, `transaction_holds`, `security_events`.
- **Phase 3 (`20261225_0003`):** `security_events` v2.0 columns + `event_sources`, `event_ingestion_batches`, `event_processing_checkpoints`, `dead_letter_events`, `detection_rules`, `detection_rule_versions`, `detection_rule_executions`, `security_alerts`, `alert_evidence`, `alert_notes`, `alert_assignments`, `alert_status_history`, `alert_suppressions`, `threat_indicators`, `mitre_tactics`, `mitre_techniques`, `rule_mitre_mappings`, `integration_configurations`, `integration_health`, `detection_metrics`.
- **Phase 4 (`20261225_0004`):** `feature_schema_versions`, `dataset_versions`, `risk_policies`, `risk_policy_versions`, `model_training_runs`, `model_versions`, `model_metrics`, `model_artifacts`, `fraud_feature_snapshots`, `fraud_detection_rules`, `fraud_predictions`, `fraud_rule_matches`, `risk_scores`, `fraud_explanations`, `fraud_reviews`, `fraud_review_history`, `analyst_feedback`, `model_drift_metrics`, `model_drift_alerts`.
- **Phase 5 (`20261225_0005`):** `graph_schema_versions`, `graph_entities`, `graph_relationships`, `graph_sync_checkpoints`, `graph_sync_failures`, `graph_snapshots`, `graph_analytics_jobs`, `graph_detection_rules`, `graph_detection_rule_versions`, `graph_detection_results`, `graph_detection_evidence`, `graph_communities`, `graph_community_members`, `graph_feature_snapshots`, `graph_risk_policies`, `graph_risk_policy_versions`, `graph_risk_scores`, `entity_resolution_records`, `mule_investigations`, `mule_investigation_entities`, `aml_cases`, `aml_case_evidence`, `aml_case_notes`, `aml_case_history`, `simulated_aml_reports`, `graph_performance_metrics`.
- **SQLite vs PostgreSQL Compatibility Notes:**
  - Both dialects use integer `BigInteger` paise columns and cross-dialect `CHECK` constraints (`(balance_paise >= 0) OR (allow_overdraft = true)`).
  - PostgreSQL enforces row-level `SELECT ... FOR UPDATE` locking; SQLite ignores `FOR UPDATE`, so cross-database optimistic concurrency (`version` column check on `UPDATE`) serializes concurrent transfers safely on both engines.
