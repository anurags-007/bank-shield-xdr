"""Phase 7 Unified Cyber-Fraud Correlation, Evidence Lineage, Risk & Investigations.

Revision ID: 20261225_0007
Revises: 20261225_0006
Create Date: 2026-12-26 15:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261225_0007"
down_revision: str | Sequence[str] | None = "20261225_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "unified_security_signals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("signal_code", sa.String(length=48), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("source_module", sa.String(length=40), nullable=False),
        sa.Column("source_event_id", sa.String(length=64), nullable=True),
        sa.Column("source_alert_id", sa.String(length=64), nullable=True),
        sa.Column("detection_rule_id", sa.String(length=64), nullable=True),
        sa.Column("detection_rule_version", sa.Integer(), nullable=True),
        sa.Column("model_id", sa.String(length=64), nullable=True),
        sa.Column("model_version", sa.String(length=32), nullable=True),
        sa.Column("signal_category", sa.String(length=48), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("source_risk_score", sa.Float(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingestion_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("processing_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_to_process_lag_ms", sa.Float(), nullable=False),
        sa.Column("customer_id", sa.String(length=128), nullable=True),
        sa.Column("bank_account_id", sa.String(length=128), nullable=True),
        sa.Column("transaction_id", sa.String(length=128), nullable=True),
        sa.Column("employee_id", sa.String(length=128), nullable=True),
        sa.Column("device_id", sa.String(length=128), nullable=True),
        sa.Column("session_id", sa.String(length=128), nullable=True),
        sa.Column("endpoint_id", sa.String(length=128), nullable=True),
        sa.Column("api_client_ref", sa.String(length=128), nullable=True),
        sa.Column("entity_refs_json", sa.Text(), nullable=False),
        sa.Column("related_graph_entities_json", sa.Text(), nullable=False),
        sa.Column("evidence_refs_json", sa.Text(), nullable=False),
        sa.Column("data_freshness_score", sa.Float(), nullable=False),
        sa.Column("evidence_quality_score", sa.Float(), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("causation_id", sa.String(length=64), nullable=True),
        sa.Column("root_event_id", sa.String(length=128), nullable=False),
        sa.Column("dedup_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signal_status", sa.String(length=32), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("signal_code"),
        sa.UniqueConstraint("dedup_fingerprint"),
    )
    op.create_index(
        "ix_uss_occurred_cat", "unified_security_signals", ["occurred_at", "signal_category"]
    )
    op.create_index("ix_uss_root_event", "unified_security_signals", ["root_event_id"])
    op.create_index("ix_uss_cust", "unified_security_signals", ["customer_id"])
    op.create_index("ix_uss_acct", "unified_security_signals", ["bank_account_id"])

    op.create_table(
        "signal_entity_links",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_entity_type", sa.String(length=32), nullable=False),
        sa.Column("source_entity_id", sa.String(length=128), nullable=False),
        sa.Column("target_entity_type", sa.String(length=32), nullable=False),
        sa.Column("target_entity_id", sa.String(length=128), nullable=False),
        sa.Column("relationship_type", sa.String(length=48), nullable=False),
        sa.Column("source_system", sa.String(length=48), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("is_inferred", sa.Boolean(), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("supporting_evidence_json", sa.Text(), nullable=False),
        sa.Column("first_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(length=36), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "source_entity_type",
            "source_entity_id",
            "target_entity_type",
            "target_entity_id",
            "relationship_type",
            name="uq_cross_domain_entity_link",
        ),
    )

    op.create_table(
        "evidence_dependency_groups",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("group_key", sa.String(length=128), nullable=False),
        sa.Column("root_event_id", sa.String(length=128), nullable=False),
        sa.Column("primary_signal_id", sa.String(length=36), nullable=True),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column("source_reliability", sa.Float(), nullable=False),
        sa.Column("effective_weight_cap", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("group_key"),
    )

    op.create_table(
        "evidence_lineage",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("dependency_group_id", sa.String(length=36), nullable=False),
        sa.Column("signal_id", sa.String(length=36), nullable=False),
        sa.Column("parent_signal_id", sa.String(length=36), nullable=True),
        sa.Column("root_event_id", sa.String(length=128), nullable=False),
        sa.Column("is_derived_duplicate", sa.Boolean(), nullable=False),
        sa.Column("lineage_depth", sa.Integer(), nullable=False),
        sa.Column("provenance_note", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["dependency_group_id"], ["evidence_dependency_groups.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["signal_id"], ["unified_security_signals.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "correlation_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=48), nullable=False),
        sa.Column("family", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("objective", sa.Text(), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("required_sources_json", sa.Text(), nullable=False),
        sa.Column("required_entities_json", sa.Text(), nullable=False),
        sa.Column("correlation_logic_json", sa.Text(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("min_independent_evidence", sa.Integer(), nullable=False),
        sa.Column("sequence_ordered", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("base_confidence", sa.Float(), nullable=False),
        sa.Column("false_positive_notes", sa.Text(), nullable=False),
        sa.Column("mitre_techniques_json", sa.Text(), nullable=False),
        sa.Column("financial_crime_context", sa.String(length=255), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("telemetry_available", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_code"),
    )

    op.create_table(
        "correlation_rule_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("correlation_logic_json", sa.Text(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("min_independent_evidence", sa.Integer(), nullable=False),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["correlation_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "correlation_rule_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("signals_evaluated", sa.Integer(), nullable=False),
        sa.Column("matches_produced", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["correlation_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "correlation_processing_checkpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("pipeline_name", sa.String(length=64), nullable=False),
        sa.Column("last_watermark_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signals_processed_total", sa.Integer(), nullable=False),
        sa.Column("last_job_code", sa.String(length=48), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pipeline_name"),
    )

    op.create_table(
        "correlation_matches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("match_code", sa.String(length=48), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=48), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("primary_entity_type", sa.String(length=32), nullable=False),
        sa.Column("primary_entity_id", sa.String(length=128), nullable=False),
        sa.Column("match_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("independent_groups_count", sa.Integer(), nullable=False),
        sa.Column("late_events_included", sa.Integer(), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("first_signal_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_signal_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["correlation_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("match_code"),
        sa.UniqueConstraint("match_fingerprint"),
    )

    op.create_table(
        "correlation_match_signals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("match_id", sa.String(length=36), nullable=False),
        sa.Column("signal_id", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(["match_id"], ["correlation_matches.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["signal_id"], ["unified_security_signals.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("match_id", "signal_id", name="uq_corr_match_signal"),
    )

    op.create_table(
        "unified_risk_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_code", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("active_version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewer_user_id", sa.String(length=36), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("shadow_eval_summary_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_code"),
    )

    op.create_table(
        "unified_risk_policy_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewer_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["policy_id"], ["unified_risk_policies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "cyber_fraud_investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_code", sa.String(length=40), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("unified_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_confidence", sa.Float(), nullable=False),
        sa.Column("confidence_tier", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("classification", sa.String(length=48), nullable=True),
        sa.Column("primary_entity_type", sa.String(length=32), nullable=False),
        sa.Column("primary_entity_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("priority_score", sa.Float(), nullable=False),
        sa.Column("estimated_exposure_paise", sa.BigInteger(), nullable=False),
        sa.Column("independent_groups_count", sa.Integer(), nullable=False),
        sa.Column("duplicate_alerts_consolidated", sa.Integer(), nullable=False),
        sa.Column("hard_control_decision", sa.String(length=40), nullable=False),
        sa.Column("soar_recommendations_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_code"),
        sa.UniqueConstraint("correlation_fingerprint"),
    )

    op.create_table(
        "unified_risk_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("assessment_code", sa.String(length=40), nullable=False),
        sa.Column("target_entity_type", sa.String(length=32), nullable=False),
        sa.Column("target_entity_id", sa.String(length=128), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("unified_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_tier", sa.String(length=16), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("confidence_tier", sa.String(length=24), nullable=False),
        sa.Column("hard_control_decision", sa.String(length=40), nullable=False),
        sa.Column("independent_evidence_groups", sa.Integer(), nullable=False),
        sa.Column("duplicate_evidence_removed", sa.Integer(), nullable=False),
        sa.Column("missing_telemetry_json", sa.Text(), nullable=False),
        sa.Column("contradictory_evidence_json", sa.Text(), nullable=False),
        sa.Column("contextual_adjustments_json", sa.Text(), nullable=False),
        sa.Column("legit_alternatives_json", sa.Text(), nullable=False),
        sa.Column("explanation_json", sa.Text(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("assessment_code"),
    )

    op.create_table(
        "unified_risk_contributions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("dimension", sa.String(length=32), nullable=False),
        sa.Column("raw_score", sa.Float(), nullable=False),
        sa.Column("weight", sa.Float(), nullable=False),
        sa.Column("weighted_contribution", sa.Float(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("freshness_factor", sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["unified_risk_assessments.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_entities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_id", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=160), nullable=False),
        sa.Column("role_in_case", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_id", "entity_type", "entity_id", name="uq_inv_entity"),
    )

    op.create_table(
        "investigation_signals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("signal_id", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["signal_id"], ["unified_security_signals.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_id", "signal_id", name="uq_inv_signal"),
    )

    op.create_table(
        "investigation_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_type", sa.String(length=32), nullable=False),
        sa.Column("reference_id", sa.String(length=128), nullable=False),
        sa.Column("root_event_id", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_timelines",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_module", sa.String(length=40), nullable=False),
        sa.Column("entity_ref", sa.String(length=128), nullable=False),
        sa.Column("stage_label", sa.String(length=64), nullable=False),
        sa.Column("is_inferred_stage", sa.Boolean(), nullable=False),
        sa.Column("observed_activity", sa.String(length=255), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("mitre_technique", sa.String(length=32), nullable=True),
        sa.Column("rule_ref", sa.String(length=64), nullable=True),
        sa.Column("evidence_ref", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=False),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_assignments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_status_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("classification", sa.String(length=48), nullable=True),
        sa.Column("actor_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_relationships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_investigation_id", sa.String(length=36), nullable=False),
        sa.Column("target_investigation_id", sa.String(length=36), nullable=False),
        sa.Column("relationship_type", sa.String(length=32), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["target_investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "investigation_feedback",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("decision", sa.String(length=48), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("reviewer_user_id", sa.String(length=36), nullable=False),
        sa.Column("approved_for_tuning", sa.Boolean(), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "financial_exposure_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("total_suspicious_paise", sa.BigInteger(), nullable=False),
        sa.Column("executed_paise", sa.BigInteger(), nullable=False),
        sa.Column("pending_paise", sa.BigInteger(), nullable=False),
        sa.Column("held_paise", sa.BigInteger(), nullable=False),
        sa.Column("reversed_paise", sa.BigInteger(), nullable=False),
        sa.Column("related_balance_paise", sa.BigInteger(), nullable=False),
        sa.Column("graph_connected_paise", sa.BigInteger(), nullable=False),
        sa.Column("unique_account_count", sa.Integer(), nullable=False),
        sa.Column("unique_txn_count", sa.Integer(), nullable=False),
        sa.Column("txn_ids_json", sa.Text(), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_id"),
    )

    op.create_table(
        "correlation_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_code", sa.String(length=48), nullable=False),
        sa.Column("job_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("signals_ingested", sa.Integer(), nullable=False),
        sa.Column("matches_created", sa.Integer(), nullable=False),
        sa.Column("investigations_created_or_updated", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("job_code"),
    )

    op.create_table(
        "correlation_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_id", sa.String(length=36), nullable=False),
        sa.Column("variant", sa.String(length=64), nullable=False),
        sa.Column("seed", sa.Integer(), nullable=False),
        sa.Column("precision", sa.Float(), nullable=False),
        sa.Column("recall", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("fpr", sa.Float(), nullable=False),
        sa.Column("consolidation_ratio", sa.Float(), nullable=False),
        sa.Column("p95_latency_ms", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["job_id"], ["correlation_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "correlation_dead_letter_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_module", sa.String(length=40), nullable=False),
        sa.Column("raw_payload", sa.Text(), nullable=False),
        sa.Column("error_reason", sa.String(length=255), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "saved_hunt_queries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("query_params_json", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )


def downgrade() -> None:
    op.drop_table("saved_hunt_queries")
    op.drop_table("correlation_dead_letter_records")
    op.drop_table("correlation_metrics")
    op.drop_table("correlation_jobs")
    op.drop_table("financial_exposure_assessments")
    op.drop_table("investigation_feedback")
    op.drop_table("investigation_relationships")
    op.drop_table("investigation_status_history")
    op.drop_table("investigation_assignments")
    op.drop_table("investigation_notes")
    op.drop_table("investigation_timelines")
    op.drop_table("investigation_evidence")
    op.drop_table("investigation_signals")
    op.drop_table("investigation_entities")
    op.drop_table("unified_risk_contributions")
    op.drop_table("unified_risk_assessments")
    op.drop_table("cyber_fraud_investigations")
    op.drop_table("unified_risk_policy_versions")
    op.drop_table("unified_risk_policies")
    op.drop_table("correlation_match_signals")
    op.drop_table("correlation_matches")
    op.drop_table("correlation_processing_checkpoints")
    op.drop_table("correlation_rule_executions")
    op.drop_table("correlation_rule_versions")
    op.drop_table("correlation_rules")
    op.drop_table("evidence_lineage")
    op.drop_table("evidence_dependency_groups")
    op.drop_table("signal_entity_links")
    op.drop_table("unified_security_signals")
