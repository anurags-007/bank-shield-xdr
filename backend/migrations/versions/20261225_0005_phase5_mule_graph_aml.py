"""Phase 5 Graph-Based Mule Account Intelligence, Entity Resolution & AML Investigation.

Revision ID: 20261225_0005
Revises: 20261225_0004
Create Date: 2026-12-26 01:15:00+00:00
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261225_0005"
down_revision: str | Sequence[str] | None = "20261225_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "graph_schema_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("node_types_json", sa.Text(), nullable=False),
        sa.Column("edge_types_json", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("version"),
    )
    op.create_table(
        "graph_entities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("entity_key", sa.String(length=160), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=160), nullable=False),
        sa.Column("properties_json", sa.Text(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("schema_version", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("entity_key"),
    )
    op.create_index("ix_graph_entities_entity_type", "graph_entities", ["entity_type"])
    op.create_index("ix_graph_entities_external_id", "graph_entities", ["external_id"])
    op.create_index("ix_graph_entities_last_seen_at", "graph_entities", ["last_seen_at"])

    op.create_table(
        "graph_relationships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rel_key", sa.String(length=220), nullable=False),
        sa.Column("rel_type", sa.String(length=48), nullable=False),
        sa.Column("source_entity_id", sa.String(length=36), nullable=False),
        sa.Column("target_entity_id", sa.String(length=36), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("txn_count", sa.Integer(), nullable=False),
        sa.Column("total_amount_paise", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=8), nullable=False),
        sa.Column("evidence_refs_json", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("is_inferred", sa.Boolean(), nullable=False),
        sa.Column("schema_version", sa.String(length=32), nullable=False),
        sa.Column("data_source", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_entity_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_entity_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rel_key"),
    )
    op.create_index("ix_graph_relationships_rel_type", "graph_relationships", ["rel_type"])
    op.create_index("ix_graph_relationships_source_entity_id", "graph_relationships", ["source_entity_id"])
    op.create_index("ix_graph_relationships_target_entity_id", "graph_relationships", ["target_entity_id"])
    op.create_index("ix_graph_relationships_last_seen_at", "graph_relationships", ["last_seen_at"])

    op.create_table(
        "graph_sync_checkpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_name", sa.String(length=64), nullable=False),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_record_id", sa.String(length=64), nullable=True),
        sa.Column("records_processed", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("freshness_lag_seconds", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_name"),
    )
    op.create_table(
        "graph_sync_failures",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_name", sa.String(length=64), nullable=False),
        sa.Column("record_id", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("resolved", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "graph_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("snapshot_tag", sa.String(length=64), nullable=False),
        sa.Column("cutoff_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("node_count", sa.Integer(), nullable=False),
        sa.Column("edge_count", sa.Integer(), nullable=False),
        sa.Column("checkpoint_summary_json", sa.Text(), nullable=False),
        sa.Column("graph_hash_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_tag"),
    )
    op.create_table(
        "graph_analytics_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_code", sa.String(length=48), nullable=False),
        sa.Column("job_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("window_hours", sa.Integer(), nullable=False),
        sa.Column("node_count", sa.Integer(), nullable=False),
        sa.Column("edge_count", sa.Integer(), nullable=False),
        sa.Column("communities_found", sa.Integer(), nullable=False),
        sa.Column("detections_found", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("peak_memory_mb", sa.Float(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("job_code"),
    )
    op.create_table(
        "graph_detection_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("threshold_config_json", sa.Text(), nullable=False),
        sa.Column("legit_alternatives", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_code"),
    )
    op.create_table(
        "graph_detection_rule_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("threshold_config_json", sa.Text(), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["graph_detection_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "graph_detection_results",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_id", sa.String(length=36), nullable=True),
        sa.Column("rule_code", sa.String(length=32), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("primary_account_id", sa.String(length=36), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("observation_window_hours", sa.Integer(), nullable=False),
        sa.Column("affected_accounts_json", sa.Text(), nullable=False),
        sa.Column("related_entities_json", sa.Text(), nullable=False),
        sa.Column("risk_indicators_json", sa.Text(), nullable=False),
        sa.Column("legitimate_alternatives", sa.Text(), nullable=False),
        sa.Column("recommendations_json", sa.Text(), nullable=False),
        sa.Column("dedup_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["job_id"], ["graph_analytics_jobs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["primary_account_id"], ["bank_accounts.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("dedup_fingerprint"),
    )
    op.create_index("ix_graph_detection_results_rule_code", "graph_detection_results", ["rule_code"])
    op.create_index("ix_graph_detection_results_category", "graph_detection_results", ["category"])
    op.create_index(
        "ix_graph_detection_results_primary_account_id",
        "graph_detection_results",
        ["primary_account_id"],
    )
    op.create_index("ix_graph_detection_results_severity", "graph_detection_results", ["severity"])
    op.create_index("ix_graph_detection_results_detected_at", "graph_detection_results", ["detected_at"])

    op.create_table(
        "graph_detection_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("detection_result_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_type", sa.String(length=32), nullable=False),
        sa.Column("reference_id", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["detection_result_id"], ["graph_detection_results.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_graph_detection_evidence_detection_result_id",
        "graph_detection_evidence",
        ["detection_result_id"],
    )
    op.create_table(
        "graph_communities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_id", sa.String(length=36), nullable=True),
        sa.Column("community_code", sa.String(length=48), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column("density", sa.Float(), nullable=False),
        sa.Column("total_volume_paise", sa.BigInteger(), nullable=False),
        sa.Column("avg_risk_score", sa.Float(), nullable=False),
        sa.Column("is_suspicious", sa.Boolean(), nullable=False),
        sa.Column("summary_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["job_id"], ["graph_analytics_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_communities_community_code", "graph_communities", ["community_code"])
    op.create_table(
        "graph_community_members",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("community_id", sa.String(length=36), nullable=False),
        sa.Column("entity_id", sa.String(length=36), nullable=False),
        sa.Column("account_id", sa.String(length=36), nullable=True),
        sa.Column("pagerank", sa.Float(), nullable=False),
        sa.Column("betweenness", sa.Float(), nullable=False),
        sa.Column("closeness", sa.Float(), nullable=False),
        sa.Column("degree_centrality", sa.Float(), nullable=False),
        sa.Column("in_degree", sa.Integer(), nullable=False),
        sa.Column("out_degree", sa.Integer(), nullable=False),
        sa.Column("weighted_degree_paise", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["community_id"], ["graph_communities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["entity_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_community_members_community_id", "graph_community_members", ["community_id"])
    op.create_index("ix_graph_community_members_entity_id", "graph_community_members", ["entity_id"])
    op.create_index("ix_graph_community_members_account_id", "graph_community_members", ["account_id"])

    op.create_table(
        "graph_feature_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("bank_account_id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=True),
        sa.Column("point_in_time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False),
        sa.Column("features_json", sa.Text(), nullable=False),
        sa.Column("graph_freshness_seconds", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["bank_account_id"], ["bank_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_feature_snapshots_bank_account_id", "graph_feature_snapshots", ["bank_account_id"])
    op.create_index("ix_graph_feature_snapshots_transaction_id", "graph_feature_snapshots", ["transaction_id"])

    op.create_table(
        "graph_risk_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("shadow_mode", sa.Boolean(), nullable=False),
        sa.Column("approved_for_decisioning", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_code"),
    )
    op.create_table(
        "graph_risk_policy_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["policy_id"], ["graph_risk_policies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "graph_risk_scores",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("bank_account_id", sa.String(length=36), nullable=False),
        sa.Column("policy_version_id", sa.String(length=36), nullable=False),
        sa.Column("feature_snapshot_id", sa.String(length=36), nullable=True),
        sa.Column("graph_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("triggered_categories_json", sa.Text(), nullable=False),
        sa.Column("component_breakdown_json", sa.Text(), nullable=False),
        sa.Column("explanation_json", sa.Text(), nullable=False),
        sa.Column("legit_alternatives_json", sa.Text(), nullable=False),
        sa.Column("missing_evidence_json", sa.Text(), nullable=False),
        sa.Column("overridden_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("override_reason", sa.String(length=255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["bank_account_id"], ["bank_accounts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["feature_snapshot_id"], ["graph_feature_snapshots.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["policy_version_id"], ["graph_risk_policy_versions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_risk_scores_bank_account_id", "graph_risk_scores", ["bank_account_id"])
    op.create_index("ix_graph_risk_scores_graph_risk_score", "graph_risk_scores", ["graph_risk_score"])
    op.create_index("ix_graph_risk_scores_risk_level", "graph_risk_scores", ["risk_level"])

    op.create_table(
        "entity_resolution_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("link_code", sa.String(length=48), nullable=False),
        sa.Column("entity_a_id", sa.String(length=36), nullable=False),
        sa.Column("entity_b_id", sa.String(length=36), nullable=False),
        sa.Column("link_reason", sa.String(length=255), nullable=False),
        sa.Column("shared_attribute_type", sa.String(length=48), nullable=False),
        sa.Column("shared_attribute_ref", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("legitimate_context", sa.Text(), nullable=False),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["entity_a_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["entity_b_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("link_code"),
    )
    op.create_index("ix_entity_resolution_records_entity_a_id", "entity_resolution_records", ["entity_a_id"])
    op.create_index("ix_entity_resolution_records_entity_b_id", "entity_resolution_records", ["entity_b_id"])

    op.create_table(
        "mule_investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_code", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("primary_account_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.String(length=16), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("notes_json", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["primary_account_id"], ["bank_accounts.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_code"),
    )
    op.create_table(
        "mule_investigation_entities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("entity_id", sa.String(length=36), nullable=False),
        sa.Column("role_in_network", sa.String(length=48), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["entity_id"], ["graph_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["investigation_id"], ["mule_investigations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "aml_cases",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_code", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("primary_account_id", sa.String(length=36), nullable=True),
        sa.Column("primary_customer_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("findings_summary", sa.Text(), nullable=False),
        sa.Column("alternative_explanations", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["primary_account_id"], ["bank_accounts.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("case_code"),
    )
    op.create_index("ix_aml_cases_case_code", "aml_cases", ["case_code"])
    op.create_index("ix_aml_cases_status", "aml_cases", ["status"])

    op.create_table(
        "aml_case_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_type", sa.String(length=48), nullable=False),
        sa.Column("reference_id", sa.String(length=128), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("added_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["aml_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_aml_case_evidence_case_id", "aml_case_evidence", ["case_id"])
    op.create_table(
        "aml_case_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=False),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["aml_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_aml_case_notes_case_id", "aml_case_notes", ["case_id"])
    op.create_table(
        "aml_case_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=False),
        sa.Column("to_status", sa.String(length=32), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["aml_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_aml_case_history_case_id", "aml_case_history", ["case_id"])
    op.create_table(
        "simulated_aml_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("report_code", sa.String(length=48), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("disclaimer", sa.String(length=120), nullable=False),
        sa.Column("report_json", sa.Text(), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("generated_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["aml_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_code"),
    )
    op.create_index("ix_simulated_aml_reports_case_id", "simulated_aml_reports", ["case_id"])
    op.create_table(
        "graph_performance_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("metric_name", sa.String(length=64), nullable=False),
        sa.Column("dataset_profile", sa.String(length=32), nullable=False),
        sa.Column("node_count", sa.Integer(), nullable=False),
        sa.Column("edge_count", sa.Integer(), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False),
        sa.Column("memory_mb", sa.Float(), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    for tbl in [
        "graph_performance_metrics",
        "simulated_aml_reports",
        "aml_case_history",
        "aml_case_notes",
        "aml_case_evidence",
        "aml_cases",
        "mule_investigation_entities",
        "mule_investigations",
        "entity_resolution_records",
        "graph_risk_scores",
        "graph_risk_policy_versions",
        "graph_risk_policies",
        "graph_feature_snapshots",
        "graph_community_members",
        "graph_communities",
        "graph_detection_evidence",
        "graph_detection_results",
        "graph_detection_rule_versions",
        "graph_detection_rules",
        "graph_analytics_jobs",
        "graph_snapshots",
        "graph_sync_failures",
        "graph_sync_checkpoints",
        "graph_relationships",
        "graph_entities",
        "graph_schema_versions",
    ]:
        op.drop_table(tbl)
