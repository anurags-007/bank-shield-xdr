"""Phase 3 SIEM, Detection Rules, Alert Management, MITRE ATT&CK, TI, and Integrations.

Revision ID: 20261225_0003
Revises: 20261225_0002
Create Date: 2026-12-25 18:38:00+00:00
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261225_0003"
down_revision: str | Sequence[str] | None = "20261225_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Extend security_events while preserving all existing Phase 2 records
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.add_column(
            sa.Column(
                "source_type",
                sa.String(length=48),
                nullable=False,
                server_default="banking_app",
            )
        )
        batch_op.add_column(
            sa.Column(
                "source_name",
                sa.String(length=100),
                nullable=False,
                server_default="bankshield-core",
            )
        )
        batch_op.add_column(sa.Column("event_action", sa.String(length=80), nullable=True))
        batch_op.add_column(
            sa.Column(
                "event_outcome",
                sa.String(length=24),
                nullable=False,
                server_default="UNKNOWN",
            )
        )
        batch_op.add_column(
            sa.Column("ingestion_timestamp", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("destination_ip", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("employee_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("session_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("hostname", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("process_name", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("rule_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("dedup_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("raw_event_reference", sa.String(length=128), nullable=True)
        )
        batch_op.create_index("ix_security_events_dedup_hash", ["dedup_hash"], unique=False)
        batch_op.create_index("ix_security_events_source_type", ["source_type"], unique=False)

    op.create_table(
        "event_sources",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_name", sa.String(length=100), nullable=False),
        sa.Column("source_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("events_ingested", sa.Integer(), nullable=False),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("config_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_name"),
    )

    op.create_table(
        "event_ingestion_batches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_name", sa.String(length=100), nullable=False),
        sa.Column("total_received", sa.Integer(), nullable=False),
        sa.Column("accepted_count", sa.Integer(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("rejected_count", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_event_ingestion_batches_created_at",
        "event_ingestion_batches",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_event_ingestion_batches_source_name",
        "event_ingestion_batches",
        ["source_name"],
        unique=False,
    )

    op.create_table(
        "event_processing_checkpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("pipeline_name", sa.String(length=64), nullable=False),
        sa.Column("last_processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_event_id", sa.String(length=36), nullable=True),
        sa.Column("events_processed_total", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pipeline_name"),
    )

    op.create_table(
        "dead_letter_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_name", sa.String(length=100), nullable=False),
        sa.Column("raw_payload", sa.Text(), nullable=False),
        sa.Column("error_reason", sa.String(length=255), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("rule_format", sa.String(length=24), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("author", sa.String(length=100), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("required_sources_json", sa.Text(), nullable=False),
        sa.Column("conditions_json", sa.Text(), nullable=False),
        sa.Column("raw_definition", sa.Text(), nullable=False),
        sa.Column("time_window_seconds", sa.Integer(), nullable=False),
        sa.Column("threshold_count", sa.Integer(), nullable=False),
        sa.Column("group_by_fields_json", sa.Text(), nullable=False),
        sa.Column("allowlist_json", sa.Text(), nullable=False),
        sa.Column("false_positive_notes", sa.Text(), nullable=False),
        sa.Column("investigation_steps", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("is_critical_control", sa.Boolean(), nullable=False),
        sa.Column("telemetry_available", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_detection_rules_category", "detection_rules", ["category"], unique=False)
    op.create_index(
        "ix_detection_rules_is_enabled", "detection_rules", ["is_enabled"], unique=False
    )
    op.create_index("ix_detection_rules_rule_code", "detection_rules", ["rule_code"], unique=True)
    op.create_index("ix_detection_rules_severity", "detection_rules", ["severity"], unique=False)

    op.create_table(
        "detection_rule_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("conditions_json", sa.Text(), nullable=False),
        sa.Column("raw_definition", sa.Text(), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["changed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", "version", name="uq_rule_version"),
    )
    op.create_index(
        "ix_detection_rule_versions_rule_id", "detection_rule_versions", ["rule_id"], unique=False
    )

    op.create_table(
        "detection_rule_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("mode", sa.String(length=24), nullable=False),
        sa.Column("events_evaluated", sa.Integer(), nullable=False),
        sa.Column("matches_found", sa.Integer(), nullable=False),
        sa.Column("execution_ms", sa.Float(), nullable=False),
        sa.Column("executed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id",], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_detection_rule_executions_created_at",
        "detection_rule_executions",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_detection_rule_executions_rule_id",
        "detection_rule_executions",
        ["rule_id"],
        unique=False,
    )

    op.create_table(
        "security_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_code", sa.String(length=40), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=True),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("classification", sa.String(length=24), nullable=False),
        sa.Column("dedup_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("mitre_techniques_json", sa.Text(), nullable=False),
        sa.Column("investigation_recommendations", sa.Text(), nullable=False),
        sa.Column("related_account_ids_json", sa.Text(), nullable=False),
        sa.Column("related_transaction_ids_json", sa.Text(), nullable=False),
        sa.Column("related_device_ids_json", sa.Text(), nullable=False),
        sa.Column("related_user_ids_json", sa.Text(), nullable=False),
        sa.Column("is_suppressed", sa.Boolean(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 100", name="ck_alert_confidence"),
        sa.CheckConstraint("occurrence_count >= 1", name="ck_alert_occurrence_pos"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_alerts_alert_code", "security_alerts", ["alert_code"], unique=True)
    op.create_index(
        "ix_security_alerts_assigned_to_user_id",
        "security_alerts",
        ["assigned_to_user_id"],
        unique=False,
    )
    op.create_index("ix_security_alerts_created_at", "security_alerts", ["created_at"], unique=False)
    op.create_index(
        "ix_security_alerts_dedup", "security_alerts", ["dedup_fingerprint"], unique=False
    )
    op.create_index(
        "ix_security_alerts_last_seen_at", "security_alerts", ["last_seen_at"], unique=False
    )
    op.create_index("ix_security_alerts_rule_code", "security_alerts", ["rule_code"], unique=False)
    op.create_index(
        "ix_security_alerts_sev_status", "security_alerts", ["severity", "status"], unique=False
    )
    op.create_index("ix_security_alerts_severity", "security_alerts", ["severity"], unique=False)
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"], unique=False)

    op.create_table(
        "alert_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("security_event_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_role", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["security_event_id"], ["security_events.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("alert_id", "security_event_id", name="uq_alert_evidence_event"),
    )
    op.create_index("ix_alert_evidence_alert_id", "alert_evidence", ["alert_id"], unique=False)
    op.create_index(
        "ix_alert_evidence_security_event_id", "alert_evidence", ["security_event_id"], unique=False
    )

    op.create_table(
        "alert_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["author_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_notes_alert_id", "alert_notes", ["alert_id"], unique=False)

    op.create_table(
        "alert_assignments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["assigned_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_assignments_alert_id", "alert_assignments", ["alert_id"], unique=False)

    op.create_table(
        "alert_status_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("from_severity", sa.String(length=16), nullable=False),
        sa.Column("to_severity", sa.String(length=16), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["changed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_alert_status_history_alert_id", "alert_status_history", ["alert_id"], unique=False
    )

    op.create_table(
        "alert_suppressions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("field_name", sa.String(length=64), nullable=False),
        sa.Column("field_value", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_alert_suppressions_rule_code", "alert_suppressions", ["rule_code"], unique=False
    )

    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("indicator_type", sa.String(length=16), nullable=False),
        sa.Column("indicator_value", sa.String(length=255), nullable=False),
        sa.Column("threat_tag", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("indicator_type", "indicator_value", name="uq_ti_type_value"),
    )
    op.create_index(
        "ix_threat_indicators_indicator_type", "threat_indicators", ["indicator_type"], unique=False
    )
    op.create_index(
        "ix_threat_indicators_indicator_value",
        "threat_indicators",
        ["indicator_value"],
        unique=False,
    )

    op.create_table(
        "mitre_tactics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tactic_id", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("short_name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("attack_version", sa.String(length=16), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tactic_id"),
    )

    op.create_table(
        "mitre_techniques",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("technique_id", sa.String(length=24), nullable=False),
        sa.Column("parent_technique_id", sa.String(length=24), nullable=True),
        sa.Column("tactic_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("url", sa.String(length=255), nullable=False),
        sa.Column("attack_version", sa.String(length=16), nullable=False),
        sa.ForeignKeyConstraint(["tactic_id"], ["mitre_tactics.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_mitre_techniques_technique_id", "mitre_techniques", ["technique_id"], unique=True
    )

    op.create_table(
        "rule_mitre_mappings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=False),
        sa.Column("technique_id", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["technique_id"], ["mitre_techniques.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", "technique_id", name="uq_rule_mitre_map"),
    )
    op.create_index(
        "ix_rule_mitre_mappings_rule_id", "rule_mitre_mappings", ["rule_id"], unique=False
    )

    op.create_table(
        "integration_configurations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("integration_type", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("endpoint_url", sa.String(length=255), nullable=False),
        sa.Column("auth_mode", sa.String(length=32), nullable=False),
        sa.Column("verify_tls", sa.Boolean(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("config_json", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )

    op.create_table(
        "integration_health",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("integration_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False),
        sa.Column("last_error", sa.String(length=255), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["integration_id"], ["integration_configurations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("integration_id"),
    )

    op.create_table(
        "detection_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("metric_date", sa.String(length=16), nullable=False),
        sa.Column("events_processed", sa.Integer(), nullable=False),
        sa.Column("alerts_generated", sa.Integer(), nullable=False),
        sa.Column("alerts_deduplicated", sa.Integer(), nullable=False),
        sa.Column("avg_detection_ms", sa.Float(), nullable=False),
        sa.Column("true_positives", sa.Integer(), nullable=False),
        sa.Column("false_positives", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("metric_date"),
    )


def downgrade() -> None:
    op.drop_table("detection_metrics")
    op.drop_table("integration_health")
    op.drop_table("integration_configurations")
    op.drop_table("rule_mitre_mappings")
    op.drop_table("mitre_techniques")
    op.drop_table("mitre_tactics")
    op.drop_table("threat_indicators")
    op.drop_table("alert_suppressions")
    op.drop_table("alert_status_history")
    op.drop_table("alert_assignments")
    op.drop_table("alert_notes")
    op.drop_table("alert_evidence")
    op.drop_table("security_alerts")
    op.drop_table("detection_rule_executions")
    op.drop_table("detection_rule_versions")
    op.drop_table("detection_rules")
    op.drop_table("dead_letter_events")
    op.drop_table("event_processing_checkpoints")
    op.drop_table("event_ingestion_batches")
    op.drop_table("event_sources")
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.drop_index("ix_security_events_source_type")
        batch_op.drop_index("ix_security_events_dedup_hash")
        batch_op.drop_column("raw_event_reference")
        batch_op.drop_column("dedup_hash")
        batch_op.drop_column("rule_id")
        batch_op.drop_column("process_name")
        batch_op.drop_column("hostname")
        batch_op.drop_column("session_id")
        batch_op.drop_column("employee_id")
        batch_op.drop_column("destination_ip")
        batch_op.drop_column("ingestion_timestamp")
        batch_op.drop_column("event_outcome")
        batch_op.drop_column("event_action")
        batch_op.drop_column("source_name")
        batch_op.drop_column("source_type")
