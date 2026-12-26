"""Phase 8 Incident Response, SOAR Playbook Engine & Digital Forensics Vault.

Revision ID: 20261225_0008
Revises: 20261225_0007
Create Date: 2026-12-26 16:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261225_0008"
down_revision: str | Sequence[str] | None = "20261225_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_code", sa.String(length=40), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("disposition", sa.String(length=32), nullable=False),
        sa.Column("priority_score", sa.Float(), nullable=False),
        sa.Column("unified_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_confidence", sa.Float(), nullable=False),
        sa.Column("deterministic_control_locked", sa.Boolean(), nullable=False),
        sa.Column("primary_entity_type", sa.String(length=32), nullable=False),
        sa.Column("primary_entity_id", sa.String(length=128), nullable=False),
        sa.Column("nist_csf_function", sa.String(length=32), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("declared_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("supervisor_reviewer_id", sa.String(length=36), nullable=True),
        sa.Column("attempted_paise", sa.BigInteger(), nullable=False),
        sa.Column("executed_paise", sa.BigInteger(), nullable=False),
        sa.Column("pending_paise", sa.BigInteger(), nullable=False),
        sa.Column("held_paise", sa.BigInteger(), nullable=False),
        sa.Column("reversed_paise", sa.BigInteger(), nullable=False),
        sa.Column("confirmed_synthetic_loss_paise", sa.BigInteger(), nullable=False),
        sa.Column("simulated_prevented_loss_paise", sa.BigInteger(), nullable=False),
        sa.Column("simulated_recovered_paise", sa.BigInteger(), nullable=False),
        sa.Column("sla_ack_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sla_triage_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("triaged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("declared_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("contained_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recovered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "unified_risk_score >= 0 AND unified_risk_score <= 100", name="ck_inc_risk"
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["cyber_fraud_investigations.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["declared_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["supervisor_reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_code"),
    )
    op.create_index("ix_incidents_category", "incidents", ["category"])
    op.create_index("ix_incidents_created_at", "incidents", ["created_at"])
    op.create_index("ix_incidents_investigation_id", "incidents", ["investigation_id"])
    op.create_index("ix_incidents_primary_entity_id", "incidents", ["primary_entity_id"])
    op.create_index("ix_incidents_priority_score", "incidents", ["priority_score"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])

    op.create_table(
        "incident_status_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=False),
        sa.Column("to_status", sa.String(length=32), nullable=False),
        sa.Column("from_severity", sa.String(length=16), nullable=False),
        sa.Column("to_severity", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("evidence_ref", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_incident_status_history_incident_id", "incident_status_history", ["incident_id"]
    )

    op.create_table(
        "incident_assignments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assigned_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_assignments_incident_id", "incident_assignments", ["incident_id"])

    op.create_table(
        "incident_tasks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("task_code", sa.String(length=40), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("priority", sa.String(length=16), nullable=False),
        sa.Column("is_mandatory", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("required_evidence", sa.String(length=255), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("task_code"),
    )
    op.create_index("ix_incident_tasks_incident_id", "incident_tasks", ["incident_id"])

    op.create_table(
        "incident_task_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("task_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("note", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["task_id"], ["incident_tasks.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_task_history_task_id", "incident_task_history", ["task_id"])

    op.create_table(
        "incident_sla_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("ack_target_minutes", sa.Integer(), nullable=False),
        sa.Column("triage_target_minutes", sa.Integer(), nullable=False),
        sa.Column("contain_target_minutes", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("severity"),
    )

    op.create_table(
        "incident_sla_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("metric_name", sa.String(length=48), nullable=False),
        sa.Column("target_minutes", sa.Integer(), nullable=False),
        sa.Column("actual_minutes", sa.Float(), nullable=True),
        sa.Column("is_breached", sa.Boolean(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_sla_events_incident_id", "incident_sla_events", ["incident_id"])

    op.create_table(
        "incident_escalations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("escalated_to_role", sa.String(length=48), nullable=False),
        sa.Column("escalated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_incident_escalations_incident_id", "incident_escalations", ["incident_id"]
    )

    op.create_table(
        "incident_impact_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("unique_accounts_count", sa.Integer(), nullable=False),
        sa.Column("unique_transactions_count", sa.Integer(), nullable=False),
        sa.Column("attempted_paise", sa.BigInteger(), nullable=False),
        sa.Column("executed_paise", sa.BigInteger(), nullable=False),
        sa.Column("pending_paise", sa.BigInteger(), nullable=False),
        sa.Column("held_paise", sa.BigInteger(), nullable=False),
        sa.Column("reversed_paise", sa.BigInteger(), nullable=False),
        sa.Column("confirmed_synthetic_loss_paise", sa.BigInteger(), nullable=False),
        sa.Column("simulated_prevented_loss_paise", sa.BigInteger(), nullable=False),
        sa.Column("simulated_recovered_paise", sa.BigInteger(), nullable=False),
        sa.Column("network_related_exposure_paise", sa.BigInteger(), nullable=False),
        sa.Column("recovery_status", sa.String(length=32), nullable=False),
        sa.Column("breakdown_json", sa.Text(), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id"),
    )

    op.create_table(
        "soar_playbooks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("playbook_code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("active_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewer_user_id", sa.String(length=36), nullable=True),
        sa.Column("is_simulation_default", sa.Boolean(), nullable=False),
        sa.Column("max_concurrent_runs", sa.Integer(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("playbook_code"),
    )
    op.create_index("ix_soar_playbooks_status", "soar_playbooks", ["status"])

    op.create_table(
        "soar_playbook_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("definition_json", sa.Text(), nullable=False),
        sa.Column("definition_sha256", sa.String(length=64), nullable=False),
        sa.Column("validation_status", sa.String(length=24), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewer_user_id", sa.String(length=36), nullable=True),
        sa.Column("change_note", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("playbook_id", "version", name="uq_pb_version"),
    )
    op.create_index("ix_soar_playbook_versions_pb_id", "soar_playbook_versions", ["playbook_id"])

    op.create_table(
        "soar_playbook_steps",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("step_key", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("depends_on_json", sa.Text(), nullable=False),
        sa.Column("condition_expr", sa.String(length=120), nullable=True),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("max_retries", sa.Integer(), nullable=False),
        sa.Column("compensation_action", sa.String(length=64), nullable=True),
        sa.Column("params_json", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_soar_playbook_steps_pb_id", "soar_playbook_steps", ["playbook_id"])

    op.create_table(
        "soar_playbook_triggers",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("trigger_source", sa.String(length=48), nullable=False),
        sa.Column("min_severity", sa.String(length=16), nullable=False),
        sa.Column("min_confidence", sa.Float(), nullable=False),
        sa.Column("required_telemetry_json", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_soar_playbook_triggers_pb_id", "soar_playbook_triggers", ["playbook_id"])

    op.create_table(
        "soar_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_code", sa.String(length=40), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("playbook_code", sa.String(length=32), nullable=False),
        sa.Column("playbook_version", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("trigger_source", sa.String(length=48), nullable=False),
        sa.Column("is_dry_run", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("triggered_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("target_entity_type", sa.String(length=32), nullable=False),
        sa.Column("target_entity_id", sa.String(length=128), nullable=False),
        sa.Column("output_summary_json", sa.Text(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_code"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index("ix_soar_executions_incident_id", "soar_executions", ["incident_id"])
    op.create_index("ix_soar_executions_pb_code", "soar_executions", ["playbook_code"])
    op.create_index("ix_soar_executions_status", "soar_executions", ["status"])

    op.create_table(
        "soar_step_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("step_key", sa.String(length=48), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=80), nullable=False),
        sa.Column("result_json", sa.Text(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["execution_id"], ["soar_executions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_id", "step_key", name="uq_soar_exec_step"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index("ix_soar_step_exec_execution_id", "soar_step_executions", ["execution_id"])

    op.create_table(
        "soar_job_queue",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("worker_id", sa.String(length=64), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["soar_executions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_id"),
    )
    op.create_index("ix_soar_job_queue_status", "soar_job_queue", ["status"])

    op.create_table(
        "soar_worker_leases",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("worker_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("jobs_processed", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("worker_id"),
    )

    op.create_table(
        "soar_execution_checkpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("last_completed_step", sa.String(length=48), nullable=True),
        sa.Column("checkpoint_state_json", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["soar_executions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_id"),
    )

    op.create_table(
        "soar_dead_letter_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "response_action_requests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("request_code", sa.String(length=40), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_entity_type", sa.String(length=32), nullable=False),
        sa.Column("target_entity_id", sa.String(length=128), nullable=False),
        sa.Column("params_json", sa.Text(), nullable=False),
        sa.Column("params_sha256", sa.String(length=64), nullable=False),
        sa.Column("evidence_refs_json", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("justification", sa.String(length=255), nullable=False),
        sa.Column("expected_impact", sa.String(length=255), nullable=False),
        sa.Column("required_approver_role", sa.String(length=48), nullable=False),
        sa.Column("reversibility", sa.String(length=32), nullable=False),
        sa.Column("compensation_plan", sa.String(length=255), nullable=False),
        sa.Column("policy_decision", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["soar_executions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
        sa.UniqueConstraint("request_code"),
    )
    op.create_index(
        "ix_response_action_requests_action_type", "response_action_requests", ["action_type"]
    )
    op.create_index(
        "ix_response_action_requests_incident_id", "response_action_requests", ["incident_id"]
    )

    op.create_table(
        "response_action_approvals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("approver_user_id", sa.String(length=36), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=False),
        sa.Column("mfa_stepup_verified", sa.Boolean(), nullable=False),
        sa.Column("approved_params_sha256", sa.String(length=64), nullable=False),
        sa.Column("comments", sa.String(length=255), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approver_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["request_id"], ["response_action_requests.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_response_action_approvals_req_id", "response_action_approvals", ["request_id"]
    )

    op.create_table(
        "response_action_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("executed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("approval_id", sa.String(length=36), nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("preconditions_json", sa.Text(), nullable=False),
        sa.Column("actual_effect_json", sa.Text(), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["request_id"], ["response_action_requests.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id"),
    )

    op.create_table(
        "response_action_verifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("action_execution_id", sa.String(length=36), nullable=False),
        sa.Column("verified_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("expected_state", sa.String(length=64), nullable=False),
        sa.Column("observed_state", sa.String(length=64), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.String(length=255), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["action_execution_id"], ["response_action_executions.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_response_action_verif_exec_id",
        "response_action_verifications",
        ["action_execution_id"],
    )

    op.create_table(
        "response_compensations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("request_id", sa.String(length=36), nullable=False),
        sa.Column("compensated_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("compensation_outcome", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["request_id"], ["response_action_requests.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_response_compensations_req_id", "response_compensations", ["request_id"]
    )

    op.create_table(
        "response_policy_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_code", sa.String(length=48), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("rules_json", sa.Text(), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "forensic_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("evidence_code", sa.String(length=40), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("evidence_type", sa.String(length=48), nullable=False),
        sa.Column("original_source", sa.String(length=120), nullable=False),
        sa.Column("collection_method", sa.String(length=48), nullable=False),
        sa.Column("collector_identity", sa.String(length=128), nullable=False),
        sa.Column("file_name", sa.String(length=180), nullable=False),
        sa.Column("media_type", sa.String(length=80), nullable=False),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("sha1_legacy", sa.String(length=40), nullable=True),
        sa.Column("md5_legacy", sa.String(length=32), nullable=True),
        sa.Column("storage_key", sa.String(length=128), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("access_policy", sa.String(length=48), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        sa.Column("legal_hold", sa.Boolean(), nullable=False),
        sa.Column("integrity_status", sa.String(length=24), nullable=False),
        sa.Column("static_analysis_json", sa.Text(), nullable=False),
        sa.Column("original_event_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("evidence_code"),
        sa.UniqueConstraint("storage_key"),
    )
    op.create_index(
        "ix_forensic_ev_inc_type", "forensic_evidence", ["incident_id", "evidence_type"]
    )
    op.create_index("ix_forensic_evidence_sha256", "forensic_evidence", ["sha256_hash"])

    op.create_table(
        "forensic_evidence_derivatives",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("parent_evidence_id", sa.String(length=36), nullable=False),
        sa.Column("derivative_type", sa.String(length=48), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["parent_evidence_id"], ["forensic_evidence.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_forensic_ev_deriv_parent_id", "forensic_evidence_derivatives", ["parent_evidence_id"]
    )

    op.create_table(
        "evidence_custody_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("sequence_no", sa.Integer(), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_identity", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("prev_custody_id", sa.String(length=36), nullable=True),
        sa.Column("prev_record_hash", sa.String(length=64), nullable=False),
        sa.Column("current_record_hash", sa.String(length=64), nullable=False),
        sa.Column("verification_result", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["forensic_evidence.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_evidence_custody_evidence_id", "evidence_custody_records", ["evidence_id"]
    )

    op.create_table(
        "evidence_integrity_checks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("checked_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("expected_sha256", sa.String(length=64), nullable=False),
        sa.Column("observed_sha256", sa.String(length=64), nullable=False),
        sa.Column("custody_chain_valid", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["forensic_evidence.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_evidence_integrity_checks_ev_id", "evidence_integrity_checks", ["evidence_id"]
    )

    op.create_table(
        "evidence_access_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=False),
        sa.Column("access_type", sa.String(length=32), nullable=False),
        sa.Column("outcome", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["forensic_evidence.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evidence_access_logs_ev_id", "evidence_access_logs", ["evidence_id"])

    op.create_table(
        "evidence_retention_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_code", sa.String(length=48), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        sa.Column("auto_dispose_allowed", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_code"),
    )

    op.create_table(
        "evidence_legal_holds",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("hold_reason", sa.String(length=255), nullable=False),
        sa.Column("placed_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["forensic_evidence.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evidence_legal_holds_ev_id", "evidence_legal_holds", ["evidence_id"])

    op.create_table(
        "evidence_export_packages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("package_code", sa.String(length=40), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("exported_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("storage_key", sa.String(length=128), nullable=False),
        sa.Column("package_sha256", sa.String(length=64), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("manifest_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("package_code"),
    )
    op.create_index(
        "ix_evidence_export_packages_inc_id", "evidence_export_packages", ["incident_id"]
    )

    op.create_table(
        "incident_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("report_code", sa.String(length=40), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("report_type", sa.String(length=48), nullable=False),
        sa.Column("report_format", sa.String(length=16), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=False),
        sa.Column("storage_key", sa.String(length=128), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("redaction_applied", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_code"),
    )
    op.create_index("ix_incident_reports_incident_id", "incident_reports", ["incident_id"])

    op.create_table(
        "incident_root_cause_analyses",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("initial_detection_source", sa.String(length=64), nullable=False),
        sa.Column("confirmed_root_cause", sa.Text(), nullable=False),
        sa.Column("suspected_root_cause", sa.Text(), nullable=False),
        sa.Column("contributing_factors_json", sa.Text(), nullable=False),
        sa.Column("control_failures_json", sa.Text(), nullable=False),
        sa.Column("five_whys_json", sa.Text(), nullable=False),
        sa.Column("corrective_actions_json", sa.Text(), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id"),
    )

    op.create_table(
        "post_incident_reviews",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("what_happened", sa.Text(), nullable=False),
        sa.Column("what_worked", sa.Text(), nullable=False),
        sa.Column("what_failed", sa.Text(), nullable=False),
        sa.Column("lessons_learned_json", sa.Text(), nullable=False),
        sa.Column("supervisor_reviewer_id", sa.String(length=36), nullable=True),
        sa.Column("approved_for_tuning", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id"),
    )

    op.create_table(
        "corrective_action_items",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("target_domain", sa.String(length=48), nullable=False),
        sa.Column("recommendation", sa.String(length=255), nullable=False),
        sa.Column("owner_user_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_corrective_action_items_inc_id", "corrective_action_items", ["incident_id"]
    )

    op.create_table(
        "response_notifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("recipient_role", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("message_redacted", sa.String(length=255), nullable=False),
        sa.Column("dedup_key", sa.String(length=64), nullable=False),
        sa.Column("sink_mode", sa.String(length=24), nullable=False),
        sa.Column("is_read", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("dedup_key"),
    )
    op.create_index(
        "ix_response_notifications_inc_id", "response_notifications", ["incident_id"]
    )

    op.create_table(
        "soar_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("benchmark_code", sa.String(length=40), nullable=False),
        sa.Column("incidents_count", sa.Integer(), nullable=False),
        sa.Column("executions_count", sa.Integer(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("wall_clock_seconds", sa.Float(), nullable=False),
        sa.Column("cpu_seconds", sa.Float(), nullable=False),
        sa.Column("peak_memory_mb", sa.Float(), nullable=False),
        sa.Column("incident_p95_ms", sa.Float(), nullable=False),
        sa.Column("approval_p95_ms", sa.Float(), nullable=False),
        sa.Column("queue_throughput_eps", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("benchmark_code"),
    )


def downgrade() -> None:
    for tbl in (
        "soar_metrics",
        "response_notifications",
        "corrective_action_items",
        "post_incident_reviews",
        "incident_root_cause_analyses",
        "incident_reports",
        "evidence_export_packages",
        "evidence_legal_holds",
        "evidence_retention_policies",
        "evidence_access_logs",
        "evidence_integrity_checks",
        "evidence_custody_records",
        "forensic_evidence_derivatives",
        "forensic_evidence",
        "response_policy_versions",
        "response_compensations",
        "response_action_verifications",
        "response_action_executions",
        "response_action_approvals",
        "response_action_requests",
        "soar_dead_letter_records",
        "soar_execution_checkpoints",
        "soar_worker_leases",
        "soar_job_queue",
        "soar_step_executions",
        "soar_executions",
        "soar_playbook_triggers",
        "soar_playbook_steps",
        "soar_playbook_versions",
        "soar_playbooks",
        "incident_impact_assessments",
        "incident_escalations",
        "incident_sla_events",
        "incident_sla_policies",
        "incident_task_history",
        "incident_tasks",
        "incident_assignments",
        "incident_status_history",
        "incidents",
    ):
        op.drop_table(tbl)
