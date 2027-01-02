"""Phase 8 Incident Response, SOAR Playbook Engine & Digital Forensics Models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "unified_risk_score >= 0 AND unified_risk_score <= 100", name="ck_inc_risk"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    incident_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    investigation_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="NEW", nullable=False, index=True)
    disposition: Mapped[str] = mapped_column(String(32), default="SUSPECTED", nullable=False)
    priority_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False, index=True)
    unified_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    deterministic_control_locked: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    primary_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    primary_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    nist_csf_function: Mapped[str] = mapped_column(String(32), default="RS.MA", nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    declared_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    supervisor_reviewer_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    attempted_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    executed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    pending_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    held_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    reversed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    confirmed_synthetic_loss_paise: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    simulated_prevented_loss_paise: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    simulated_recovered_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sla_ack_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_triage_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    declared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    contained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class IncidentStatusHistory(Base):
    __tablename__ = "incident_status_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(32), nullable=False)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    from_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    to_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    evidence_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentAssignment(Base):
    __tablename__ = "incident_assignments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_by_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentTask(Base):
    __tablename__ = "incident_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    priority: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    required_evidence: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentTaskHistory(Base):
    __tablename__ = "incident_task_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incident_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentSlaPolicy(Base):
    __tablename__ = "incident_sla_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    severity: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    ack_target_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    triage_target_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    contain_target_minutes: Mapped[int] = mapped_column(Integer, default=120, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class IncidentSlaEvent(Base):
    __tablename__ = "incident_sla_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    metric_name: Mapped[str] = mapped_column(String(48), nullable=False)
    target_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    actual_minutes: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_breached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentEscalation(Base):
    __tablename__ = "incident_escalations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    escalated_to_role: Mapped[str] = mapped_column(String(48), nullable=False)
    escalated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentImpactAssessment(Base):
    __tablename__ = "incident_impact_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    unique_accounts_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_transactions_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attempted_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    executed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    pending_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    held_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    reversed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    confirmed_synthetic_loss_paise: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    simulated_prevented_loss_paise: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    simulated_recovered_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    network_related_exposure_paise: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    recovery_status: Mapped[str] = mapped_column(String(32), default="UNRESOLVED", nullable=False)
    breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SoarPlaybook(Base):
    __tablename__ = "soar_playbooks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    playbook_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    active_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="DRAFT", nullable=False, index=True)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    is_simulation_default: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_concurrent_runs: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class SoarPlaybookVersion(Base):
    __tablename__ = "soar_playbook_versions"
    __table_args__ = (UniqueConstraint("playbook_id", "version", name="uq_pb_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    definition_json: Mapped[str] = mapped_column(Text, nullable=False)
    definition_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(24), default="VALID", nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    change_note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SoarPlaybookStep(Base):
    __tablename__ = "soar_playbook_steps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    step_key: Mapped[str] = mapped_column(String(48), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    depends_on_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    condition_expr: Mapped[str | None] = mapped_column(String(120), nullable=True)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    compensation_action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)


class SoarPlaybookTrigger(Base):
    __tablename__ = "soar_playbook_triggers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    trigger_source: Mapped[str] = mapped_column(String(48), nullable=False)
    min_severity: Mapped[str] = mapped_column(String(16), default="HIGH", nullable=False)
    min_confidence: Mapped[float] = mapped_column(Float, default=0.6, nullable=False)
    required_telemetry_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class SoarExecution(Base):
    __tablename__ = "soar_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="RESTRICT"), nullable=False
    )
    playbook_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    playbook_version: Mapped[int] = mapped_column(Integer, nullable=False)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    investigation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    trigger_source: Mapped[str] = mapped_column(String(48), nullable=False)
    is_dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", nullable=False, index=True)
    triggered_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    output_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SoarStepExecution(Base):
    __tablename__ = "soar_step_executions"
    __table_args__ = (UniqueConstraint("execution_id", "step_key", name="uq_soar_exec_step"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_executions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    step_key: Mapped[str] = mapped_column(String(48), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="QUEUED", nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    result_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SoarJobQueue(Base):
    __tablename__ = "soar_job_queue"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("soar_executions.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(24), default="QUEUED", nullable=False, index=True)
    priority: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    worker_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SoarWorkerLease(Base):
    __tablename__ = "soar_worker_leases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    worker_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    last_heartbeat_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    jobs_processed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class SoarExecutionCheckpoint(Base):
    __tablename__ = "soar_execution_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("soar_executions.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    last_completed_step: Mapped[str | None] = mapped_column(String(48), nullable=True)
    checkpoint_state_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class SoarDeadLetterRecord(Base):
    __tablename__ = "soar_dead_letter_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponseActionRequest(Base):
    __tablename__ = "response_action_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    request_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    execution_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("soar_executions.id", ondelete="SET NULL"), nullable=True
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    params_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    justification: Mapped[str] = mapped_column(String(255), nullable=False)
    expected_impact: Mapped[str] = mapped_column(String(255), nullable=False)
    required_approver_role: Mapped[str] = mapped_column(
        String(48), default="soc_manager", nullable=False
    )
    reversibility: Mapped[str] = mapped_column(String(32), default="REVERSIBLE", nullable=False)
    compensation_plan: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    policy_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING_APPROVAL", nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    idempotency_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponseActionApproval(Base):
    __tablename__ = "response_action_approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    request_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("response_action_requests.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    approver_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    mfa_stepup_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_params_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    comments: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponseActionExecution(Base):
    __tablename__ = "response_action_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    request_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("response_action_requests.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    executed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approval_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    preconditions_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    actual_effect_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponseActionVerification(Base):
    __tablename__ = "response_action_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    action_execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("response_action_executions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    verified_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expected_state: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_state: Mapped[str] = mapped_column(String(64), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponseCompensation(Base):
    __tablename__ = "response_compensations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    request_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("response_action_requests.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    compensated_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    compensation_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ResponsePolicyVersion(Base):
    __tablename__ = "response_policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(48), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    rules_json: Mapped[str] = mapped_column(Text, nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ForensicEvidence(Base):
    __tablename__ = "forensic_evidence"
    __table_args__ = (Index("ix_forensic_ev_inc_type", "incident_id", "evidence_type"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    evidence_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False)
    original_source: Mapped[str] = mapped_column(String(120), nullable=False)
    collection_method: Mapped[str] = mapped_column(String(48), nullable=False)
    collector_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    file_name: Mapped[str] = mapped_column(String(180), nullable=False)
    media_type: Mapped[str] = mapped_column(
        String(80), default="application/octet-stream", nullable=False
    )
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sha1_legacy: Mapped[str | None] = mapped_column(String(40), nullable=True)
    md5_legacy: Mapped[str | None] = mapped_column(String(32), nullable=True)
    storage_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    classification: Mapped[str] = mapped_column(
        String(32), default="RESTRICTED_SOC", nullable=False
    )
    access_policy: Mapped[str] = mapped_column(String(48), default="FORENSICS_RBAC", nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    integrity_status: Mapped[str] = mapped_column(String(24), default="VERIFIED", nullable=False)
    static_analysis_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    original_event_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ForensicEvidenceDerivative(Base):
    __tablename__ = "forensic_evidence_derivatives"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    parent_evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    derivative_type: Mapped[str] = mapped_column(String(48), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceCustodyRecord(Base):
    __tablename__ = "evidence_custody_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    prev_custody_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    prev_record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verification_result: Mapped[str] = mapped_column(String(24), default="VALID", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceIntegrityCheck(Base):
    __tablename__ = "evidence_integrity_checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    checked_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expected_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    custody_chain_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceAccessLog(Base):
    __tablename__ = "evidence_access_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    access_type: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceRetentionPolicy(Base):
    __tablename__ = "evidence_retention_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    auto_dispose_allowed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class EvidenceLegalHold(Base):
    __tablename__ = "evidence_legal_holds"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hold_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    placed_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceExportPackage(Base):
    __tablename__ = "evidence_export_packages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    package_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    exported_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(128), nullable=False)
    package_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    report_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_type: Mapped[str] = mapped_column(String(48), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    author_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(128), nullable=False)
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    redaction_applied: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IncidentRootCauseAnalysis(Base):
    __tablename__ = "incident_root_cause_analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    initial_detection_source: Mapped[str] = mapped_column(String(64), nullable=False)
    confirmed_root_cause: Mapped[str] = mapped_column(Text, default="", nullable=False)
    suspected_root_cause: Mapped[str] = mapped_column(Text, default="", nullable=False)
    contributing_factors_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    control_failures_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    five_whys_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    corrective_actions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    author_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class PostIncidentReview(Base):
    __tablename__ = "post_incident_reviews"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    what_happened: Mapped[str] = mapped_column(Text, nullable=False)
    what_worked: Mapped[str] = mapped_column(Text, default="", nullable=False)
    what_failed: Mapped[str] = mapped_column(Text, default="", nullable=False)
    lessons_learned_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    supervisor_reviewer_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_for_tuning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrectiveActionItem(Base):
    __tablename__ = "corrective_action_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_domain: Mapped[str] = mapped_column(String(48), nullable=False)
    recommendation: Mapped[str] = mapped_column(String(255), nullable=False)
    owner_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseNotification(Base):
    __tablename__ = "response_notifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    recipient_role: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message_redacted: Mapped[str] = mapped_column(String(255), nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    sink_mode: Mapped[str] = mapped_column(String(24), default="IN_APP_LOCAL", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SoarMetric(Base):
    __tablename__ = "soar_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    benchmark_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    incidents_count: Mapped[int] = mapped_column(Integer, nullable=False)
    executions_count: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False)
    wall_clock_seconds: Mapped[float] = mapped_column(Float, nullable=False)
    cpu_seconds: Mapped[float] = mapped_column(Float, nullable=False)
    peak_memory_mb: Mapped[float] = mapped_column(Float, nullable=False)
    incident_p95_ms: Mapped[float] = mapped_column(Float, nullable=False)
    approval_p95_ms: Mapped[float] = mapped_column(Float, nullable=False)
    queue_throughput_eps: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
