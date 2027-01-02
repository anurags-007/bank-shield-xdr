"""Phase 3 SIEM, Detection Rules, Alert Management, MITRE ATT&CK, TI, and Integration models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class EventSource(Base):
    __tablename__ = "event_sources"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    events_ingested: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EventIngestionBatch(Base):
    __tablename__ = "event_ingestion_batches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    total_received: Mapped[int] = mapped_column(Integer, nullable=False)
    accepted_count: Mapped[int] = mapped_column(Integer, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class EventProcessingCheckpoint(Base):
    __tablename__ = "event_processing_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    pipeline_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    last_processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    events_processed_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class DeadLetterEvent(Base):
    __tablename__ = "dead_letter_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    error_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    rule_code: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    rule_format: Mapped[str] = mapped_column(String(24), default="YAML", nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    author: Mapped[str] = mapped_column(String(100), default="BANK-SHIELD Detection Team")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    required_sources_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    conditions_json: Mapped[str] = mapped_column(Text, nullable=False)
    raw_definition: Mapped[str] = mapped_column(Text, nullable=False)
    time_window_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    threshold_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    group_by_fields_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    allowlist_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    false_positive_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    investigation_steps: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    is_critical_control: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    telemetry_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )

    mitre_mappings: Mapped[list["RuleMitreMapping"]] = relationship(
        back_populates="rule", cascade="all, delete-orphan"
    )


class DetectionRuleVersion(Base):
    __tablename__ = "detection_rule_versions"
    __table_args__ = (UniqueConstraint("rule_id", "version", name="uq_rule_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    conditions_json: Mapped[str] = mapped_column(Text, nullable=False)
    raw_definition: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    change_reason: Mapped[str] = mapped_column(String(255), default="Initial version")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class DetectionRuleExecution(Base):
    __tablename__ = "detection_rule_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(String(24), default="LIVE", nullable=False)
    events_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    matches_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    execution_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    executed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="ck_alert_confidence"),
        CheckConstraint("occurrence_count >= 1", name="ck_alert_occurrence_pos"),
        Index("ix_security_alerts_sev_status", "severity", "status"),
        Index("ix_security_alerts_dedup", "dedup_fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    alert_code: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="NEW", nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(24), default="UNCLASSIFIED", nullable=False)
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    mitre_techniques_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    investigation_recommendations: Mapped[str] = mapped_column(Text, default="", nullable=False)
    related_account_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_transaction_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_device_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_user_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_suppressed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class AlertEvidence(Base):
    __tablename__ = "alert_evidence"
    __table_args__ = (
        UniqueConstraint("alert_id", "security_event_id", name="uq_alert_evidence_event"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    security_event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_role: Mapped[str] = mapped_column(String(32), default="MATCHED_EVENT", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AlertNote(Base):
    __tablename__ = "alert_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AlertAssignment(Base):
    __tablename__ = "alert_assignments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    assigned_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AlertStatusHistory(Base):
    __tablename__ = "alert_status_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    from_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    to_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AlertSuppression(Base):
    __tablename__ = "alert_suppressions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    field_name: Mapped[str] = mapped_column(String(64), nullable=False)
    field_value: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "indicator_value", name="uq_ti_type_value"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    threat_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="LOCAL_SYNTHETIC_TI", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class MitreTactic(Base):
    __tablename__ = "mitre_tactics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    tactic_id: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    short_name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    attack_version: Mapped[str] = mapped_column(String(16), default="16.1", nullable=False)


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    technique_id: Mapped[str] = mapped_column(String(24), unique=True, nullable=False, index=True)
    parent_technique_id: Mapped[str | None] = mapped_column(String(24), nullable=True)
    tactic_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mitre_tactics.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    url: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    attack_version: Mapped[str] = mapped_column(String(16), default="16.1", nullable=False)


class RuleMitreMapping(Base):
    __tablename__ = "rule_mitre_mappings"
    __table_args__ = (UniqueConstraint("rule_id", "technique_id", name="uq_rule_mitre_map"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True
    )
    technique_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mitre_techniques.id", ondelete="CASCADE"), nullable=False
    )

    rule: Mapped[DetectionRule] = relationship(back_populates="mitre_mappings")
    technique: Mapped[MitreTechnique] = relationship()


class IntegrationConfiguration(Base):
    __tablename__ = "integration_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    integration_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    endpoint_url: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    auth_mode: Mapped[str] = mapped_column(String(32), default="ENV_SECRET", nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class IntegrationHealth(Base):
    __tablename__ = "integration_health"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    integration_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("integration_configurations.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(24), default="NOT_CONFIGURED", nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class DetectionMetric(Base):
    __tablename__ = "detection_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    metric_date: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    events_processed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts_deduplicated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    avg_detection_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    true_positives: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    false_positives: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
