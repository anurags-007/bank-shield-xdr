"""Phase 7 SQLAlchemy models for Unified Cyber-Fraud Correlation, Risk & Investigations."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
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


class UnifiedSecuritySignal(Base):
    __tablename__ = "unified_security_signals"
    __table_args__ = (
        Index("ix_uss_occurred_cat", "occurred_at", "signal_category"),
        Index("ix_uss_root_event", "root_event_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    signal_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0.0", nullable=False)
    source_module: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    source_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    detection_rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detection_rule_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    signal_category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    ingestion_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    processing_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    event_to_process_lag_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    customer_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    bank_account_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    transaction_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    employee_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    device_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    session_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    endpoint_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    api_client_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    entity_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_graph_entities_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    data_freshness_score: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    evidence_quality_score: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    causation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    root_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    dedup_fingerprint: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    signal_status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False)


class SignalEntityLink(Base):
    __tablename__ = "signal_entity_links"
    __table_args__ = (
        UniqueConstraint(
            "source_entity_type",
            "source_entity_id",
            "target_entity_type",
            "target_entity_id",
            "relationship_type",
            name="uq_cross_domain_entity_link",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False)
    source_system: Mapped[str] = mapped_column(String(48), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    is_inferred: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verification_status: Mapped[str] = mapped_column(
        String(32), default="CONFIRMED", nullable=False
    )
    supporting_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class EvidenceDependencyGroup(Base):
    __tablename__ = "evidence_dependency_groups"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    group_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    root_event_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    primary_signal_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    member_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    source_reliability: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    effective_weight_cap: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceLineage(Base):
    __tablename__ = "evidence_lineage"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    dependency_group_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence_dependency_groups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    signal_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("unified_security_signals.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    parent_signal_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    root_event_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    is_derived_duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    lineage_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    provenance_note: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationRule(Base):
    __tablename__ = "correlation_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False, index=True)
    family: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    required_sources_json: Mapped[str] = mapped_column(Text, nullable=False)
    required_entities_json: Mapped[str] = mapped_column(Text, nullable=False)
    correlation_logic_json: Mapped[str] = mapped_column(Text, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    min_independent_evidence: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    sequence_ordered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    base_confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    false_positive_notes: Mapped[str] = mapped_column(Text, nullable=False)
    mitre_techniques_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    financial_crime_context: Mapped[str] = mapped_column(String(255), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    telemetry_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationRuleVersion(Base):
    __tablename__ = "correlation_rule_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_rules.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    correlation_logic_json: Mapped[str] = mapped_column(Text, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    min_independent_evidence: Mapped[int] = mapped_column(Integer, nullable=False)
    change_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationRuleExecution(Base):
    __tablename__ = "correlation_rule_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_rules.id", ondelete="CASCADE"), nullable=False
    )
    signals_evaluated: Mapped[int] = mapped_column(Integer, nullable=False)
    matches_produced: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationProcessingCheckpoint(Base):
    __tablename__ = "correlation_processing_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    pipeline_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    last_watermark_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    signals_processed_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_job_code: Mapped[str | None] = mapped_column(String(48), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="HEALTHY", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class CorrelationMatch(Base):
    __tablename__ = "correlation_matches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    match_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_rules.id", ondelete="CASCADE"), nullable=False
    )
    rule_code: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    rule_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    primary_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    primary_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    match_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    independent_groups_count: Mapped[int] = mapped_column(Integer, nullable=False)
    late_events_included: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    investigation_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    first_signal_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_signal_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    matched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class CorrelationMatchSignal(Base):
    __tablename__ = "correlation_match_signals"
    __table_args__ = (UniqueConstraint("match_id", "signal_id", name="uq_corr_match_signal"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    match_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_matches.id", ondelete="CASCADE"), nullable=False
    )
    signal_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("unified_security_signals.id", ondelete="CASCADE"), nullable=False
    )


class UnifiedRiskPolicy(Base):
    __tablename__ = "unified_risk_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="DRAFT", nullable=False)
    active_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    shadow_eval_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class UnifiedRiskPolicyVersion(Base):
    __tablename__ = "unified_risk_policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("unified_risk_policies.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    change_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CyberFraudInvestigation(Base):
    __tablename__ = "cyber_fraud_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    unified_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_tier: Mapped[str] = mapped_column(String(24), default="MEDIUM", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="NEW", nullable=False, index=True)
    classification: Mapped[str | None] = mapped_column(String(48), nullable=True)
    primary_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    primary_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    correlation_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    estimated_exposure_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    independent_groups_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    duplicate_alerts_consolidated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hard_control_decision: Mapped[str] = mapped_column(String(40), default="REVIEW", nullable=False)
    soar_recommendations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class UnifiedRiskAssessment(Base):
    __tablename__ = "unified_risk_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    assessment_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    target_entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_entity_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    investigation_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="SET NULL"),
        nullable=True,
    )
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    unified_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_tier: Mapped[str] = mapped_column(String(24), nullable=False)
    hard_control_decision: Mapped[str] = mapped_column(String(40), nullable=False)
    independent_evidence_groups: Mapped[int] = mapped_column(Integer, nullable=False)
    duplicate_evidence_removed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    missing_telemetry_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    contradictory_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    contextual_adjustments_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    legit_alternatives_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    explanation_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class UnifiedRiskContribution(Base):
    __tablename__ = "unified_risk_contributions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("unified_risk_assessments.id", ondelete="CASCADE"), nullable=False
    )
    dimension: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_score: Mapped[float] = mapped_column(Float, nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    weighted_contribution: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    freshness_factor: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)


class InvestigationEntity(Base):
    __tablename__ = "investigation_entities"
    __table_args__ = (
        UniqueConstraint("investigation_id", "entity_type", "entity_id", name="uq_inv_entity"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    role_in_case: Mapped[str] = mapped_column(String(32), default="RELATED", nullable=False)


class InvestigationSignal(Base):
    __tablename__ = "investigation_signals"
    __table_args__ = (UniqueConstraint("investigation_id", "signal_id", name="uq_inv_signal"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    signal_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("unified_security_signals.id", ondelete="CASCADE"),
        nullable=False,
    )


class InvestigationEvidence(Base):
    __tablename__ = "investigation_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reference_id: Mapped[str] = mapped_column(String(128), nullable=False)
    root_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InvestigationTimeline(Base):
    __tablename__ = "investigation_timelines"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    source_module: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    stage_label: Mapped[str] = mapped_column(String(64), nullable=False)
    is_inferred_stage: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    observed_activity: Mapped[str] = mapped_column(String(255), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    author_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InvestigationAssignment(Base):
    __tablename__ = "investigation_assignments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    assigned_to_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    assigned_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InvestigationStatusHistory(Base):
    __tablename__ = "investigation_status_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    classification: Mapped[str | None] = mapped_column(String(48), nullable=True)
    actor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InvestigationRelationship(Base):
    __tablename__ = "investigation_relationships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
    )
    relationship_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InvestigationFeedback(Base):
    __tablename__ = "investigation_feedback"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    decision: Mapped[str] = mapped_column(String(48), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    reviewer_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    approved_for_tuning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FinancialExposureAssessment(Base):
    __tablename__ = "financial_exposure_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cyber_fraud_investigations.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    total_suspicious_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    executed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    pending_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    held_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    reversed_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    related_balance_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    graph_connected_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    unique_account_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_txn_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    txn_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationJob(Base):
    __tablename__ = "correlation_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    signals_ingested: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    matches_created: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    investigations_created_or_updated: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationMetric(Base):
    __tablename__ = "correlation_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_jobs.id", ondelete="CASCADE"), nullable=False
    )
    variant: Mapped[str] = mapped_column(String(64), nullable=False)
    seed: Mapped[int] = mapped_column(Integer, nullable=False)
    precision: Mapped[float] = mapped_column(Float, nullable=False)
    recall: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    fpr: Mapped[float] = mapped_column(Float, nullable=False)
    consolidation_ratio: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    p95_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class CorrelationDeadLetterRecord(Base):
    __tablename__ = "correlation_dead_letter_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_module: Mapped[str] = mapped_column(String(40), nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    error_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SavedHuntQuery(Base):
    __tablename__ = "saved_hunt_queries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    org_id: Mapped[str] = mapped_column(
        String(36), default="default-org", index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    query_params_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
