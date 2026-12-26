"""Phase 6 SQLAlchemy models for UEBA, ATO, Insider Threat, API, Network, Endpoint, Vuln & TI."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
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


class SecurityEntityProfile(Base):
    __tablename__ = "security_entity_profiles"
    __table_args__ = (
        UniqueConstraint("entity_type", "external_id", name="uq_sec_entity_type_ext"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    display_label: Mapped[str] = mapped_column(String(160), nullable=False)
    role_or_category: Mapped[str] = mapped_column(String(64), default="GENERAL", nullable=False)
    department: Mapped[str] = mapped_column(String(64), default="BANKING_SIM", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    activity_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    associated_alert_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    baseline_reference_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    latest_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    latest_risk_tier: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    risk_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    data_freshness_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class EntityRiskPolicy(Base):
    __tablename__ = "entity_risk_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    active_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    auto_actions_disabled_note: Mapped[str] = mapped_column(
        String(255),
        default="Automatic permanent suspension disabled; analyst review required.",
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class EntityRiskPolicyVersion(Base):
    __tablename__ = "entity_risk_policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("entity_risk_policies.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    change_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EntityRiskScore(Base):
    __tablename__ = "entity_risk_scores"
    __table_args__ = (
        Index("ix_entity_risk_scores_profile_ts", "entity_profile_id", "assessed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    ato_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ueba_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    insider_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    api_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    network_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    endpoint_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    threat_intel_component: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    contributing_factors_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    legit_alternatives_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    recommended_actions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    observation_window_hours: Mapped[int] = mapped_column(Integer, default=168, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class BehaviouralBaseline(Base):
    __tablename__ = "behavioural_baselines"
    __table_args__ = (
        UniqueConstraint("entity_profile_id", "domain", name="uq_baseline_entity_domain"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    domain: Mapped[str] = mapped_column(String(32), nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    learning_period_days: Mapped[int] = mapped_column(Integer, default=14, nullable=False)
    min_samples_required: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    incident_excluded_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_cold_start: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    drift_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    baseline_stats_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class BaselineVersion(Base):
    __tablename__ = "baseline_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    baseline_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("behavioural_baselines.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    stats_json: Mapped[str] = mapped_column(Text, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    drift_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BaselineObservation(Base):
    __tablename__ = "baseline_observations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    baseline_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("behavioural_baselines.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    metric_value: Mapped[float] = mapped_column(Float, nullable=False)
    excluded_due_to_incident: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class PeerGroup(Base):
    __tablename__ = "peer_groups"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    group_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    entity_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    member_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    peer_stats_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class PeerGroupMember(Base):
    __tablename__ = "peer_group_members"
    __table_args__ = (
        UniqueConstraint("peer_group_id", "entity_profile_id", name="uq_peer_group_member"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    peer_group_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("peer_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    department: Mapped[str] = mapped_column(String(64), default="BANKING_SIM", nullable=False)
    shift_pattern: Mapped[str] = mapped_column(String(32), default="DAY_IST", nullable=False)
    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BehaviouralAnomaly(Base):
    __tablename__ = "behavioural_anomalies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    domain: Mapped[str] = mapped_column(String(32), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(48), nullable=False)
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_value: Mapped[float] = mapped_column(Float, nullable=False)
    baseline_expected: Mapped[float] = mapped_column(Float, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    is_experimental_ml: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    explanation_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class AtoAssessment(Base):
    __tablename__ = "ato_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    assessment_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    subject_ref: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ato_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    observation_window_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    triggered_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    legit_alternatives_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    recommended_actions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    supporting_event_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    analyst_status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class AtoIndicator(Base):
    __tablename__ = "ato_indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ato_assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    indicator_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    indicator_name: Mapped[str] = mapped_column(String(140), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    weight_contribution: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_summary: Mapped[str] = mapped_column(String(255), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InsiderThreatFinding(Base):
    __tablename__ = "insider_threat_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    finding_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    employee_ref: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    indicator_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    indicator_name: Mapped[str] = mapped_column(String(140), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_contribution: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    peer_deviation_summary: Mapped[str] = mapped_column(String(255), nullable=False)
    legit_context_note: Mapped[str] = mapped_column(String(255), nullable=False)
    supporting_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class InsiderInvestigation(Base):
    __tablename__ = "insider_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    entity_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_entity_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    employee_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    role_context: Mapped[str] = mapped_column(String(64), nullable=False)
    department_context: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    classification: Mapped[str | None] = mapped_column(String(48), nullable=True)
    risk_score_snapshot: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    investigator_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    supervisor_reviewer_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    investigator_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    supervisor_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class InsiderInvestigationEvidence(Base):
    __tablename__ = "insider_investigation_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("insider_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reference_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class InsiderInvestigationHistory(Base):
    __tablename__ = "insider_investigation_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("insider_investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    classification: Mapped[str | None] = mapped_column(String(48), nullable=True)
    actor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ApiInventory(Base):
    __tablename__ = "api_inventory"
    __table_args__ = (UniqueConstraint("method", "path_template", name="uq_api_method_path"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    method: Mapped[str] = mapped_column(String(12), nullable=False)
    path_template: Mapped[str] = mapped_column(String(180), nullable=False)
    version_tag: Mapped[str] = mapped_column(String(16), default="v1", nullable=False)
    auth_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    preventive_controls_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    owasp_categories_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_sensitive_flow: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_deprecated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    request_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_4xx_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_5xx_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ApiTelemetry(Base):
    __tablename__ = "api_telemetry"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    method: Mapped[str] = mapped_column(String(12), nullable=False)
    path: Mapped[str] = mapped_column(String(220), nullable=False, index=True)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    response_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    client_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_ref: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    user_agent_summary: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    redacted_params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class ApiSecurityFinding(Base):
    __tablename__ = "api_security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    finding_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    owasp_api_id: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    owasp_title: Mapped[str] = mapped_column(String(140), nullable=False)
    control_layer: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    endpoint_path: Mapped[str] = mapped_column(String(180), nullable=False)
    actor_or_ip: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    remediation_note: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_sensor: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    log_type: Mapped[str] = mapped_column(String(32), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="TCP", nullable=False)
    domain_query: Mapped[str | None] = mapped_column(String(180), nullable=True, index=True)
    tls_sni: Mapped[str | None] = mapped_column(String(180), nullable=True)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_out: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    signature: Mapped[str | None] = mapped_column(String(180), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False)
    is_ti_matched: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class NetworkSecurityFinding(Base):
    __tablename__ = "network_security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    finding_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_sensor: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_ip_or_domain: Mapped[str] = mapped_column(String(180), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    mitre_technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class EndpointInventory(Base):
    __tablename__ = "endpoint_inventory"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    hostname: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(32), default="WAZUH_FIXTURE", nullable=False)
    agent_status: Mapped[str] = mapped_column(String(24), default="ACTIVE_SIM", nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    owner_employee_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    open_findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    open_vuln_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EndpointSecurityFinding(Base):
    __tablename__ = "endpoint_security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    finding_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    endpoint_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("endpoint_inventory.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    process_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    mitre_technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class VulnerabilityIntelligence(Base):
    __tablename__ = "vulnerability_intelligence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(128), nullable=False)
    affected_version: Mapped[str] = mapped_column(String(64), nullable=False)
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False)
    epss_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    source_feed: Mapped[str] = mapped_column(
        String(48), default="LOCAL_CVE_FIXTURE", nullable=False
    )
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    remediation: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class EndpointVulnerability(Base):
    __tablename__ = "endpoint_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "vulnerability_id", name="uq_endpoint_vuln"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    endpoint_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("endpoint_inventory.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("vulnerability_intelligence.id", ondelete="CASCADE"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ThreatIntelligenceSource(Base):
    __tablename__ = "threat_intelligence_sources"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    feed_format: Mapped[str] = mapped_column(String(32), nullable=False)
    endpoint_url: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    license_note: Mapped[str] = mapped_column(String(180), nullable=False)
    adapter_status: Mapped[str] = mapped_column(
        String(32), default="LIVE_UNAVAILABLE", nullable=False
    )
    fixture_verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)


class ThreatIndicatorMatch(Base):
    __tablename__ = "threat_indicator_matches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    indicator_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("threat_indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    matched_entity_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    matched_context: Mapped[str] = mapped_column(String(64), nullable=False)
    event_or_flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    matched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class SecurityAnalyticsJob(Base):
    __tablename__ = "security_analytics_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    job_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    entities_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    anomalies_detected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    p95_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SecurityAnalyticsMetric(Base):
    __tablename__ = "security_analytics_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_analytics_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    algorithm: Mapped[str] = mapped_column(String(48), nullable=False)
    dataset_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    precision: Mapped[float] = mapped_column(Float, nullable=False)
    recall: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    is_experimental: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
