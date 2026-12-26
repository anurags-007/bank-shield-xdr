"""Phase 5 SQLAlchemy models for Mule Account Intelligence Graph, Entity Resolution & AML."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class GraphSchemaVersion(Base):
    __tablename__ = "graph_schema_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    version: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    node_types_json: Mapped[str] = mapped_column(Text, nullable=False)
    edge_types_json: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphEntity(Base):
    __tablename__ = "graph_entities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    entity_key: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    properties_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class GraphRelationship(Base):
    __tablename__ = "graph_relationships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rel_key: Mapped[str] = mapped_column(String(220), unique=True, nullable=False, index=True)
    rel_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    source_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    txn_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_amount_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="INR", nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    is_inferred: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    data_source: Mapped[str] = mapped_column(String(64), default="banking_db", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class GraphSyncCheckpoint(Base):
    __tablename__ = "graph_sync_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_record_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    records_processed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="HEALTHY", nullable=False)
    freshness_lag_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class GraphSyncFailure(Base):
    __tablename__ = "graph_sync_failures"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_name: Mapped[str] = mapped_column(String(64), nullable=False)
    record_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphSnapshot(Base):
    __tablename__ = "graph_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    snapshot_tag: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    cutoff_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    node_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    edge_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checkpoint_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    graph_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphAnalyticsJob(Base):
    __tablename__ = "graph_analytics_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    job_type: Mapped[str] = mapped_column(String(48), default="FULL_SCAN", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="COMPLETED", nullable=False)
    window_hours: Mapped[int] = mapped_column(Integer, default=720, nullable=False)
    node_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    edge_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    communities_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    detections_found: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    peak_memory_mb: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GraphDetectionRule(Base):
    __tablename__ = "graph_detection_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="MEDIUM", nullable=False)
    threshold_config_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    legit_alternatives: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class GraphDetectionRuleVersion(Base):
    __tablename__ = "graph_detection_rule_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_detection_rules.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    threshold_config_json: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    change_reason: Mapped[str] = mapped_column(String(255), default="Initial rule", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphDetectionResult(Base):
    __tablename__ = "graph_detection_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("graph_analytics_jobs.id", ondelete="SET NULL"), nullable=True
    )
    rule_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    rule_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    primary_account_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    observation_window_hours: Mapped[int] = mapped_column(Integer, default=720, nullable=False)
    affected_accounts_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    related_entities_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    risk_indicators_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    legitimate_alternatives: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recommendations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class GraphDetectionEvidence(Base):
    __tablename__ = "graph_detection_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    detection_result_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("graph_detection_results.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reference_id: Mapped[str] = mapped_column(String(128), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphCommunity(Base):
    __tablename__ = "graph_communities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("graph_analytics_jobs.id", ondelete="CASCADE"), nullable=True
    )
    community_code: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(32), default="louvain", nullable=False)
    member_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    density: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    total_volume_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    avg_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphCommunityMember(Base):
    __tablename__ = "graph_community_members"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    community_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("graph_communities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    account_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    pagerank: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    betweenness: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    closeness: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    degree_centrality: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    in_degree: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    out_degree: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    weighted_degree_paise: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)


class GraphFeatureSnapshot(Base):
    __tablename__ = "graph_feature_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    bank_account_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    transaction_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    point_in_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    features_json: Mapped[str] = mapped_column(Text, nullable=False)
    graph_freshness_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphRiskPolicy(Base):
    __tablename__ = "graph_risk_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    shadow_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved_for_decisioning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class GraphRiskPolicyVersion(Base):
    __tablename__ = "graph_risk_policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_risk_policies.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    change_reason: Mapped[str] = mapped_column(
        String(255), default="Initial policy", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphRiskScore(Base):
    __tablename__ = "graph_risk_scores"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    bank_account_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_risk_policy_versions.id"), nullable=False
    )
    feature_snapshot_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("graph_feature_snapshots.id", ondelete="SET NULL"), nullable=True
    )
    graph_risk_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    triggered_categories_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    component_breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    explanation_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    legit_alternatives_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    missing_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    overridden_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    override_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EntityResolutionRecord(Base):
    __tablename__ = "entity_resolution_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    link_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    entity_a_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    entity_b_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    link_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    shared_attribute_type: Mapped[str] = mapped_column(String(48), nullable=False)
    shared_attribute_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PROPOSED", nullable=False)
    legitimate_context: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class MuleInvestigation(Base):
    __tablename__ = "mule_investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    primary_account_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False)
    priority: Mapped[str] = mapped_column(String(16), default="HIGH", nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    notes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class MuleInvestigationEntity(Base):
    __tablename__ = "mule_investigation_entities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("mule_investigations.id", ondelete="CASCADE"), nullable=False
    )
    entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("graph_entities.id", ondelete="CASCADE"), nullable=False
    )
    role_in_network: Mapped[str] = mapped_column(
        String(48), default="SUSPECTED_MULE", nullable=False
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AmlCase(Base):
    __tablename__ = "aml_cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    primary_account_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="SET NULL"), nullable=True
    )
    primary_customer_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="NEW", nullable=False, index=True)
    priority: Mapped[str] = mapped_column(String(16), default="HIGH", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    assigned_to_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    findings_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    alternative_explanations: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class AmlCaseEvidence(Base):
    __tablename__ = "aml_case_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("aml_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False)
    reference_id: Mapped[str] = mapped_column(String(128), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    added_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AmlCaseNote(Base):
    __tablename__ = "aml_case_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("aml_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AmlCaseHistory(Base):
    __tablename__ = "aml_case_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("aml_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(32), nullable=False)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SimulatedAmlReport(Base):
    __tablename__ = "simulated_aml_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    report_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("aml_cases.id", ondelete="CASCADE"), nullable=False, index=True
    )
    disclaimer: Mapped[str] = mapped_column(
        String(120),
        default="SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION",
        nullable=False,
    )
    report_json: Mapped[str] = mapped_column(Text, nullable=False)
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class GraphPerformanceMetric(Base):
    __tablename__ = "graph_performance_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    node_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    edge_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    memory_mb: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
