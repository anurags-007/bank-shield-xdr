"""Phase 9 Enterprise GRC, Compliance, Zero Trust, Cryptography, Privacy, Observability & DR."""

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


# ---- 1. Compliance, Regulatory & Risk Register ----


class ComplianceFramework(Base):
    __tablename__ = "compliance_frameworks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    framework_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    issuing_authority: Mapped[str] = mapped_column(String(120), nullable=False)
    publication_date: Mapped[str] = mapped_column(String(32), nullable=False)
    effective_date: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    official_source_url: Mapped[str] = mapped_column(String(255), nullable=False)
    applicability: Mapped[str] = mapped_column(String(64), nullable=False)
    requires_authoritative_review: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    last_verified_date: Mapped[str] = mapped_column(String(32), nullable=False)


class ComplianceRequirement(Base):
    __tablename__ = "compliance_requirements"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    framework_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("compliance_frameworks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    requirement_ref: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    applicability_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    requires_review: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ComplianceControl(Base):
    __tablename__ = "compliance_controls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    framework_code: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    requirement_ref: Mapped[str] = mapped_column(String(80), nullable=False)
    domain: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    applicability: Mapped[str] = mapped_column(String(64), nullable=False)
    owner_role: Mapped[str] = mapped_column(String(48), default="soc_manager", nullable=False)
    implementation_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    assessment_status: Mapped[str] = mapped_column(
        String(32), default="NOT_ASSESSED", nullable=False, index=True
    )
    control_nature: Mapped[str] = mapped_column(
        String(32), default="TECHNICAL_CONTROL", nullable=False
    )
    evidence_requirements: Mapped[str] = mapped_column(String(255), nullable=False)
    test_procedure: Mapped[str] = mapped_column(String(255), nullable=False)
    remediation_note: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    last_assessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_assessment_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    technical_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    lab_verification_status: Mapped[str] = mapped_column(
        String(32), default="NOT_VERIFIED", nullable=False
    )
    org_assessment_status: Mapped[str] = mapped_column(
        String(32), default="PENDING_MANUAL_REVIEW", nullable=False
    )
    audit_status: Mapped[str] = mapped_column(String(32), default="NOT_AUDITED", nullable=False)
    formal_compliance_status: Mapped[str] = mapped_column(
        String(32), default="NOT_CERTIFIED_LAB_ONLY", nullable=False
    )


class ControlMapping(Base):
    __tablename__ = "control_mappings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("compliance_controls.id", ondelete="CASCADE"), nullable=False
    )
    requirement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("compliance_requirements.id", ondelete="CASCADE"), nullable=False
    )
    mapping_note: Mapped[str] = mapped_column(String(255), default="", nullable=False)


class ControlAssessment(Base):
    __tablename__ = "control_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("compliance_controls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    assessor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    technical_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    lab_verification_status: Mapped[str] = mapped_column(
        String(32), default="NOT_VERIFIED", nullable=False
    )
    org_assessment_status: Mapped[str] = mapped_column(
        String(32), default="PENDING_MANUAL_REVIEW", nullable=False
    )
    audit_status: Mapped[str] = mapped_column(String(32), default="NOT_AUDITED", nullable=False)
    formal_compliance_status: Mapped[str] = mapped_column(
        String(32), default="NOT_CERTIFIED_LAB_ONLY", nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    findings: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation_required: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ControlEvidenceLink(Base):
    __tablename__ = "control_evidence_links"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("compliance_controls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_module: Mapped[str] = mapped_column(String(48), nullable=False)
    evidence_summary: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    collector_identity: Mapped[str] = mapped_column(String(120), nullable=False)
    is_stale: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ComplianceException(Base):
    __tablename__ = "compliance_exceptions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("compliance_controls.id", ondelete="CASCADE"), nullable=False
    )
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ComplianceFinding(Base):
    __tablename__ = "compliance_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    control_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("compliance_controls.id", ondelete="CASCADE"), nullable=False
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RegulatoryObligation(Base):
    __tablename__ = "regulatory_obligations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    obligation_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    regulation: Mapped[str] = mapped_column(String(80), nullable=False)
    authority: Mapped[str] = mapped_column(String(120), nullable=False)
    trigger_category: Mapped[str] = mapped_column(String(64), nullable=False)
    deadline_hours: Mapped[int] = mapped_column(Integer, nullable=False)
    official_url: Mapped[str] = mapped_column(String(255), nullable=False)
    notes: Mapped[str] = mapped_column(String(255), nullable=False)


class RegulatoryReportDraft(Base):
    __tablename__ = "regulatory_report_drafts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    draft_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    obligation_code: Mapped[str] = mapped_column(String(48), nullable=False)
    authority: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="DRAFT_HUMAN_REVIEW", nullable=False)
    content_json: Mapped[str] = mapped_column(Text, nullable=False)
    deadline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    technical_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    lab_verification_status: Mapped[str] = mapped_column(
        String(32), default="NOT_VERIFIED", nullable=False
    )
    org_assessment_status: Mapped[str] = mapped_column(
        String(32), default="PENDING_MANUAL_REVIEW", nullable=False
    )
    audit_status: Mapped[str] = mapped_column(String(32), default="NOT_AUDITED", nullable=False)
    formal_compliance_status: Mapped[str] = mapped_column(
        String(32), default="NOT_CERTIFIED_LAB_ONLY", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EnterpriseRisk(Base):
    __tablename__ = "enterprise_risks"
    __table_args__ = (
        CheckConstraint("inherent_likelihood BETWEEN 1 AND 5", name="ck_risk_inh_l"),
        CheckConstraint("inherent_impact BETWEEN 1 AND 5", name="ck_risk_inh_i"),
        CheckConstraint("residual_likelihood BETWEEN 1 AND 5", name="ck_risk_res_l"),
        CheckConstraint("residual_impact BETWEEN 1 AND 5", name="ck_risk_res_i"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    risk_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    affected_assets: Mapped[str] = mapped_column(String(200), nullable=False)
    threat: Mapped[str] = mapped_column(String(180), nullable=False)
    vulnerability: Mapped[str] = mapped_column(String(180), nullable=False)
    existing_controls: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    inherent_likelihood: Mapped[int] = mapped_column(Integer, nullable=False)
    inherent_impact: Mapped[int] = mapped_column(Integer, nullable=False)
    inherent_score: Mapped[int] = mapped_column(Integer, nullable=False)
    residual_likelihood: Mapped[int] = mapped_column(Integer, nullable=False)
    residual_impact: Mapped[int] = mapped_column(Integer, nullable=False)
    residual_score: Mapped[int] = mapped_column(Integer, nullable=False)
    treatment: Mapped[str] = mapped_column(String(24), default="MITIGATE", nullable=False)
    owner_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False)
    review_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    risk_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("enterprise_risks.id", ondelete="CASCADE"), nullable=False
    )
    assessor_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    residual_score: Mapped[int] = mapped_column(Integer, nullable=False)
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RiskTreatment(Base):
    __tablename__ = "risk_treatments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    risk_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("enterprise_risks.id", ondelete="CASCADE"), nullable=False
    )
    plan: Mapped[str] = mapped_column(String(255), nullable=False)
    linked_control_code: Mapped[str | None] = mapped_column(String(40), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="PLANNED", nullable=False)
    verified_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptances"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    risk_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("enterprise_risks.id", ondelete="CASCADE"), nullable=False
    )
    accepted_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    justification: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SecurityPolicyDoc(Base):
    __tablename__ = "security_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    active_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="LAB_TEMPLATE_DRAFT", nullable=False)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approver_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class SecurityPolicyVersion(Base):
    __tablename__ = "security_policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_sec_pol_ver"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_policies.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    body_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class PolicyApproval(Base):
    __tablename__ = "policy_approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_policies.id", ondelete="CASCADE"), nullable=False
    )
    approver_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


# ---- 2. Zero Trust, IAM, PAM, Secrets, Encryption & Checkpoints ----


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_role: Mapped[str] = mapped_column(String(48), nullable=False)
    justification: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    technical_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    lab_verification_status: Mapped[str] = mapped_column(
        String(32), default="NOT_VERIFIED", nullable=False
    )
    org_assessment_status: Mapped[str] = mapped_column(
        String(32), default="PENDING_MANUAL_REVIEW", nullable=False
    )
    audit_status: Mapped[str] = mapped_column(String(32), default="NOT_AUDITED", nullable=False)
    formal_compliance_status: Mapped[str] = mapped_column(
        String(32), default="NOT_CERTIFIED_LAB_ONLY", nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AccessReview(Base):
    __tablename__ = "access_reviews"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    review_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    reviewer_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    users_reviewed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dormant_flagged: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sod_violations: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class PrivilegedAccessGrant(Base):
    __tablename__ = "privileged_access_grants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    grant_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    requester_user_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    approver_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_privilege: Mapped[str] = mapped_column(String(64), nullable=False)
    grant_type: Mapped[str] = mapped_column(String(24), default="JIT_STANDARD", nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    retro_reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ServiceAccountInventory(Base):
    __tablename__ = "service_account_inventory"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    account_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    owner: Mapped[str] = mapped_column(String(64), nullable=False)
    scope: Mapped[str] = mapped_column(String(120), nullable=False)
    is_interactive_disabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE_SIM", nullable=False)


class SecretMetadata(Base):
    __tablename__ = "secret_metadata"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    secret_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(48), nullable=False)
    rotation_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    last_rotated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    status: Mapped[str] = mapped_column(String(24), default="CONFIGURED", nullable=False)


class EncryptionKeyVersion(Base):
    __tablename__ = "encryption_key_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    key_id: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    purpose: Mapped[str] = mapped_column(String(48), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(32), default="AES-256-GCM", nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    wrapped_key_b64: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceEncryptionMetadata(Base):
    __tablename__ = "evidence_encryption_metadata"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("forensic_evidence.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    key_id: Mapped[str] = mapped_column(String(48), nullable=False)
    nonce_b64: Mapped[str] = mapped_column(String(48), nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_storage_key: Mapped[str] = mapped_column(String(128), nullable=False)
    encrypted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AuditCheckpoint(Base):
    __tablename__ = "audit_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    checkpoint_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    audit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_hmac_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_algorithm: Mapped[str] = mapped_column(
        String(32), default="HMAC-SHA256", nullable=False
    )
    signature_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    public_key_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    signing_key_id: Mapped[str] = mapped_column(String(48), nullable=False)
    manifest_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EvidenceAnchorRecord(Base):
    __tablename__ = "evidence_anchor_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    checkpoint_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_checkpoints.id", ondelete="CASCADE"), nullable=False
    )
    anchor_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    anchor_location: Mapped[str] = mapped_column(String(255), nullable=False)
    receipt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    is_true_worm: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    external_worm_status: Mapped[str] = mapped_column(
        String(32), default="NOT_LIVE_VERIFIED", nullable=False
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


# ---- 3. Privacy, Classification, Retention, Assets & Configuration ----


class DataClassificationRule(Base):
    __tablename__ = "data_classifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    dataset_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    encryption_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    redaction_in_logs: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class DataProcessingInventory(Base):
    __tablename__ = "data_processing_inventory"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    activity_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    purpose: Mapped[str] = mapped_column(String(160), nullable=False)
    lawful_basis: Mapped[str] = mapped_column(String(64), nullable=False)
    data_categories: Mapped[str] = mapped_column(String(160), nullable=False)
    owner_role: Mapped[str] = mapped_column(String(48), nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False)


class PrivacyAssessment(Base):
    __tablename__ = "privacy_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    assessment_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    activity_code: Mapped[str] = mapped_column(String(40), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    technical_status: Mapped[str] = mapped_column(
        String(32), default="IMPLEMENTED_UNVERIFIED", nullable=False
    )
    lab_verification_status: Mapped[str] = mapped_column(
        String(32), default="NOT_VERIFIED", nullable=False
    )
    org_assessment_status: Mapped[str] = mapped_column(
        String(32), default="PENDING_MANUAL_REVIEW", nullable=False
    )
    audit_status: Mapped[str] = mapped_column(String(32), default="NOT_AUDITED", nullable=False)
    formal_compliance_status: Mapped[str] = mapped_column(
        String(32), default="NOT_CERTIFIED_LAB_ONLY", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class PrivacySubjectRequest(Base):
    __tablename__ = "privacy_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    request_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    request_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    blocked_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RetentionPolicyVersion(Base):
    __tablename__ = "retention_policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    record_category: Mapped[str] = mapped_column(String(48), nullable=False)
    framework: Mapped[str] = mapped_column(String(64), nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False)
    disposal_method: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class RetentionExecutionRecord(Base):
    __tablename__ = "retention_execution_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    record_category: Mapped[str] = mapped_column(String(48), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class EnterpriseAsset(Base):
    __tablename__ = "enterprise_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    asset_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    owner_role: Mapped[str] = mapped_column(String(48), nullable=False)
    criticality: Mapped[str] = mapped_column(String(16), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    recovery_priority: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE_SIM", nullable=False)


class VulnerabilityRemediationRecord(Base):
    __tablename__ = "vulnerability_remediation_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_code: Mapped[str] = mapped_column(String(48), nullable=False)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    assigned_owner: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class ConfigurationBaseline(Base):
    __tablename__ = "configuration_baselines"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    baseline_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    settings_json: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)


class ConfigurationDriftFinding(Base):
    __tablename__ = "configuration_drift_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    setting_key: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_value: Mapped[str] = mapped_column(String(120), nullable=False)
    observed_value: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


# ---- 4. Observability, Backups, Restores, DR, BCP & DevSecOps ----


class ServiceLevelObjective(Base):
    __tablename__ = "service_level_objectives"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    slo_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_desc: Mapped[str] = mapped_column(String(160), nullable=False)
    current_value: Mapped[str] = mapped_column(String(64), nullable=False)
    is_met: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class OperationalAlert(Base):
    __tablename__ = "operational_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BackupJob(Base):
    __tablename__ = "backup_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    backup_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    backup_scope: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BackupArtifact(Base):
    __tablename__ = "backup_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    backup_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("backup_jobs.id", ondelete="CASCADE"), nullable=False
    )
    storage_key: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id: Mapped[str] = mapped_column(String(48), nullable=False)
    nonce_b64: Mapped[str] = mapped_column(String(48), nullable=False)
    is_encrypted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class BackupVerification(Base):
    __tablename__ = "backup_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    backup_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("backup_jobs.id", ondelete="CASCADE"), nullable=False
    )
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    details: Mapped[str] = mapped_column(String(255), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RestoreRequest(Base):
    __tablename__ = "restore_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    restore_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    backup_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("backup_jobs.id", ondelete="RESTRICT"), nullable=False
    )
    target_mode: Mapped[str] = mapped_column(String(32), default="ISOLATED_DRILL", nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RestoreExecution(Base):
    __tablename__ = "restore_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    restore_request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("restore_requests.id", ondelete="CASCADE"), nullable=False
    )
    isolated_target_dir: Mapped[str] = mapped_column(String(200), nullable=False)
    ledger_reconciled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    accounts_verified: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RecoveryPlan(Base):
    __tablename__ = "recovery_plans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    plan_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    rpo_target_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    rto_target_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    last_measured_rto_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)


class RecoveryDrill(Base):
    __tablename__ = "recovery_drills"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    drill_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    scenario: Mapped[str] = mapped_column(String(64), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class BusinessImpactRecord(Base):
    __tablename__ = "business_impact_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    function_code: Mapped[str] = mapped_column(String(48), unique=True, nullable=False)
    function_name: Mapped[str] = mapped_column(String(120), nullable=False)
    criticality: Mapped[str] = mapped_column(String(16), nullable=False)
    mtd_hours: Mapped[int] = mapped_column(Integer, nullable=False)
    manual_fallback: Mapped[str] = mapped_column(String(255), nullable=False)


class ThirdPartyRisk(Base):
    __tablename__ = "third_party_risks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    vendor_or_project: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    license_name: Mapped[str] = mapped_column(String(48), nullable=False)
    integration_status: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    notes: Mapped[str] = mapped_column(String(255), nullable=False)


class SecurityScanRun(Base):
    __tablename__ = "security_scan_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    scanner_name: Mapped[str] = mapped_column(String(48), nullable=False)
    scope: Mapped[str] = mapped_column(String(64), nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class SbomArtifact(Base):
    __tablename__ = "sbom_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    sbom_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    format_name: Mapped[str] = mapped_column(String(32), nullable=False)
    components_count: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    sbom_json: Mapped[str] = mapped_column(Text, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ControlTestResult(Base):
    __tablename__ = "control_test_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    test_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    control_domain: Mapped[str] = mapped_column(String(48), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    actual_result: Mapped[str] = mapped_column(String(255), nullable=False)
    limitations: Mapped[str] = mapped_column(String(255), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class TotpUsedStep(Base):
    """Atomic time-step replay prevention without storing OTP values or unsalted hashes."""

    __tablename__ = "totp_used_steps"
    __table_args__ = (
        UniqueConstraint("user_id", "time_step", name="uq_totp_used_user_step"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    time_step: Mapped[int] = mapped_column(Integer, nullable=False)
    purpose: Mapped[str] = mapped_column(String(48), default="SENSITIVE_ACTION", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class IntegrationRegistryRecord(Base):
    """Centralized integration verification status registry (Phase 10 Section 41)."""

    __tablename__ = "integration_registry"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    integration_name: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    installed_version: Mapped[str] = mapped_column(String(48), nullable=False)
    deployment_profile: Mapped[str] = mapped_column(String(32), nullable=False)
    configuration_status: Mapped[str] = mapped_column(String(32), nullable=False)
    authentication_status: Mapped[str] = mapped_column(String(32), nullable=False)
    tls_status: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    verification_method: Mapped[str] = mapped_column(String(64), nullable=False)
    test_evidence: Mapped[str] = mapped_column(String(255), nullable=False)
    known_limitations: Mapped[str] = mapped_column(Text, nullable=False)
    last_health_check_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class SecurityFindingRecord(Base):
    """Centralized application security findings & release blocker register (Section 50)."""

    __tablename__ = "security_findings_register"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    finding_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    affected_component: Mapped[str] = mapped_column(String(96), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    cwe_id: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    preconditions: Mapped[str] = mapped_column(String(255), nullable=False)
    reproduction_summary: Mapped[str] = mapped_column(Text, nullable=False)
    security_impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    retest_result: Mapped[str] = mapped_column(String(64), nullable=False)
    residual_risk: Mapped[str] = mapped_column(String(255), nullable=False)
    is_release_blocker: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AsyncBackgroundJob(Base):
    """Durable database-backed background job queue with leases, backoff, and DLQ."""

    __tablename__ = "async_background_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    job_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    job_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(96), unique=True, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False, index=True)
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    backoff_seconds: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    next_retry_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    dead_letter_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


Index("ix_ctrl_assess_status", ComplianceControl.assessment_status)
Index("ix_async_jobs_status_retry", AsyncBackgroundJob.status, AsyncBackgroundJob.next_retry_at)
