"""Phase 9 Compliance, GRC, Zero Trust, PAM, AES-GCM Vault, Privacy & Security Assurance APIs."""

import json
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now, verify_and_consume_totp_step
from app.enterprise.compliance_grc import (
    accept_enterprise_risk,
    approve_security_policy,
    assess_compliance_control,
    collect_compliance_evidence,
    create_enterprise_risk,
    ensure_compliance_catalog,
    generate_regulatory_report_draft,
    get_compliance_dashboard,
)
from app.enterprise.zero_trust_crypto_privacy import (
    approve_jit_access,
    conduct_periodic_access_review,
    create_signed_audit_checkpoint,
    decrypt_vault_evidence,
    encrypt_vault_evidence,
    ensure_default_keys_and_secrets,
    ensure_privacy_assets_and_baselines,
    evaluate_zero_trust_decision,
    export_ed25519_public_keys,
    request_jit_access,
    rotate_ed25519_signing_key,
    rotate_encryption_key,
    run_config_drift_scan,
    run_security_control_tests,
    submit_privacy_subject_request,
    validate_oidc_claims_structure,
    verify_audit_checkpoint,
    verify_oidc_id_token,
)
from app.models.enterprise_grc import (
    AccessReview,
    AuditCheckpoint,
    ComplianceControl,
    ComplianceException,
    ComplianceFramework,
    ConfigurationDriftFinding,
    ControlEvidenceLink,
    ControlTestResult,
    DataClassificationRule,
    DataProcessingInventory,
    EncryptionKeyVersion,
    EnterpriseAsset,
    EnterpriseRisk,
    EvidenceEncryptionMetadata,
    PrivacySubjectRequest,
    PrivilegedAccessGrant,
    RegulatoryObligation,
    RegulatoryReportDraft,
    RetentionPolicyVersion,
    SecretMetadata,
    SecurityPolicyDoc,
    ServiceAccountInventory,
    ThirdPartyRisk,
    VulnerabilityRemediationRecord,
)
from app.models.iam import User

router = APIRouter(tags=["Phase 9 Compliance, GRC & Zero Trust"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssessControlRequest(StrictModel):
    status: str = Field(min_length=3, max_length=40)
    findings: str = Field(default="", max_length=2000)
    reviewer_user_id: str | None = Field(default=None, max_length=64)


class ExceptionRequest(StrictModel):
    control_id: str = Field(min_length=4, max_length=64)
    justification: str = Field(min_length=10, max_length=500)
    compensating_controls: str = Field(min_length=5, max_length=500)
    days_valid: int = Field(default=30, ge=1, le=180)


class RegulatoryDraftRequest(StrictModel):
    incident_id: str | None = Field(default=None, max_length=64)
    obligation_code: str = Field(min_length=3, max_length=48)


class CreateRiskRequest(StrictModel):
    title: str = Field(min_length=4, max_length=180)
    description: str = Field(min_length=5, max_length=2000)
    affected_assets: str = Field(min_length=3, max_length=200)
    threat: str = Field(min_length=3, max_length=180)
    vulnerability: str = Field(min_length=3, max_length=180)
    inherent_likelihood: int = Field(ge=1, le=5)
    inherent_impact: int = Field(ge=1, le=5)
    residual_likelihood: int = Field(ge=1, le=5)
    residual_impact: int = Field(ge=1, le=5)
    treatment: str = Field(default="MITIGATE", max_length=24)


class AcceptRiskRequest(StrictModel):
    justification: str = Field(min_length=10, max_length=500)
    days_valid: int = Field(default=90, ge=1, le=365)


class ZeroTrustEvalRequest(StrictModel):
    roles: list[str] = Field(min_length=1, max_length=8)
    mfa_verified: bool
    session_age_minutes: int = Field(ge=0, le=10000)
    device_trust_score: int = Field(ge=0, le=100)
    entity_risk_score: float = Field(ge=0.0, le=100.0)
    resource_sensitivity: str = Field(default="HIGHLY_RESTRICTED", max_length=32)
    requested_action: str = Field(default="READ", max_length=48)


class OidcValidateRequest(StrictModel):
    claims: dict[str, Any]
    expected_issuer: str = Field(default="https://sso.bankshield.local/realms/bankshield")


class OidcJwksVerifyRequest(StrictModel):
    id_token: str = Field(min_length=20, max_length=8000)
    expected_issuer: str = Field(min_length=4, max_length=255)
    expected_audience: str = Field(min_length=2, max_length=128)
    expected_nonce: str | None = Field(default=None, max_length=128)
    jwks_data: dict[str, Any] | None = None
    jwks_uri: str | None = Field(default=None, max_length=500)
    pkce_verifier: str | None = Field(default=None, max_length=256)
    pkce_challenge: str | None = Field(default=None, max_length=256)
    expected_state: str | None = Field(default=None, max_length=128)
    received_state: str | None = Field(default=None, max_length=128)


class RequestJitRequest(StrictModel):
    target_privilege: str = Field(min_length=3, max_length=64)
    grant_type: str = Field(default="JIT_STANDARD", max_length=32)
    reason: str = Field(min_length=5, max_length=255)
    duration_minutes: int = Field(default=30, ge=5, le=240)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=12)


class ApproveJitRequest(StrictModel):
    mfa_code: str | None = Field(default=None, min_length=6, max_length=12)


class RotateKeyRequest(StrictModel):
    purpose: str = Field(default="VAULT_AES_GCM", max_length=32)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=12)


class PrivacySubjectReqPayload(StrictModel):
    request_type: str = Field(min_length=4, max_length=32)
    subject_ref: str = Field(min_length=3, max_length=64)


class ConfigDriftScanPayload(StrictModel):
    override_settings: dict[str, Any] | None = None


def _verify_optional_totp(
    db: Session, principal: AuthenticatedPrincipal, mfa_code: str | None
) -> bool:
    if not mfa_code:
        return bool(principal.mfa_verified)
    user = db.get(User, principal.user.id)
    if user and user.mfa_secret:
        from app.core.kms import KmsError
        from app.core.mfa_crypto import decrypt_mfa_secret

        try:
            secret = decrypt_mfa_secret(
                db,
                user_id=user.id,
                stored_value=user.mfa_secret,
                actor_user_id=user.id,
                actor_email=user.email,
            )
        except KmsError as exc:
            raise HTTPException(
                status_code=503, detail="MFA verification unavailable (KMS fail-closed)."
            ) from exc
        if not verify_and_consume_totp_step(
            db,
            user_id=user.id,
            secret=secret,
            code=mfa_code,
            purpose="ENTERPRISE_STEPUP",
        ):
            raise HTTPException(
                status_code=403, detail="Invalid or replayed TOTP MFA code for current step."
            )
        return True
    return bool(principal.mfa_verified)


@router.get("/compliance/overview")
def compliance_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return technical compliance coverage summary (distinct from legal certification)."""
    summary = get_compliance_dashboard(db)
    db.commit()
    return summary


@router.get("/compliance/frameworks")
def list_compliance_frameworks(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_compliance_catalog(db)
    rows = (
        db.execute(select(ComplianceFramework).order_by(ComplianceFramework.framework_code.asc()))
        .scalars()
        .all()
    )
    db.commit()
    return {
        "total": len(rows),
        "frameworks": [
            {
                "id": r.id,
                "framework_code": r.framework_code,
                "name": r.title,
                "version": r.version,
                "authority": r.issuing_authority,
                "official_url": r.official_source_url,
                "applicability_note": r.applicability,
                "publication_date": r.publication_date,
                "effective_date": r.effective_date,
            }
            for r in rows
        ],
    }


@router.get("/compliance/controls")
def list_compliance_controls(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
    domain: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
) -> dict[str, Any]:
    ensure_compliance_catalog(db)
    stmt = select(ComplianceControl).order_by(ComplianceControl.control_code.asc())
    if domain:
        stmt = stmt.where(ComplianceControl.domain == domain.upper().strip())
    if status_filter:
        stmt = stmt.where(ComplianceControl.assessment_status == status_filter.upper().strip())
    rows = db.execute(stmt.limit(limit)).scalars().all()
    total = int(db.execute(select(func.count()).select_from(ComplianceControl)).scalar_one())
    db.commit()
    return {
        "total": total,
        "returned": len(rows),
        "controls": [
            {
                "id": c.id,
                "control_code": c.control_code,
                "framework_code": c.framework_code,
                "title": c.objective,
                "domain": c.domain,
                "control_nature": c.control_nature,
                "assessment_status": c.assessment_status,
                "implementation_status": c.implementation_status,
                "owner_role": c.owner_role,
                "evidence_requirement": c.evidence_requirements,
            }
            for c in rows
        ],
    }


@router.post("/compliance/controls/{control_id}/assess")
def assess_control(
    control_id: str,
    payload: AssessControlRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:assess"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    reviewer_id = payload.reviewer_user_id
    if reviewer_id and "compliance:review" not in principal.permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="compliance:review permission required to record an independent reviewer.",
        )
    try:
        ctrl = assess_compliance_control(
            db,
            control_id=control_id,
            status=payload.status,
            findings=payload.findings,
            assessor_user_id=principal.user.id,
            reviewer_user_id=reviewer_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    db.commit()
    return {
        "id": ctrl.id,
        "control_code": ctrl.control_code,
        "assessment_status": ctrl.assessment_status,
    }


@router.post("/compliance/controls/{control_id}/review")
def review_control(
    control_id: str,
    payload: AssessControlRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ctrl = db.get(ComplianceControl, control_id)
    if ctrl is None:
        raise HTTPException(status_code=404, detail="Compliance control not found.")
    try:
        updated = assess_compliance_control(
            db,
            control_id=control_id,
            status=payload.status,
            findings=payload.findings,
            assessor_user_id=payload.reviewer_user_id or "independent-assessor",
            reviewer_user_id=principal.user.id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {
        "id": updated.id,
        "control_code": updated.control_code,
        "assessment_status": updated.assessment_status,
        "reviewer_user_id": updated.reviewer_user_id,
    }


@router.post("/compliance/evidence/collect")
def collect_evidence(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:assess"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    res = collect_compliance_evidence(db, collector_email=principal.user.email)
    db.commit()
    return res


@router.get("/compliance/evidence")
def list_compliance_evidence(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(ControlEvidenceLink)
            .order_by(ControlEvidenceLink.collected_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {
        "total": len(rows),
        "evidence": [
            {
                "id": e.id,
                "control_id": e.control_id,
                "source_module": e.source_module,
                "evidence_summary": e.evidence_summary,
                "evidence_sha256": e.evidence_sha256,
                "collector_identity": e.collector_identity,
                "collected_at": e.collected_at.isoformat(),
            }
            for e in rows
        ],
    }


@router.post("/compliance/exceptions")
def request_compliance_exception(
    payload: ExceptionRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:assess"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if db.get(ComplianceControl, payload.control_id) is None:
        raise HTTPException(status_code=404, detail="Control not found.")
    exc_row = ComplianceException(
        control_id=payload.control_id,
        reason=f"{payload.justification} [Compensating: {payload.compensating_controls}]"[:255],
        requested_by_user_id=principal.user.id,
        status="PENDING_REVIEW",
        expires_at=utc_now() + timedelta(days=payload.days_valid),
    )
    db.add(exc_row)
    db.commit()
    return {
        "id": exc_row.id,
        "status": exc_row.status,
        "expires_at": exc_row.expires_at.isoformat(),
    }


@router.post("/compliance/exceptions/{exception_id}/approve")
def approve_compliance_exception(
    exception_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    exc_row = db.get(ComplianceException, exception_id)
    if exc_row is None:
        raise HTTPException(status_code=404, detail="Exception not found.")
    if exc_row.requested_by_user_id == principal.user.id:
        raise HTTPException(status_code=403, detail="Requester cannot self-approve exception.")
    exc_row.approved_by_user_id = principal.user.id
    exc_row.status = "APPROVED"
    db.commit()
    return {"id": exc_row.id, "status": exc_row.status}


@router.get("/compliance/regulatory-obligations")
def list_regulatory_obligations(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("governance:report"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_compliance_catalog(db)
    obs = db.execute(select(RegulatoryObligation)).scalars().all()
    drafts = (
        db.execute(
            select(RegulatoryReportDraft)
            .order_by(RegulatoryReportDraft.created_at.desc())
            .limit(25)
        )
        .scalars()
        .all()
    )
    db.commit()
    return {
        "obligations": [
            {
                "obligation_code": o.obligation_code,
                "regulation": o.regulation,
                "authority": o.authority,
                "official_url": o.official_url,
                "deadline_hours": o.deadline_hours,
                "notes": o.notes,
            }
            for o in obs
        ],
        "drafts": [
            {
                "id": d.id,
                "draft_code": d.draft_code,
                "obligation_code": d.obligation_code,
                "authority": d.authority,
                "status": d.status,
                "deadline_at": d.deadline_at.isoformat(),
                "content_json": json.loads(d.content_json),
            }
            for d in drafts
        ],
    }


@router.post("/compliance/regulatory-reports/draft")
def create_regulatory_draft(
    payload: RegulatoryDraftRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("governance:report"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        draft = generate_regulatory_report_draft(
            db,
            incident_id=payload.incident_id,
            obligation_code=payload.obligation_code,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {
        "id": draft.id,
        "draft_code": draft.draft_code,
        "status": draft.status,
        "content": json.loads(draft.content_json),
    }


@router.get("/governance/risks")
def list_enterprise_risks(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("risk:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_compliance_catalog(db)
    rows = (
        db.execute(select(EnterpriseRisk).order_by(EnterpriseRisk.residual_score.desc()))
        .scalars()
        .all()
    )
    db.commit()
    return {
        "total": len(rows),
        "risks": [
            {
                "id": r.id,
                "risk_code": r.risk_code,
                "title": r.title,
                "affected_assets": r.affected_assets,
                "inherent_score": r.inherent_score,
                "residual_score": r.residual_score,
                "treatment": r.treatment,
                "status": r.status,
                "owner_user_id": r.owner_user_id,
            }
            for r in rows
        ],
    }


@router.post("/governance/risks")
def add_enterprise_risk(
    payload: CreateRiskRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("risk:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    r = create_enterprise_risk(
        db,
        title=payload.title,
        description=payload.description,
        affected_assets=payload.affected_assets,
        threat=payload.threat,
        vulnerability=payload.vulnerability,
        inherent_likelihood=payload.inherent_likelihood,
        inherent_impact=payload.inherent_impact,
        residual_likelihood=payload.residual_likelihood,
        residual_impact=payload.residual_impact,
        owner_user_id=principal.user.id,
        treatment=payload.treatment,
    )
    db.commit()
    return {"id": r.id, "risk_code": r.risk_code, "residual_score": r.residual_score}


@router.post("/governance/risks/{risk_id}/accept")
def accept_risk(
    risk_id: str,
    payload: AcceptRiskRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("risk:accept"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        acc = accept_enterprise_risk(
            db,
            risk_id=risk_id,
            accepted_by_user_id=principal.user.id,
            justification=payload.justification,
            days_valid=payload.days_valid,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": acc.id, "risk_id": acc.risk_id, "expires_at": acc.expires_at.isoformat()}


@router.get("/governance/policies")
def list_security_policies(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_compliance_catalog(db)
    pols = (
        db.execute(select(SecurityPolicyDoc).order_by(SecurityPolicyDoc.policy_code.asc()))
        .scalars()
        .all()
    )
    tp = (
        db.execute(select(ThirdPartyRisk).order_by(ThirdPartyRisk.vendor_or_project.asc()))
        .scalars()
        .all()
    )
    db.commit()
    return {
        "policies": [
            {
                "id": p.id,
                "policy_code": p.policy_code,
                "title": p.title,
                "version": p.active_version,
                "status": p.status,
                "author_user_id": p.author_user_id,
                "approver_user_id": p.approver_user_id,
            }
            for p in pols
        ],
        "third_parties": [
            {
                "id": t.id,
                "component": t.vendor_or_project,
                "category": t.category,
                "license_type": t.license_name,
                "integration_status": t.integration_status,
                "risk_level": t.risk_tier,
                "notes": t.notes,
            }
            for t in tp
        ],
    }


@router.post("/governance/policies/{policy_id}/activate")
def activate_security_policy(
    policy_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("policy:activate"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        pol = approve_security_policy(
            db,
            policy_id=policy_id,
            approver_user_id=principal.user.id,
            approver_email=principal.user.email,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": pol.id, "policy_code": pol.policy_code, "status": pol.status}


@router.post("/zero-trust/evaluate")
def eval_zero_trust(
    payload: ZeroTrustEvalRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
) -> dict[str, Any]:
    return evaluate_zero_trust_decision(
        roles=payload.roles,
        mfa_verified=payload.mfa_verified,
        session_age_minutes=payload.session_age_minutes,
        device_trust_score=payload.device_trust_score,
        entity_risk_score=payload.entity_risk_score,
        resource_sensitivity=payload.resource_sensitivity,
        requested_action=payload.requested_action,
    )


@router.post("/zero-trust/oidc-validate")
def validate_oidc_fixture(
    payload: OidcValidateRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
) -> dict[str, Any]:
    return validate_oidc_claims_structure(payload.claims, expected_issuer=payload.expected_issuer)


@router.get("/privileged-access")
def list_privileged_access(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("privileged_access:request"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    grants = (
        db.execute(
            select(PrivilegedAccessGrant)
            .order_by(PrivilegedAccessGrant.created_at.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    reviews = (
        db.execute(select(AccessReview).order_by(AccessReview.created_at.desc()).limit(20))
        .scalars()
        .all()
    )
    svc = db.execute(select(ServiceAccountInventory)).scalars().all()
    return {
        "grants": [
            {
                "id": g.id,
                "grant_code": g.grant_code,
                "target_privilege": g.target_privilege,
                "grant_type": g.grant_type,
                "status": g.status,
                "mfa_verified": g.mfa_verified,
                "expires_at": g.expires_at.isoformat(),
            }
            for g in grants
        ],
        "reviews": [
            {
                "id": r.id,
                "review_code": r.review_code,
                "users_reviewed": r.users_reviewed,
                "dormant_flagged": r.dormant_flagged,
                "conducted_at": r.created_at.isoformat(),
            }
            for r in reviews
        ],
        "service_accounts": [
            {"account_name": s.account_name, "owner": s.owner, "scope": s.scope} for s in svc
        ],
    }


@router.post("/privileged-access/request")
def create_jit_request(
    payload: RequestJitRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("privileged_access:request"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    mfa_ok = _verify_optional_totp(db, principal, payload.mfa_code)
    try:
        grant = request_jit_access(
            db,
            requester_user_id=principal.user.id,
            target_privilege=payload.target_privilege,
            grant_type=payload.grant_type,
            reason=payload.reason,
            duration_minutes=payload.duration_minutes,
            mfa_verified=mfa_ok,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"id": grant.id, "grant_code": grant.grant_code, "status": grant.status}


@router.post("/privileged-access/{grant_id}/approve")
def approve_jit(
    grant_id: str,
    payload: ApproveJitRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("privileged_access:approve"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    mfa_ok = _verify_optional_totp(db, principal, payload.mfa_code)
    try:
        grant = approve_jit_access(
            db,
            grant_id=grant_id,
            approver_user_id=principal.user.id,
            approver_email=principal.user.email,
            mfa_verified=mfa_ok,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": grant.id, "grant_code": grant.grant_code, "status": grant.status}


@router.post("/governance/access-reviews/run")
def run_access_review(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("privileged_access:approve"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rev = conduct_periodic_access_review(db, reviewer_user_id=principal.user.id)
    db.commit()
    return {
        "id": rev.id,
        "review_code": rev.review_code,
        "users_reviewed": rev.users_reviewed,
        "dormant_flagged": rev.dormant_flagged,
    }


@router.get("/crypto/keys-and-vault")
def list_keys_and_vault_metadata(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_default_keys_and_secrets(db)
    keys = (
        db.execute(select(EncryptionKeyVersion).order_by(EncryptionKeyVersion.version.desc()))
        .scalars()
        .all()
    )
    secs = db.execute(select(SecretMetadata)).scalars().all()
    enc_meta = db.execute(select(EvidenceEncryptionMetadata).limit(50)).scalars().all()
    chks = (
        db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.created_at.desc()).limit(20))
        .scalars()
        .all()
    )
    db.commit()
    return {
        "keys": [
            {
                "key_id": k.key_id,
                "purpose": k.purpose,
                "algorithm": k.algorithm,
                "version": k.version,
                "status": k.status,
            }
            for k in keys
        ],
        "secrets": [
            {
                "secret_name": s.secret_name,
                "backend": s.storage_backend,
                "rotation_days": s.rotation_days,
            }
            for s in secs
        ],
        "encrypted_evidence": [
            {
                "evidence_id": e.evidence_id,
                "key_id": e.key_id,
                "ciphertext_sha256": e.ciphertext_sha256,
            }
            for e in enc_meta
        ],
        "checkpoints": [
            {
                "id": c.id,
                "checkpoint_code": c.checkpoint_code,
                "audit_count": c.audit_count,
                "evidence_count": c.evidence_count,
                "merkle_root_sha256": c.merkle_root_sha256,
            }
            for c in chks
        ],
    }


@router.post("/crypto/evidence/{evidence_id}/encrypt")
def encrypt_evidence(
    evidence_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("evidence:encrypt"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        meta = encrypt_vault_evidence(
            db,
            evidence_id=evidence_id,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
        )
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {
        "evidence_id": meta.evidence_id,
        "key_id": meta.key_id,
        "ciphertext_sha256": meta.ciphertext_sha256,
    }


@router.get("/crypto/evidence/{evidence_id}/verify-decrypt")
def verify_decrypt_evidence(
    evidence_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("forensics:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        pt = decrypt_vault_evidence(db, evidence_id=evidence_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"evidence_id": evidence_id, "decrypted_bytes": len(pt), "integrity_verified": True}


@router.post("/crypto/keys/rotate")
def rotate_key(
    payload: RotateKeyRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("keys:rotate"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _verify_optional_totp(db, principal, payload.mfa_code)
    rot = rotate_encryption_key(
        db,
        purpose=payload.purpose,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
    )
    db.commit()
    return {
        "key_id": rot["new_key_id"],
        "purpose": payload.purpose,
        "version": rot["new_version"],
        "objects_re_encrypted": rot["objects_re_encrypted"],
    }


@router.get("/audit/checkpoints/public-keys")
def get_checkpoint_public_keys(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    keys = export_ed25519_public_keys(db)
    db.commit()
    return {"algorithm": "Ed25519", "keys": keys}


@router.post("/audit/checkpoints/rotate-signing-key")
def rotate_checkpoint_signing_key(
    payload: RotateKeyRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("keys:rotate"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _verify_optional_totp(db, principal, payload.mfa_code)
    res = rotate_ed25519_signing_key(
        db, actor_user_id=principal.user.id, actor_email=principal.user.email
    )
    db.commit()
    return res


@router.post("/zero-trust/oidc-verify-jwks")
def verify_oidc_token_jwks(
    payload: OidcJwksVerifyRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:read"))],
) -> dict[str, Any]:
    try:
        return verify_oidc_id_token(
            payload.id_token,
            expected_issuer=payload.expected_issuer,
            expected_audience=payload.expected_audience,
            expected_nonce=payload.expected_nonce,
            jwks_data=payload.jwks_data,
            jwks_uri=payload.jwks_uri,
            pkce_verifier=payload.pkce_verifier,
            pkce_challenge=payload.pkce_challenge,
            expected_state=payload.expected_state,
            received_state=payload.received_state,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.post("/audit/checkpoints")
def create_audit_checkpoint(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:anchor"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    chk = create_signed_audit_checkpoint(
        db, actor_user_id=principal.user.id, actor_email=principal.user.email
    )
    db.commit()
    return {
        "id": chk.id,
        "checkpoint_code": chk.checkpoint_code,
        "signature_algorithm": chk.signature_algorithm,
        "signing_key_id": chk.signing_key_id,
        "merkle_root_sha256": chk.merkle_root_sha256,
        "audit_count": chk.audit_count,
        "evidence_count": chk.evidence_count,
    }


@router.get("/audit/checkpoints/{checkpoint_id}/export-bundle")
def export_checkpoint_bundle(
    checkpoint_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    chk = db.get(AuditCheckpoint, checkpoint_id)
    if chk is None:
        raise HTTPException(status_code=404, detail="Audit checkpoint not found.")
    return {
        "checkpoint_code": chk.checkpoint_code,
        "signature_algorithm": chk.signature_algorithm,
        "signature_b64": chk.signature_b64,
        "public_key_pem": chk.public_key_pem,
        "manifest": json.loads(chk.manifest_json),
        "is_true_worm": False,
    }


@router.get("/audit/checkpoints/{checkpoint_id}/verify")
def verify_checkpoint(
    checkpoint_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:read"))],
    db: Annotated[Session, Depends(get_db)],
    public_key_pem: str | None = Query(default=None),
) -> dict[str, Any]:
    try:
        return verify_audit_checkpoint(
            db, checkpoint_id=checkpoint_id, public_key_pem=public_key_pem
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/privacy/overview")
def privacy_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("privacy:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_privacy_assets_and_baselines(db)
    cls_rows = db.execute(select(DataClassificationRule)).scalars().all()
    inv = db.execute(select(DataProcessingInventory)).scalars().all()
    ret = db.execute(select(RetentionPolicyVersion)).scalars().all()
    reqs = (
        db.execute(
            select(PrivacySubjectRequest)
            .order_by(PrivacySubjectRequest.created_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    db.commit()
    return {
        "classifications": [
            {
                "dataset_name": c.dataset_name,
                "classification": c.classification,
                "encrypt_at_rest": c.encryption_required,
            }
            for c in cls_rows
        ],
        "processing_inventory": [
            {
                "purpose": i.purpose,
                "lawful_basis": i.lawful_basis,
                "retention_days": i.retention_days,
            }
            for i in inv
        ],
        "retention_policies": [
            {
                "dataset_name": r.record_category,
                "retention_days": r.retention_days,
                "framework": r.framework,
            }
            for r in ret
        ],
        "subject_requests": [
            {
                "id": q.id,
                "request_code": q.request_code,
                "request_type": q.request_type,
                "status": q.status,
                "blocked_reason": q.blocked_reason,
            }
            for q in reqs
        ],
    }


@router.post("/privacy/subject-requests")
def create_privacy_subject_request(
    payload: PrivacySubjectReqPayload,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("privacy:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    req = submit_privacy_subject_request(
        db, request_type=payload.request_type, subject_ref=payload.subject_ref
    )
    db.commit()
    return {
        "id": req.id,
        "request_code": req.request_code,
        "status": req.status,
        "blocked_reason": req.blocked_reason,
    }


@router.get("/assurance/assets-and-drift")
def list_assets_and_drift(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("config:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_privacy_assets_and_baselines(db)
    assets = db.execute(select(EnterpriseAsset)).scalars().all()
    vulns = db.execute(select(VulnerabilityRemediationRecord).limit(50)).scalars().all()
    drifts = (
        db.execute(
            select(ConfigurationDriftFinding)
            .order_by(ConfigurationDriftFinding.detected_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    tests = db.execute(select(ControlTestResult)).scalars().all()
    db.commit()
    return {
        "assets": [
            {
                "asset_code": a.asset_code,
                "asset_type": a.asset_type,
                "name": a.name,
                "criticality": a.criticality,
            }
            for a in assets
        ],
        "vulnerabilities": len(vulns),
        "drift_findings": [
            {
                "id": d.id,
                "setting_name": d.setting_key,
                "expected_value": d.expected_value,
                "actual_value": d.observed_value,
                "severity": d.severity,
            }
            for d in drifts
        ],
        "control_tests": [
            {
                "test_code": t.test_code,
                "domain": t.control_domain,
                "passed": t.passed,
                "actual_result": t.actual_result,
                "limitations": t.limitations,
            }
            for t in tests
        ],
    }


@router.post("/assurance/config-drift/scan")
def trigger_config_drift_scan(
    payload: ConfigDriftScanPayload,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("config:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    findings = run_config_drift_scan(db, override_settings=payload.override_settings)
    db.commit()
    return {"drift_count": len(findings), "findings": findings}


@router.post("/assurance/control-tests/run")
def execute_control_tests(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("compliance:assess"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    results = run_security_control_tests(db, actor_email=principal.user.email)
    db.commit()
    return {"total": len(results), "results": results}
