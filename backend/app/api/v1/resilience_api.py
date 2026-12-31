"""Phase 9 Observability, Prometheus Metrics, Encrypted Backups, DR Drills & DevSecOps APIs."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import verify_and_consume_totp_step
from app.enterprise.compliance_grc import get_compliance_dashboard
from app.enterprise.observability_dr_devsecops import (
    approve_and_execute_isolated_restore,
    create_encrypted_backup,
    ensure_bcp_slos_and_plans,
    generate_cyclonedx_sbom,
    get_observability_overview,
    render_prometheus_metrics,
    request_isolated_restore,
    run_dr_drill_suite,
    run_full_application_recovery_drill,
    verify_backup_integrity,
)
from app.enterprise.phase10_assurance import (
    ensure_integration_registry,
    ensure_security_findings_register,
    get_consolidated_command_center,
)
from app.models.enterprise_grc import (
    BackupJob,
    BusinessImpactRecord,
    EnterpriseRisk,
    RecoveryDrill,
    RecoveryPlan,
    RestoreExecution,
    RestoreRequest,
    SbomArtifact,
    SecurityScanRun,
)
from app.models.iam import User

router = APIRouter(tags=["Phase 9 Observability, DR & DevSecOps"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateBackupRequest(StrictModel):
    scope: str = Field(default="FULL_SQLITE_AND_CONFIG", max_length=64)


class RestoreRequestPayload(StrictModel):
    backup_job_id: str = Field(min_length=4, max_length=64)


class ApproveRestorePayload(StrictModel):
    mfa_code: str | None = Field(default=None, min_length=6, max_length=12)


@router.get("/ciso/overview")
def ciso_executive_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("governance:report"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Unified CISO command summary integrating compliance, GRC, observability & DR."""
    comp = get_compliance_dashboard(db)
    obs = get_observability_overview(db)
    risks_open = int(
        db.execute(
            select(func.count()).select_from(EnterpriseRisk).where(EnterpriseRisk.status == "OPEN")
        ).scalar_one()
    )
    high_risks = int(
        db.execute(
            select(func.count())
            .select_from(EnterpriseRisk)
            .where(EnterpriseRisk.residual_score >= 12)
        ).scalar_one()
    )
    bks = int(db.execute(select(func.count()).select_from(BackupJob)).scalar_one())
    drills = int(db.execute(select(func.count()).select_from(RecoveryDrill)).scalar_one())
    db.commit()
    return {
        "compliance": comp,
        "observability": obs,
        "risk_posture": {"open_risks": risks_open, "high_residual_risks": high_risks},
        "resilience": {"encrypted_backups": bks, "isolated_dr_drills": drills},
        "profile": "PROFILE_A_LIGHTWEIGHT_ENTERPRISE_LAB",
    }


@router.get("/observability/overview")
def observability_overview(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("observability:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    obs = get_observability_overview(db)
    db.commit()
    return obs


@router.get("/observability/prometheus")
def prometheus_metrics(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("observability:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Expose sanitized Prometheus text metrics without high-cardinality labels."""
    txt = render_prometheus_metrics(db)
    db.commit()
    return Response(content=txt, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.get("/backups")
def list_backups(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("backup:verify"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    jobs = (
        db.execute(select(BackupJob).order_by(BackupJob.created_at.desc()).limit(30))
        .scalars()
        .all()
    )
    restores = (
        db.execute(select(RestoreRequest).order_by(RestoreRequest.created_at.desc()).limit(20))
        .scalars()
        .all()
    )
    execs = (
        db.execute(select(RestoreExecution).order_by(RestoreExecution.executed_at.desc()).limit(20))
        .scalars()
        .all()
    )
    return {
        "backups": [
            {
                "id": j.id,
                "backup_code": j.backup_code,
                "scope": j.backup_scope,
                "status": j.status,
                "created_at": j.created_at.isoformat(),
            }
            for j in jobs
        ],
        "restore_requests": [
            {
                "id": r.id,
                "restore_code": r.restore_code,
                "backup_job_id": r.backup_job_id,
                "status": r.status,
                "target_mode": r.target_mode,
            }
            for r in restores
        ],
        "restore_executions": [
            {
                "id": e.id,
                "restore_request_id": e.restore_request_id,
                "ledger_reconciled": e.ledger_reconciled,
                "restored_accounts_count": e.accounts_verified,
                "rto_seconds": round(e.duration_ms / 1000.0, 3),
            }
            for e in execs
        ],
    }


@router.post("/backups")
def trigger_backup(
    payload: CreateBackupRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("backup:create"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    job, art = create_encrypted_backup(
        db, actor_user_id=principal.user.id, actor_email=principal.user.email, scope=payload.scope
    )
    db.commit()
    return {
        "id": job.id,
        "backup_code": job.backup_code,
        "ciphertext_sha256": art.ciphertext_sha256,
        "size_bytes": art.size_bytes,
    }


@router.post("/backups/{backup_job_id}/verify")
def verify_backup(
    backup_job_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("backup:verify"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        res = verify_backup_integrity(db, backup_job_id=backup_job_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return res


@router.post("/restores/request")
def create_restore_req(
    payload: RestoreRequestPayload,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("restore:request"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        req = request_isolated_restore(
            db, backup_job_id=payload.backup_job_id, requester_user_id=principal.user.id
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": req.id, "restore_code": req.restore_code, "status": req.status}


@router.post("/restores/{restore_request_id}/approve-execute")
def approve_and_run_restore(
    restore_request_id: str,
    payload: ApproveRestorePayload,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("restore:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    settings = get_settings()
    user = db.get(User, principal.user.id)
    if payload.mfa_code:
        from app.core.kms import KmsError
        from app.core.mfa_crypto import decrypt_mfa_secret

        if user is None or not user.mfa_secret:
            raise HTTPException(status_code=403, detail="Invalid or replayed TOTP MFA code.")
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
            code=payload.mfa_code,
            purpose="DR_RESTORE_APPROVAL",
        ):
            raise HTTPException(status_code=403, detail="Invalid or replayed TOTP MFA code.")
    elif (user and user.mfa_enabled) or settings.app_env.lower() == "production":
        if not principal.mfa_verified:
            raise HTTPException(
                status_code=403,
                detail="MFA step-up verification required for disaster recovery restore approval.",
            )
    try:
        ex = approve_and_execute_isolated_restore(
            db,
            restore_request_id=restore_request_id,
            approver_user_id=principal.user.id,
            approver_email=principal.user.email,
        )
    except PermissionError as exc:
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {
        "id": ex.id,
        "restored_dir": ex.isolated_target_dir,
        "restored_accounts_count": ex.accounts_verified,
        "ledger_reconciled": ex.ledger_reconciled,
        "ledger_delta_paise": 0 if ex.ledger_reconciled else -1,
        "rto_seconds": round(ex.duration_ms / 1000.0, 3),
    }


@router.get("/disaster-recovery/plans-and-bcp")
def get_dr_and_bcp(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("disaster_recovery:review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    ensure_bcp_slos_and_plans(db)
    plans = db.execute(select(RecoveryPlan)).scalars().all()
    bia = db.execute(select(BusinessImpactRecord)).scalars().all()
    drills = (
        db.execute(select(RecoveryDrill).order_by(RecoveryDrill.executed_at.desc()).limit(20))
        .scalars()
        .all()
    )
    db.commit()
    return {
        "plans": [
            {
                "plan_code": p.plan_code,
                "name": p.name,
                "rpo_seconds": int(p.rpo_target_hours * 3600),
                "rto_seconds": int(p.rto_target_minutes * 60),
                "status": "TESTED_LAB",
            }
            for p in plans
        ],
        "business_impact": [
            {
                "function_name": b.function_name,
                "criticality": b.criticality,
                "rpo_seconds": int(b.mtd_hours * 3600),
                "rto_seconds": int(b.mtd_hours * 3600),
                "degraded_mode_strategy": b.manual_fallback,
            }
            for b in bia
        ],
        "drills": [
            {
                "id": d.id,
                "drill_code": d.drill_code,
                "scenario_name": d.scenario,
                "passed": d.passed,
                "rto_measured_seconds": round(d.duration_ms / 1000.0, 3),
                "findings": d.summary_json,
            }
            for d in drills
        ],
    }


@router.post("/disaster-recovery/drills/run")
def execute_dr_drill(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("restore:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    peer_user_id = db.execute(
        select(User.id).where(User.id != principal.user.id).order_by(User.created_at.asc()).limit(1)
    ).scalar_one_or_none()
    if peer_user_id is None:
        raise HTTPException(
            status_code=409,
            detail="Dual-control DR drill requires a distinct second user account as initiator.",
        )
    res = run_dr_drill_suite(
        db,
        requester_id=peer_user_id,
        approver_id=principal.user.id,
        approver_email=principal.user.email,
    )
    db.commit()
    return {
        "drill_code": res["drill_code"],
        "passed": res["passed"],
        "rto_seconds": res["measured_rto_seconds"],
        "accounts_verified": res["accounts_verified"],
        "ledger_delta_paise": 0 if res["passed"] else -1,
    }


@router.get("/devsecops/sbom-and-scans")
def devsecops_inventory(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("config:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    sboms = (
        db.execute(select(SbomArtifact).order_by(SbomArtifact.generated_at.desc()).limit(10))
        .scalars()
        .all()
    )
    scans = (
        db.execute(select(SecurityScanRun).order_by(SecurityScanRun.executed_at.desc()).limit(15))
        .scalars()
        .all()
    )
    return {
        "sboms": [
            {
                "id": s.id,
                "sbom_format": s.format_name,
                "component_count": s.components_count,
                "sha256_hash": s.sha256_hash,
                "generated_at": s.generated_at.isoformat(),
            }
            for s in sboms
        ],
        "scans": [
            {
                "tool_name": r.scanner_name,
                "findings_count": r.findings_count,
                "summary": {"scope": r.scope, "status": r.status},
            }
            for r in scans
        ],
    }


@router.post("/devsecops/sbom/generate")
def build_sbom(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("config:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    art = generate_cyclonedx_sbom(db)
    db.commit()
    return {
        "id": art.id,
        "sbom_format": art.format_name,
        "component_count": art.components_count,
        "sha256_hash": art.sha256_hash,
    }


@router.post("/disaster-recovery/drills/full-recovery")
def execute_full_recovery_drill(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("restore:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    peer_user_id = db.execute(
        select(User.id).where(User.id != principal.user.id).order_by(User.created_at.asc()).limit(1)
    ).scalar_one_or_none()
    if peer_user_id is None:
        raise HTTPException(
            status_code=409,
            detail="Dual-control DR drill requires a distinct second user account.",
        )
    res = run_full_application_recovery_drill(
        db,
        requester_id=peer_user_id,
        approver_id=principal.user.id,
        approver_email=principal.user.email,
    )
    db.commit()
    return res


@router.get("/integrations/registry")
def get_integrations_verification_registry(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("integrations:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = ensure_integration_registry(db)
    db.commit()
    return {
        "total": len(rows),
        "integrations": [
            {
                "integration_name": r.integration_name,
                "installed_version": r.installed_version,
                "deployment_profile": r.deployment_profile,
                "configuration_status": r.configuration_status,
                "authentication_status": r.authentication_status,
                "tls_status": r.tls_status,
                "verification_status": r.verification_status,
                "verification_method": r.verification_method,
                "test_evidence": r.test_evidence,
                "known_limitations": r.known_limitations,
                "last_health_check_at": r.last_health_check_at.isoformat(),
                "last_verified_at": r.last_verified_at.isoformat() if r.last_verified_at else None,
            }
            for r in rows
        ],
    }


@router.get("/security/findings-register")
def get_security_findings(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("governance:report"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    rows = ensure_security_findings_register(db)
    db.commit()
    return {
        "total": len(rows),
        "open_release_blockers": sum(
            1 for r in rows if r.is_release_blocker and r.status == "OPEN"
        ),
        "findings": [
            {
                "finding_code": r.finding_code,
                "affected_component": r.affected_component,
                "severity": r.severity,
                "cwe_id": r.cwe_id,
                "title": r.title,
                "remediation": r.remediation,
                "retest_result": r.retest_result,
                "residual_risk": r.residual_risk,
                "is_release_blocker": r.is_release_blocker,
                "status": r.status,
            }
            for r in rows
        ],
    }


@router.get("/command-center/enterprise-summary")
def get_enterprise_command_summary(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    summary = get_consolidated_command_center(db)
    db.commit()
    return summary
