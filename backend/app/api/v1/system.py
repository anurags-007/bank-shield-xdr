"""System health, deep telemetry, and tamper-evident audit log endpoints."""

import json
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.auth.schemas import AuditLogEntryOut, AuditVerifyResponse
from app.core.audit import record_audit_log, verify_audit_chain
from app.core.cache import get_all_cache_stats
from app.core.config import get_settings
from app.core.database import get_db
from app.core.job_worker import (
    cancel_background_job,
    claim_and_run_pending_jobs,
    enqueue_background_job,
)
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now
from app.core.telemetry_buffer import get_telemetry_buffer_stats
from app.models.enterprise_grc import AsyncBackgroundJob
from app.models.governance import AuditLog, SystemHealth
from app.models.iam import LoginEvent, Role, User, UserSession

router = APIRouter(prefix="/system", tags=["System & Governance"])


@router.get("/health")
def liveness_health() -> dict:
    """Minimal liveness probe (no sensitive infrastructure metadata)."""
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "simulation_mode": settings.simulation_mode,
        "timestamp_utc": utc_now().isoformat(),
    }


@router.get("/health/deep")
def deep_system_health(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """Authenticated deep health check measuring live DB latency and real database counts."""
    settings = get_settings()
    start = time.perf_counter()
    db.execute(text("SELECT 1"))
    db_latency_ms = round((time.perf_counter() - start) * 1000, 2)

    users_count = db.execute(select(func.count(User.id))).scalar_one()
    roles_count = db.execute(select(func.count(Role.id))).scalar_one()
    active_sessions = db.execute(
        select(func.count(UserSession.id)).where(UserSession.is_revoked.is_(False))
    ).scalar_one()
    login_events_count = db.execute(select(func.count(LoginEvent.id))).scalar_one()
    audit_count = db.execute(select(func.count(AuditLog.id))).scalar_one()

    components = (
        db.execute(select(SystemHealth).order_by(SystemHealth.component.asc())).scalars().all()
    )
    return {
        "status": "HEALTHY",
        "deployment_profile": settings.deployment_profile,
        "display_timezone": settings.display_timezone,
        "simulation_mode": settings.simulation_mode,
        "database_dialect": db.bind.dialect.name if db.bind else "unknown",
        "database_latency_ms": db_latency_ms,
        "metrics_observed": {
            "users_total": users_count,
            "roles_total": roles_count,
            "active_sessions": active_sessions,
            "login_events_total": login_events_count,
            "audit_logs_total": audit_count,
        },
        "components": [
            {
                "component": c.component,
                "status": c.status,
                "latency_ms": db_latency_ms if c.component == "database_engine" else c.latency_ms,
                "details": json.loads(c.details_json or "{}"),
                "checked_at": c.checked_at.isoformat(),
            }
            for c in components
        ],
        "checked_at_utc": utc_now().isoformat(),
    }


@router.get("/audit-logs")
def list_audit_logs(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    action: str | None = Query(default=None, max_length=100),
) -> dict:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
        count_stmt = count_stmt.where(AuditLog.action.ilike(f"%{action}%"))

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(AuditLog.sequence_no.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )

    return {
        "items": [
            AuditLogEntryOut(
                id=r.id,
                sequence_no=r.sequence_no,
                actor_email=r.actor_email,
                action=r.action,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                outcome=r.outcome,
                ip_address=r.ip_address,
                correlation_id=r.correlation_id,
                details=json.loads(r.details_json or "{}"),
                prev_hash=r.prev_hash,
                entry_hash=r.entry_hash,
                created_at=r.created_at,
            )
            for r in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("/audit-logs/verify", response_model=AuditVerifyResponse)
def verify_audit_logs(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("audit:verify"))],
    db: Annotated[Session, Depends(get_db)],
) -> AuditVerifyResponse:
    result = verify_audit_chain(db)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AUDIT_CHAIN_VERIFIED",
        resource_type="audit_logs",
        outcome="SUCCESS" if result["valid"] else "ALERT",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details=result,
    )
    db.commit()
    return AuditVerifyResponse(**result, verified_at=utc_now())


class EnqueueJobBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_type: str = Field(min_length=3, max_length=48)
    payload: dict = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, max_length=96)
    max_retries: int = Field(default=3, ge=0, le=10)


@router.get("/cache-stats")
def get_cache_and_buffer_stats(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
) -> dict:
    """Return bounded cache hit/miss metrics and async telemetry buffer depth."""
    return {
        "caches": get_all_cache_stats(),
        "telemetry_buffer": get_telemetry_buffer_stats(),
    }


@router.post("/jobs/enqueue", status_code=201)
def enqueue_job_endpoint(
    payload: EnqueueJobBody,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if "auditor" in principal.roles:
        raise HTTPException(status_code=403, detail="Read-only auditor cannot enqueue jobs.")
    try:
        job = enqueue_background_job(
            db,
            job_type=payload.job_type,
            payload=payload.payload,
            idempotency_key=payload.idempotency_key,
            max_retries=payload.max_retries,
            actor_user_id=principal.user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {
        "id": job.id,
        "job_code": job.job_code,
        "job_type": job.job_type,
        "status": job.status,
        "idempotency_key": job.idempotency_key,
    }


@router.post("/jobs/process")
def process_jobs_endpoint(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
    max_jobs: int = Query(default=10, ge=1, le=50),
) -> dict:
    if "auditor" in principal.roles:
        raise HTTPException(status_code=403, detail="Read-only auditor cannot run workers.")
    out = claim_and_run_pending_jobs(db, max_jobs=max_jobs)
    db.commit()
    return out


@router.get("/jobs")
def list_jobs_endpoint(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(
            select(AsyncBackgroundJob)
            .order_by(AsyncBackgroundJob.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": j.id,
            "job_code": j.job_code,
            "job_type": j.job_type,
            "status": j.status,
            "progress_pct": j.progress_pct,
            "retry_count": j.retry_count,
            "dead_letter_reason": j.dead_letter_reason,
            "created_at": j.created_at.isoformat(),
        }
        for j in rows
    ]


@router.post("/jobs/{job_id}/cancel")
def cancel_job_endpoint(
    job_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if "auditor" in principal.roles:
        raise HTTPException(status_code=403, detail="Read-only auditor cannot cancel jobs.")
    try:
        j = cancel_background_job(db, job_id=job_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": j.id, "job_code": j.job_code, "status": j.status}
