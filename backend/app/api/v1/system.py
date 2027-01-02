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
from app.core.tenant import resolve_effective_org_id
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
        "operating_mode": settings.operating_mode,
        "timestamp_utc": utc_now().isoformat(),
    }


@router.get("/operations-status")
def operations_status(
    _: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """Live operations telemetry status: mode, Rust/Go engines, last event, and provenance."""
    import httpx

    from app.api.v1.agents_api import compute_honest_agent_status
    from app.models.endpoint_telemetry import EndpointAgent
    from app.models.siem import SecurityAlert
    from app.models.soar_forensics import Incident
    from app.models.telemetry import SecurityEvent
    from app.siem.rust_bridge import get_rust_engine_info

    settings = get_settings()
    mode = settings.operating_mode.upper()
    if mode == "LIVE" and settings.simulation_mode:
        # Never silently fall back from LIVE to SIMULATION
        mode = "LIVE"

    total_events = int(db.execute(select(func.count(SecurityEvent.id))).scalar_one())
    last_evt_at = db.execute(select(func.max(SecurityEvent.occurred_at))).scalar_one()
    total_alerts = int(db.execute(select(func.count(SecurityAlert.id))).scalar_one())
    open_incidents = int(
        db.execute(
            select(func.count(Incident.id)).where(Incident.status.notin_(["CLOSED", "RESOLVED"]))
        ).scalar_one()
    )

    go_status = "NOT_CONFIGURED"
    go_details: dict = {}
    if settings.go_collector_health_url:
        from urllib.parse import urlparse

        parsed_go = urlparse(settings.go_collector_health_url.strip())
        go_host = (parsed_go.hostname or "").lower()
        go_port = parsed_go.port
        go_path = parsed_go.path or "/healthz"
        is_safe_loopback = (
            parsed_go.scheme in {"http", "https"}
            and go_host in {"127.0.0.1", "::1", "localhost"}
            and (go_port is not None and go_port >= 1024)
            and go_path in {"/healthz", "/health", "/readyz"}
            and not parsed_go.query
            and not parsed_go.fragment
            and not parsed_go.username
            and not parsed_go.password
            and "\\" not in settings.go_collector_health_url
        )
        if not is_safe_loopback:
            go_status = "INVALID_URL"
        else:
            pinned_host = "[::1]" if go_host == "::1" else "127.0.0.1"
            safe_health_url = f"{parsed_go.scheme}://{pinned_host}:{go_port}{go_path}"
            try:
                with httpx.Client(
                    timeout=1.5, follow_redirects=False, trust_env=False, verify=True
                ) as client:
                    with client.stream("GET", safe_health_url) as r:
                        if r.status_code == 200:
                            chunks: list[bytes] = []
                            total = 0
                            for ch in r.iter_bytes():
                                total += len(ch)
                                if total > 65536:
                                    raise ValueError(
                                        "Collector health response exceeded 64 KiB cap."
                                    )
                                chunks.append(ch)
                            go_status = "LIVE_VERIFIED"
                            raw_details = json.loads(b"".join(chunks).decode("utf-8"))
                            if isinstance(raw_details, dict):
                                allowed_go_keys = (
                                    "status",
                                    "agent_id",
                                    "queue_depth",
                                    "spool_pending",
                                    "forwarded",
                                    "dlq_count",
                                    "uptime_seconds",
                                    "channels",
                                )
                                go_details = {
                                    k: raw_details[k] for k in allowed_go_keys if k in raw_details
                                }
                        else:
                            go_status = "DEGRADED"
            except Exception:
                go_status = "DISCONNECTED"

    agent_rows = db.execute(select(EndpointAgent)).scalars().all()
    agents_online = sum(
        1
        for a in agent_rows
        if compute_honest_agent_status(a.last_heartbeat_at, a.status) == "ONLINE"
    )

    provenance_map = {
        "LIVE": "LIVE_TELEMETRY_ONLY",
        "REPLAY": "EXTERNAL_DATASET_REPLAY",
        "SIMULATION": "SYNTHETIC_SIMULATION",
        "TEST": "ISOLATED_TEST_FIXTURES",
    }

    return {
        "operating_mode": mode,
        "data_provenance": provenance_map.get(mode, "UNKNOWN"),
        "rust_engine": get_rust_engine_info(),
        "go_collector": {"status": go_status, "details": go_details},
        "agents_summary": {"total": len(agent_rows), "online": agents_online},
        "database_status": "CONNECTED",
        "telemetry": {
            "total_events": total_events,
            "last_event_at": last_evt_at.isoformat() if last_evt_at else None,
            "total_alerts": total_alerts,
            "open_incidents": open_incidents,
        },
        "checked_at": utc_now().isoformat(),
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
    request: Request = None,  # type: ignore[assignment]
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = select(AuditLog).where(AuditLog.org_id == org_id)
    count_stmt = select(func.count(AuditLog.id)).where(AuditLog.org_id == org_id)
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
