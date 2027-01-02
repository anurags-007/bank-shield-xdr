"""BANK-SHIELD XDR v2.2 Distributed Pipeline, OCSF Search, Multi-Tenancy & Observability API."""

from __future__ import annotations

import json
import os
import uuid
from typing import Annotated, Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.logging import get_logger, sanitize_exception_message
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now
from app.core.telemetry_metrics import AGENT_ONLINE_GAUGE, collect_observability_snapshot
from app.core.tenant import (
    apply_pg_tenant_rls_context,
    ensure_default_organization,
    resolve_effective_org_id,
    validate_org_id_format,
)
from app.distributed.broker import get_broker_status, replay_dead_letter_events
from app.distributed.opensearch_store import (
    build_ism_lifecycle_policy,
    flush_opensearch_outbox,
    get_opensearch_status,
    search_events_distributed,
)
from app.models.correlation import SavedHuntQuery
from app.models.distributed import DistributedWorkerHeartbeat, SavedInvestigation
from app.models.endpoint_telemetry import EndpointAgent
from app.models.iam import Organization
from app.siem.normalizer import normalize_event
from app.siem.ocsf import normalize_ocsf_batch_rust_or_py
from app.siem.rust_bridge import get_rust_engine_info

logger = get_logger("bankshield.api.distributed")

router = APIRouter(prefix="/distributed", tags=["Distributed XDR, Search & Multi-Tenancy"])


class StrictDistModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateOrgRequest(StrictDistModel):
    id: str | None = Field(default=None, min_length=3, max_length=64)
    slug: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=160)
    plan_tier: str = Field(default="ENTERPRISE_LAB", max_length=32)
    retention_days: int = Field(default=90, ge=7, le=3650)


class DistributedSearchRequest(StrictDistModel):
    query: str = Field(default="", max_length=200)
    severity: str | None = Field(default=None, max_length=16)
    source_type: str | None = Field(default=None, max_length=48)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0, le=10000)


class SavedSearchRequest(StrictDistModel):
    name: str = Field(min_length=3, max_length=120)
    query_params: dict[str, Any] = Field(default_factory=dict)


class SavedInvestigationRequest(StrictDistModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=2000)
    query_params: dict[str, Any] = Field(default_factory=dict)
    findings_summary: dict[str, Any] = Field(default_factory=dict)


class WorkerHeartbeatIn(StrictDistModel):
    worker_id: str = Field(min_length=2, max_length=80)
    worker_type: str = Field(default="RUST_WORKER", max_length=32)
    status: str = Field(default="LIVE", max_length=24)
    rule_cache_version: int = Field(default=1, ge=1)
    events_processed: int = Field(default=0, ge=0)
    alerts_emitted: int = Field(default=0, ge=0)
    dedup_suppressed: int = Field(default=0, ge=0)
    watermark_epoch_s: int = Field(default=0, ge=0)
    queue_depth: int = Field(default=0, ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class OcsfNormalizeRequest(StrictDistModel):
    source_name: str = Field(default="ocsf-preview", max_length=80)
    events: list[dict[str, Any]] = Field(min_length=1, max_length=100)


def _probe_http_component(raw_url: str, health_path: str, name: str) -> dict[str, Any]:
    if not raw_url.strip():
        return {
            "component": name,
            "state": "NOT_CONFIGURED",
            "url": None,
            "detail": "Not configured",
        }
    parsed = urlparse(raw_url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or host not in {
        "127.0.0.1",
        "localhost",
        "gateway",
        "worker",
        "go-gateway",
        "bsx-worker",
    }:
        return {
            "component": name,
            "state": "DEGRADED",
            "url": "configured",
            "detail": "Host not allowlisted",
        }
    try:
        with httpx.Client(timeout=2.0, follow_redirects=False, trust_env=False) as client:
            r = client.get(f"{raw_url.rstrip('/')}{health_path}")
            if r.status_code == 200:
                data = r.json() if "json" in r.headers.get("content-type", "") else {}
                return {"component": name, "state": "LIVE", "detail": "Healthy", "telemetry": data}
            return {
                "component": name,
                "state": "DEGRADED",
                "detail": f"HTTP {r.status_code}",
            }
    except Exception as exc:
        logger.warning(
            "component_health_probe_failed",
            extra={"component": name, "detail": sanitize_exception_message(exc)},
        )
        return {
            "component": name,
            "state": "OFFLINE",
            "detail": "Component unreachable or health probe failed.",
        }


@router.get("/pipeline-health")
def distributed_pipeline_health(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    settings = get_settings()
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    gw_status = _probe_http_component(settings.go_gateway_url, "/healthz", "go_ingestion_gateway")
    rw_status = _probe_http_component(settings.rust_worker_url, "/healthz", "rust_worker_daemon")
    broker_st = get_broker_status(db)
    os_st = get_opensearch_status(db)
    rust_info = get_rust_engine_info()
    obs = collect_observability_snapshot()

    workers = (
        db.execute(
            select(DistributedWorkerHeartbeat)
            .order_by(DistributedWorkerHeartbeat.last_heartbeat_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    agents_total = int(
        db.execute(
            select(func.count(EndpointAgent.id)).where(EndpointAgent.org_id == org_id)
        ).scalar_one()
        or 0
    )
    agents_online = int(
        db.execute(
            select(func.count(EndpointAgent.id)).where(
                EndpointAgent.org_id == org_id,
                EndpointAgent.status == "ONLINE",
                EndpointAgent.is_revoked.is_(False),
            )
        ).scalar_one()
        or 0
    )
    AGENT_ONLINE_GAUGE.set(agents_online)

    mode = settings.operating_mode.upper()
    return {
        "operating_mode": mode,
        "deployment_profile": settings.deployment_profile,
        "org_id": org_id,
        "database_dialect": "sqlite" if settings.is_sqlite else "postgresql",
        "gateway": gw_status,
        "broker": broker_st,
        "opensearch": os_st,
        "rust_in_process": rust_info,
        "rust_worker_daemon": rw_status,
        "registered_workers": [
            {
                "worker_id": w.worker_id,
                "worker_type": w.worker_type,
                "status": w.status,
                "rule_cache_version": w.rule_cache_version,
                "events_processed": w.events_processed,
                "alerts_emitted": w.alerts_emitted,
                "dedup_suppressed": w.dedup_suppressed,
                "watermark_epoch_s": w.watermark_epoch_s,
                "queue_depth": w.queue_depth,
                "last_heartbeat_at": w.last_heartbeat_at.isoformat(),
            }
            for w in workers
        ],
        "agents_summary": {"total": agents_total, "online": agents_online},
        "observability": obs,
        "otel_configured": bool(
            (
                settings.otel_exporter_otlp_endpoint
                or os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
            ).strip()
        ),
        "checked_at_utc": utc_now().isoformat(),
    }


@router.post("/search/events")
def distributed_search_events(
    payload: DistributedSearchRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    return search_events_distributed(
        db,
        org_id=org_id,
        query_text=payload.query,
        severity=payload.severity,
        source_type=payload.source_type,
        limit=payload.limit,
        offset=payload.offset,
    )


@router.get("/logs/explore")
def explore_logs_get(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
    q: str = Query(default="", max_length=200),
    severity: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    return search_events_distributed(
        db,
        org_id=org_id,
        query_text=q,
        severity=severity,
        source_type=source_type,
        limit=limit,
        offset=offset,
    )


@router.get("/saved-searches")
def list_saved_searches(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict[str, Any]]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    rows = (
        db.execute(
            select(SavedHuntQuery)
            .where(SavedHuntQuery.org_id == org_id)
            .order_by(SavedHuntQuery.created_at.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "name": r.name,
            "query_params": json.loads(r.query_params_json or "{}"),
            "created_by_user_id": r.created_by_user_id,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/saved-searches", status_code=status.HTTP_201_CREATED)
def create_saved_search(
    payload: SavedSearchRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    rec = SavedHuntQuery(
        org_id=org_id,
        name=f"{org_id}:{payload.name.strip()}"[:120],
        query_params_json=json.dumps(payload.query_params),
        created_by_user_id=principal.user.id,
    )
    db.add(rec)
    db.commit()
    return {"id": rec.id, "org_id": rec.org_id, "name": rec.name}


@router.get("/saved-investigations")
def list_saved_investigations(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict[str, Any]]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    rows = (
        db.execute(
            select(SavedInvestigation)
            .where(SavedInvestigation.org_id == org_id)
            .order_by(SavedInvestigation.created_at.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "name": r.name,
            "description": r.description,
            "query_params": json.loads(r.query_params_json or "{}"),
            "findings_summary": json.loads(r.findings_summary_json or "{}"),
            "status": r.status,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/saved-investigations", status_code=status.HTTP_201_CREATED)
def create_saved_investigation(
    payload: SavedInvestigationRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    rec = SavedInvestigation(
        org_id=org_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        query_params_json=json.dumps(payload.query_params),
        findings_summary_json=json.dumps(payload.findings_summary),
        created_by_user_id=principal.user.id,
    )
    db.add(rec)
    db.commit()
    return {"id": rec.id, "org_id": rec.org_id, "name": rec.name, "status": rec.status}


@router.get("/organizations")
def list_organizations(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict[str, Any]]:
    ensure_default_organization(db)
    if "super_admin" in principal.roles:
        rows = (
            db.execute(select(Organization).order_by(Organization.created_at.asc()))
            .scalars()
            .all()
        )
    else:
        org = db.get(Organization, principal.org_id)
        rows = [org] if org is not None else []
    return [
        {
            "id": o.id,
            "slug": o.slug,
            "name": o.name,
            "status": o.status,
            "plan_tier": o.plan_tier,
            "retention_days": o.retention_days,
            "ism_policy_preview": build_ism_lifecycle_policy(o.retention_days),
            "created_at": o.created_at.isoformat(),
        }
        for o in rows
    ]


@router.post("/organizations", status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: CreateOrgRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("users:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    if "super_admin" not in principal.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super_admin can provision organizations.",
        )
    org_id = validate_org_id_format(payload.id or f"org-{payload.slug.strip().lower()}")
    slug = payload.slug.strip().lower()
    if db.get(Organization, org_id) or (
        db.execute(select(Organization).where(Organization.slug == slug)).scalar_one_or_none()
    ):
        raise HTTPException(status_code=409, detail="Organization ID or slug already exists.")
    org = Organization(
        id=org_id,
        slug=slug,
        name=payload.name.strip(),
        status="ACTIVE",
        plan_tier=payload.plan_tier.strip().upper(),
        retention_days=payload.retention_days,
    )
    db.add(org)
    apply_pg_tenant_rls_context(db, principal.org_id)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ORGANIZATION_CREATED",
        resource_type="organization",
        resource_id=org.id,
        outcome="SUCCESS",
        correlation_id=getattr(request.state, "correlation_id", "org-create"),
        details={"slug": slug, "retention_days": payload.retention_days},
        org_id=principal.org_id,
    )
    db.commit()
    return {
        "id": org.id,
        "slug": org.slug,
        "name": org.name,
        "status": org.status,
        "retention_days": org.retention_days,
    }


@router.post("/broker/replay")
def trigger_dlq_replay(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    return replay_dead_letter_events(db, org_id=org_id, limit=limit)


@router.post("/search/flush-outbox")
def trigger_opensearch_outbox_flush(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    return flush_opensearch_outbox(db, org_id=org_id)


@router.post("/workers/heartbeat")
def record_worker_heartbeat(
    payload: WorkerHeartbeatIn,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    row = db.execute(
        select(DistributedWorkerHeartbeat).where(
            DistributedWorkerHeartbeat.worker_id == payload.worker_id
        )
    ).scalar_one_or_none()
    now = utc_now()
    if row is None:
        row = DistributedWorkerHeartbeat(
            id=str(uuid.uuid4()),
            worker_id=payload.worker_id,
            worker_type=payload.worker_type.upper(),
            status=payload.status.upper(),
            rule_cache_version=payload.rule_cache_version,
            events_processed=payload.events_processed,
            alerts_emitted=payload.alerts_emitted,
            dedup_suppressed=payload.dedup_suppressed,
            watermark_epoch_s=payload.watermark_epoch_s,
            queue_depth=payload.queue_depth,
            metadata_json=json.dumps(payload.metadata),
            last_heartbeat_at=now,
        )
        db.add(row)
    else:
        row.status = payload.status.upper()
        row.rule_cache_version = payload.rule_cache_version
        row.events_processed = payload.events_processed
        row.alerts_emitted = payload.alerts_emitted
        row.dedup_suppressed = payload.dedup_suppressed
        row.watermark_epoch_s = payload.watermark_epoch_s
        row.queue_depth = payload.queue_depth
        row.metadata_json = json.dumps(payload.metadata)
        row.last_heartbeat_at = now
    db.commit()
    return {"worker_id": row.worker_id, "status": row.status}


@router.post("/ocsf/normalize")
def normalize_events_to_ocsf(
    payload: OcsfNormalizeRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    scoped = [{**ev, "org_id": org_id} for ev in payload.events]
    ts_iso = utc_now().isoformat()
    rust_res = normalize_ocsf_batch_rust_or_py(
        scoped,
        default_source_name=payload.source_name,
        default_occurred_at_iso=ts_iso,
    )
    if rust_res is not None:
        return {"engine": "rust_ocsf", "org_id": org_id, "items": rust_res}
    items = [normalize_event(ev, default_source_name=payload.source_name) for ev in scoped]
    return {"engine": "python_ocsf", "org_id": org_id, "items": items}
