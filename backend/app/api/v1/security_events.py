"""Security Events Ingestion, Normalization, Query, Detail, and Safe CSV Export APIs."""

import json
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.agents_api import IngestActor, resolve_ingest_actor
from app.auth.schemas import StrictSchema
from app.banking.schemas import SecurityEventOut
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.tenant import apply_pg_tenant_rls_context, resolve_effective_org_id
from app.models.telemetry import SecurityEvent
from app.siem.alerts_service import export_events_csv
from app.siem.correlation import run_correlation_engine
from app.siem.ingestion import ingest_events_batch
from app.siem.rule_engine import run_detection_pipeline

router = APIRouter(prefix="/security-events", tags=["Security Events & Ingestion"])


class SingleEventIngestRequest(StrictSchema):
    source_name: str = Field(default="external-collector", min_length=2, max_length=100)
    event: dict[str, Any]
    run_detection: bool = True


class BatchEventIngestRequest(StrictSchema):
    source_name: str = Field(default="external-collector", min_length=2, max_length=100)
    events: list[dict[str, Any]] = Field(min_length=1, max_length=500)
    run_detection: bool = True


def _serialize_event(r: SecurityEvent) -> dict[str, Any]:
    return {
        "id": r.id,
        "org_id": r.org_id,
        "schema_version": r.schema_version,
        "ocsf_class_uid": r.ocsf_class_uid,
        "ocsf_version": r.ocsf_version,
        "event_type": r.event_type,
        "category": r.category,
        "severity": r.severity,
        "actor_user_id": r.actor_user_id,
        "customer_id": r.customer_id,
        "bank_account_id": r.bank_account_id,
        "transaction_id": r.transaction_id,
        "device_id": r.device_id,
        "ip_address": r.ip_address,
        "destination_ip": r.destination_ip,
        "employee_id": r.employee_id,
        "session_id": r.session_id,
        "hostname": r.hostname,
        "process_name": r.process_name,
        "rule_id": r.rule_id,
        "correlation_id": r.correlation_id,
        "summary": r.summary,
        "metadata": json.loads(r.metadata_json or "{}"),
        "source_type": r.source_type,
        "source_name": r.source_name,
        "event_action": r.event_action,
        "event_outcome": r.event_outcome,
        "ingestion_timestamp": r.ingestion_timestamp.isoformat() if r.ingestion_timestamp else None,
        "raw_event_reference": r.raw_event_reference,
        "is_synthetic": r.is_synthetic,
        "synthetic_label": r.synthetic_label,
        "occurred_at": r.occurred_at.isoformat(),
    }


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_single_event(
    payload: SingleEventIngestRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "ingest")
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
        requested_org_id=str(payload.event.get("org_id") or "") or None,
    )
    res = ingest_events_batch(
        db,
        raw_events=[payload.event],
        source_name=payload.source_name,
        correlation_id=corr_id,
        org_id=org_id,
    )
    det_res = None
    corr_res = None
    if payload.run_detection and res["accepted_event_ids"]:
        evts = list(
            db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(res["accepted_event_ids"])))
            .scalars()
            .all()
        )
        det_res = run_detection_pipeline(db, events=evts, executed_by=principal.user.id)
        corr_res = run_correlation_engine(db, events=evts)
    return {"ingestion": res, "detection": det_res, "correlation": corr_res}


@router.post("/ingest/batch", status_code=status.HTTP_201_CREATED)
def ingest_batch_events(
    payload: BatchEventIngestRequest,
    request: Request,
    actor: Annotated[IngestActor, Depends(resolve_ingest_actor("siem:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "ingest-batch")
    if actor.agent is not None:
        from app.core.audit import record_audit_log

        for ev_raw in payload.events:
            meta = ev_raw.get("metadata") if isinstance(ev_raw.get("metadata"), dict) else {}
            claimed = ev_raw.get("agent_id") or meta.get("agent_id")
            if claimed and str(claimed).strip() != actor.agent.agent_id:
                record_audit_log(
                    db,
                    actor_user_id=actor.user_id,
                    actor_email=actor.user_email,
                    action="ENDPOINT_AGENT_IMPERSONATION_BLOCKED",
                    resource_type="endpoint_agent",
                    resource_id=str(claimed).strip()[:80],
                    outcome="DENIED",
                    correlation_id=corr_id,
                    details={"authenticated_agent_id": actor.agent.agent_id},
                    org_id=actor.org_id,
                )
                db.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Agent credential cannot ingest events on behalf of another agent_id.",
                )
            claimed_org = ev_raw.get("org_id") or meta.get("org_id")
            if claimed_org and str(claimed_org).strip() != actor.org_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        "TENANT_BOUNDARY_VIOLATION: "
                        "agent cannot ingest for another organization."
                    ),
                )
    effective_org = actor.org_id
    apply_pg_tenant_rls_context(db, effective_org)
    effective_source = (
        f"agent:{actor.agent.agent_id}" if actor.agent is not None else payload.source_name
    )
    res = ingest_events_batch(
        db,
        raw_events=payload.events,
        source_name=effective_source,
        correlation_id=corr_id,
        org_id=effective_org,
    )
    det_res = None
    corr_res = None
    if payload.run_detection and res["accepted_event_ids"]:
        evts = list(
            db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(res["accepted_event_ids"])))
            .scalars()
            .all()
        )
        det_res = run_detection_pipeline(db, events=evts, executed_by=actor.user_id)
        corr_res = run_correlation_engine(db, events=evts)
    return {"ingestion": res, "detection": det_res, "correlation": corr_res}


@router.get("")
def list_security_events(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = select(SecurityEvent).where(SecurityEvent.org_id == org_id)
    count_stmt = select(func.count(SecurityEvent.id)).where(SecurityEvent.org_id == org_id)

    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
        count_stmt = count_stmt.where(SecurityEvent.severity == severity)
    if category:
        stmt = stmt.where(SecurityEvent.category == category)
        count_stmt = count_stmt.where(SecurityEvent.category == category)
    if source_type:
        stmt = stmt.where(SecurityEvent.source_type == source_type)
        count_stmt = count_stmt.where(SecurityEvent.source_type == source_type)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type.ilike(f"%{event_type}%"))
        count_stmt = count_stmt.where(SecurityEvent.event_type.ilike(f"%{event_type}%"))
    if search and search.strip():
        q = f"%{search.strip()}%"
        cond = (
            SecurityEvent.summary.ilike(q)
            | SecurityEvent.event_type.ilike(q)
            | SecurityEvent.ip_address.ilike(q)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if date_from:
        stmt = stmt.where(SecurityEvent.occurred_at >= date_from)
        count_stmt = count_stmt.where(SecurityEvent.occurred_at >= date_from)
    if date_to:
        stmt = stmt.where(SecurityEvent.occurred_at <= date_to)
        count_stmt = count_stmt.where(SecurityEvent.occurred_at <= date_to)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(SecurityEvent.occurred_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            SecurityEventOut(
                id=r.id,
                schema_version=r.schema_version,
                event_type=r.event_type,
                category=r.category,
                severity=r.severity,
                actor_user_id=r.actor_user_id,
                customer_id=r.customer_id,
                bank_account_id=r.bank_account_id,
                transaction_id=r.transaction_id,
                device_id=r.device_id,
                ip_address=r.ip_address,
                destination_ip=r.destination_ip,
                employee_id=r.employee_id,
                session_id=r.session_id,
                hostname=r.hostname,
                process_name=r.process_name,
                rule_id=r.rule_id,
                correlation_id=r.correlation_id,
                summary=r.summary,
                metadata=json.loads(r.metadata_json or "{}"),
                source_type=r.source_type,
                source_name=r.source_name,
                event_action=r.event_action,
                event_outcome=r.event_outcome,
                ingestion_timestamp=r.ingestion_timestamp,
                raw_event_reference=r.raw_event_reference,
                is_synthetic=r.is_synthetic,
                synthetic_label=r.synthetic_label,
                occurred_at=r.occurred_at,
            )
            for r in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/stats")
def security_event_stats(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    by_sev = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id))
        .where(SecurityEvent.org_id == org_id)
        .group_by(SecurityEvent.severity)
    ).all()
    by_cat = db.execute(
        select(SecurityEvent.category, func.count(SecurityEvent.id))
        .where(SecurityEvent.org_id == org_id)
        .group_by(SecurityEvent.category)
    ).all()
    by_src = db.execute(
        select(SecurityEvent.source_type, func.count(SecurityEvent.id))
        .where(SecurityEvent.org_id == org_id)
        .group_by(SecurityEvent.source_type)
    ).all()
    return {
        "by_severity": {k: int(v) for k, v in by_sev},
        "by_category": {k: int(v) for k, v in by_cat},
        "by_source_type": {k: int(v) for k, v in by_src},
    }


@router.get("/export")
def export_security_events(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
) -> PlainTextResponse:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = select(SecurityEvent).where(SecurityEvent.org_id == org_id)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    rows = db.execute(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)).scalars().all()
    csv_body = export_events_csv(list(rows))
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=bankshield_security_events.csv"},
    )


@router.get("/{event_id}")
def get_security_event_detail(
    event_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    row = db.get(SecurityEvent, event_id)
    if row is None or row.org_id != org_id:
        raise HTTPException(status_code=404, detail="Security event not found.")
    return _serialize_event(row)
