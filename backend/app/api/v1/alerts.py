"""SOC Alert Management, Evidence, Timeline, and Suppression Rules APIs."""

import json
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.core.audit import record_audit_log
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now
from app.core.tenant import resolve_effective_org_id
from app.models.siem import (
    AlertEvidence,
    AlertNote,
    AlertStatusHistory,
    AlertSuppression,
    SecurityAlert,
)
from app.models.telemetry import SecurityEvent
from app.siem import alerts_service

router = APIRouter(prefix="/alerts", tags=["SIEM — Security Alerts"])


class AlertActionRequest(StrictSchema):
    reason: str = Field(default="", max_length=255)


class AssignAlertRequest(StrictSchema):
    assignee_user_id: str
    reason: str = Field(default="", max_length=255)


class ClassifyAlertRequest(StrictSchema):
    classification: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_POSITIVE", "INCONCLUSIVE"]
    reason: str = Field(default="", max_length=255)


class ModifySeverityRequest(StrictSchema):
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    reason: str = Field(min_length=3, max_length=255)


class AddNoteRequest(StrictSchema):
    note: str = Field(min_length=2, max_length=2000)


class CreateSuppressionRequest(StrictSchema):
    rule_code: str = Field(min_length=1, max_length=64)
    field_name: Literal[
        "ip_address", "actor_user_id", "customer_id", "bank_account_id", "source_name"
    ]
    field_value: str = Field(min_length=1, max_length=255)
    reason: str = Field(min_length=3, max_length=255)
    duration_hours: int = Field(default=24, ge=1, le=720)


def _req_meta(request: Request) -> tuple[str, str]:
    return (
        request.client.host if request.client else "127.0.0.1",
        getattr(request.state, "correlation_id", "unknown"),
    )


def _alert_out(a: SecurityAlert) -> dict:
    return {
        "id": a.id,
        "org_id": a.org_id,
        "alert_code": a.alert_code,
        "rule_id": a.rule_id,
        "rule_code": a.rule_code,
        "rule_version": a.rule_version,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "confidence": a.confidence,
        "status": a.status,
        "classification": a.classification,
        "dedup_fingerprint": a.dedup_fingerprint,
        "occurrence_count": a.occurrence_count,
        "assigned_to_user_id": a.assigned_to_user_id,
        "mitre_techniques": json.loads(a.mitre_techniques_json or "[]"),
        "investigation_recommendations": a.investigation_recommendations,
        "related_account_ids": json.loads(a.related_account_ids_json or "[]"),
        "related_transaction_ids": json.loads(a.related_transaction_ids_json or "[]"),
        "related_device_ids": json.loads(a.related_device_ids_json or "[]"),
        "related_user_ids": json.loads(a.related_user_ids_json or "[]"),
        "is_suppressed": a.is_suppressed,
        "first_seen_at": a.first_seen_at.isoformat(),
        "last_seen_at": a.last_seen_at.isoformat(),
        "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
        "created_at": a.created_at.isoformat(),
    }


@router.get("")
def list_alerts(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:read"))],
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    classification: str | None = Query(default=None),
    include_suppressed: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = select(SecurityAlert).where(SecurityAlert.org_id == org_id)
    count_stmt = select(func.count(SecurityAlert.id)).where(SecurityAlert.org_id == org_id)
    if not include_suppressed:
        stmt = stmt.where(SecurityAlert.is_suppressed.is_(False))
        count_stmt = count_stmt.where(SecurityAlert.is_suppressed.is_(False))
    if severity:
        stmt = stmt.where(SecurityAlert.severity == severity)
        count_stmt = count_stmt.where(SecurityAlert.severity == severity)
    if status_filter:
        stmt = stmt.where(SecurityAlert.status == status_filter)
        count_stmt = count_stmt.where(SecurityAlert.status == status_filter)
    if classification:
        stmt = stmt.where(SecurityAlert.classification == classification)
        count_stmt = count_stmt.where(SecurityAlert.classification == classification)
    if search and search.strip():
        q = f"%{search.strip()}%"
        cond = (
            SecurityAlert.title.ilike(q)
            | SecurityAlert.alert_code.ilike(q)
            | SecurityAlert.rule_code.ilike(q)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(SecurityAlert.last_seen_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [_alert_out(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/suppressions/list")
def list_suppressions(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(AlertSuppression).order_by(AlertSuppression.created_at.desc()))
        .scalars()
        .all()
    )
    return [
        {
            "id": s.id,
            "rule_code": s.rule_code,
            "field_name": s.field_name,
            "field_value": s.field_value,
            "reason": s.reason,
            "is_active": s.is_active,
            "expires_at": s.expires_at.isoformat(),
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]


@router.post("/suppressions", status_code=status.HTTP_201_CREATED)
def create_suppression(
    payload: CreateSuppressionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:suppress"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sup = AlertSuppression(
        rule_code=payload.rule_code.strip(),
        field_name=payload.field_name,
        field_value=payload.field_value.strip(),
        reason=payload.reason.strip(),
        created_by_user_id=principal.user.id,
        is_active=True,
        expires_at=utc_now() + timedelta(hours=payload.duration_hours),
    )
    db.add(sup)
    db.flush()
    ip_addr, corr_id = _req_meta(request)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ALERT_SUPPRESSION_CREATED",
        resource_type="alert_suppression",
        resource_id=sup.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"rule_code": sup.rule_code, "field": f"{sup.field_name}={sup.field_value}"},
    )
    db.commit()
    return {"id": sup.id, "rule_code": sup.rule_code, "expires_at": sup.expires_at.isoformat()}


@router.delete("/suppressions/{sup_id}")
def deactivate_suppression(
    sup_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:suppress"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sup = db.get(AlertSuppression, sup_id)
    if sup is None:
        raise HTTPException(status_code=404, detail="Suppression rule not found.")
    sup.is_active = False
    ip_addr, corr_id = _req_meta(request)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ALERT_SUPPRESSION_DEACTIVATED",
        resource_type="alert_suppression",
        resource_id=sup.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return {"status": "deactivated"}


@router.get("/{alert_id}")
def get_alert_detail(
    alert_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:read"))],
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
    alert = db.get(SecurityAlert, alert_id)
    if alert is None or alert.org_id != org_id:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    notes = (
        db.execute(
            select(AlertNote)
            .where(AlertNote.alert_id == alert.id)
            .order_by(AlertNote.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {
        "alert": _alert_out(alert),
        "notes": [
            {
                "id": n.id,
                "author_email": n.author_email,
                "note": n.note,
                "created_at": n.created_at.isoformat(),
            }
            for n in notes
        ],
    }


@router.get("/{alert_id}/evidence")
def get_alert_evidence(
    alert_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(SecurityEvent)
            .join(AlertEvidence, AlertEvidence.security_event_id == SecurityEvent.id)
            .where(AlertEvidence.alert_id == alert_id)
            .order_by(SecurityEvent.occurred_at.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "category": e.category,
            "severity": e.severity,
            "ip_address": e.ip_address,
            "summary": e.summary,
            "transaction_id": e.transaction_id,
            "bank_account_id": e.bank_account_id,
            "occurred_at": e.occurred_at.isoformat(),
        }
        for e in rows
    ]


@router.get("/{alert_id}/timeline")
def get_alert_timeline(
    alert_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(AlertStatusHistory)
            .where(AlertStatusHistory.alert_id == alert_id)
            .order_by(AlertStatusHistory.created_at.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": h.id,
            "from_status": h.from_status,
            "to_status": h.to_status,
            "from_severity": h.from_severity,
            "to_severity": h.to_severity,
            "reason": h.reason,
            "created_at": h.created_at.isoformat(),
        }
        for h in rows
    ]


@router.post("/{alert_id}/acknowledge")
def acknowledge(
    alert_id: str,
    payload: AlertActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = alerts_service.acknowledge_alert(
            db,
            alert=alert,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except alerts_service.AlertError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return _alert_out(updated)


@router.post("/{alert_id}/assign")
def assign(
    alert_id: str,
    payload: AssignAlertRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = alerts_service.assign_alert(
            db,
            alert=alert,
            assignee_user_id=payload.assignee_user_id,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except alerts_service.AlertError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return _alert_out(updated)


@router.post("/{alert_id}/classify")
def classify(
    alert_id: str,
    payload: ClassifyAlertRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = alerts_service.classify_alert(
            db,
            alert=alert,
            classification=payload.classification,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except alerts_service.AlertError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return _alert_out(updated)


@router.post("/{alert_id}/severity")
def modify_severity(
    alert_id: str,
    payload: ModifySeverityRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = alerts_service.update_alert_severity(
            db,
            alert=alert,
            severity=payload.severity,
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except alerts_service.AlertError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return _alert_out(updated)


@router.post("/{alert_id}/notes")
def add_note(
    alert_id: str,
    payload: AddNoteRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    note = alerts_service.add_alert_note(
        db,
        alert=alert,
        note_text=payload.note,
        principal=principal,
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    return {
        "id": note.id,
        "author_email": note.author_email,
        "note": note.note,
        "created_at": note.created_at.isoformat(),
    }


@router.post("/{alert_id}/escalate")
def escalate(
    alert_id: str,
    payload: AlertActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    return _alert_out(
        alerts_service.transition_alert_status(
            db,
            alert=alert,
            target_status="ESCALATED",
            reason=payload.reason or "Escalated to L3 / SOC Manager",
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    )


@router.post("/{alert_id}/resolve")
def resolve(
    alert_id: str,
    payload: AlertActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    return _alert_out(
        alerts_service.transition_alert_status(
            db,
            alert=alert,
            target_status="RESOLVED",
            reason=payload.reason or "Resolved by analyst",
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    )


@router.post("/{alert_id}/close")
def close(
    alert_id: str,
    payload: AlertActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    return _alert_out(
        alerts_service.transition_alert_status(
            db,
            alert=alert,
            target_status="CLOSED",
            reason=payload.reason or "Closed after verification",
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    )


@router.post("/{alert_id}/reopen")
def reopen(
    alert_id: str,
    payload: AlertActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("alerts:triage"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    ip_addr, corr_id = _req_meta(request)
    return _alert_out(
        alerts_service.transition_alert_status(
            db,
            alert=alert,
            target_status="INVESTIGATING",
            reason=payload.reason or "Reopened for further investigation",
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    )
