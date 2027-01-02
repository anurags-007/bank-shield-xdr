"""Phase 8 Incident Response Lifecycle, SLA, Tasks, Financial Impact, RCA & PIR APIs."""

import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.tenant import resolve_effective_org_id
from app.forensics.vault_engine import build_incident_forensic_timeline
from app.models.soar_forensics import (
    CorrectiveActionItem,
    Incident,
    IncidentEscalation,
    IncidentRootCauseAnalysis,
    IncidentSlaEvent,
    IncidentSlaPolicy,
    IncidentStatusHistory,
    IncidentTask,
    PostIncidentReview,
    ResponseNotification,
)
from app.soar.incidents_engine import (
    assign_incident,
    create_incident,
    create_incident_task,
    escalate_incident,
    generate_banking_communication_draft,
    recompute_incident_financial_impact,
    submit_post_incident_review,
    transition_incident_state,
    update_incident_task,
    upsert_root_cause_analysis,
)

router = APIRouter(tags=["Phase 8 Incident Response"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateIncidentRequest(StrictModel):
    title: str = Field(min_length=3, max_length=200)
    category: str = Field(min_length=3, max_length=64)
    severity: str = Field(default="HIGH", max_length=16)
    primary_entity_type: str = Field(default="CUSTOMER", max_length=32)
    primary_entity_id: str = Field(min_length=2, max_length=128)
    summary: str = Field(default="", max_length=2000)
    investigation_id: str | None = None
    unified_risk_score: float = Field(default=50.0, ge=0.0, le=100.0)
    risk_confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    deterministic_control_locked: bool = False
    disposition: str = Field(default="SUSPECTED", max_length=32)


class TransitionIncidentRequest(StrictModel):
    target_status: str = Field(min_length=3, max_length=32)
    reason: str = Field(min_length=3, max_length=255)
    new_severity: str | None = Field(default=None, max_length=16)
    evidence_ref: str | None = Field(default=None, max_length=128)
    disposition: str | None = Field(default=None, max_length=32)


class AssignIncidentRequest(StrictModel):
    assigned_to_user_id: str = Field(min_length=3, max_length=64)
    reason: str = Field(min_length=3, max_length=255)


class EscalateIncidentRequest(StrictModel):
    escalated_to_role: str = Field(default="soc_manager", max_length=48)
    reason: str = Field(min_length=3, max_length=255)


class CreateTaskRequest(StrictModel):
    category: str = Field(default="EVIDENCE_COLLECTION", max_length=48)
    title: str = Field(min_length=3, max_length=180)
    priority: str = Field(default="HIGH", max_length=16)
    is_mandatory: bool = True
    required_evidence: str = Field(default="", max_length=255)
    due_hours: int = Field(default=8, ge=1, le=720)


class UpdateTaskRequest(StrictModel):
    status: str = Field(min_length=3, max_length=24)
    notes: str = Field(default="", max_length=1000)


class RcaRequest(StrictModel):
    initial_detection_source: str = Field(default="UNIFIED_CORRELATION", max_length=64)
    confirmed_root_cause: str = Field(default="", max_length=2000)
    suspected_root_cause: str = Field(default="", max_length=2000)
    contributing_factors: list[str] = Field(default_factory=list)
    control_failures: list[str] = Field(default_factory=list)
    five_whys: list[str] = Field(default_factory=list)
    corrective_actions: list[str] = Field(default_factory=list)


class PirRequest(StrictModel):
    what_happened: str = Field(min_length=5, max_length=2000)
    what_worked: str = Field(default="", max_length=2000)
    what_failed: str = Field(default="", max_length=2000)
    lessons_learned: list[dict[str, str]] = Field(default_factory=list)
    approved_for_tuning: bool = False


class CloseIncidentRequest(StrictModel):
    reason: str = Field(min_length=3, max_length=255)
    force_task_exception_reason: str | None = Field(default=None, max_length=255)


def _inc_summary(i: Incident) -> dict:
    return {
        "id": i.id,
        "incident_code": i.incident_code,
        "investigation_id": i.investigation_id,
        "title": i.title,
        "category": i.category,
        "severity": i.severity,
        "status": i.status,
        "disposition": i.disposition,
        "priority_score": i.priority_score,
        "unified_risk_score": i.unified_risk_score,
        "risk_confidence": i.risk_confidence,
        "deterministic_control_locked": i.deterministic_control_locked,
        "primary_entity_type": i.primary_entity_type,
        "primary_entity_id": i.primary_entity_id,
        "nist_csf_function": i.nist_csf_function,
        "attempted_paise": i.attempted_paise,
        "held_paise": i.held_paise,
        "reversed_paise": i.reversed_paise,
        "confirmed_synthetic_loss_paise": i.confirmed_synthetic_loss_paise,
        "simulated_prevented_loss_paise": i.simulated_prevented_loss_paise,
        "assigned_to_user_id": i.assigned_to_user_id,
        "created_at": i.created_at.isoformat(),
        "closed_at": i.closed_at.isoformat() if i.closed_at else None,
    }


@router.get("/incidents")
def list_incidents(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
    status_filter: str | None = Query(default=None),
) -> list[dict]:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = (
        select(Incident)
        .where(Incident.org_id == org_id)
        .order_by(Incident.priority_score.desc(), Incident.created_at.desc())
    )
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter.upper())
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [_inc_summary(i) for i in rows]


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def create_new_incident(
    payload: CreateIncidentRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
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
    inc = create_incident(
        db,
        title=payload.title,
        category=payload.category,
        severity=payload.severity,
        primary_entity_type=payload.primary_entity_type,
        primary_entity_id=payload.primary_entity_id,
        summary=payload.summary,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        investigation_id=payload.investigation_id,
        unified_risk_score=payload.unified_risk_score,
        risk_confidence=payload.risk_confidence,
        deterministic_control_locked=payload.deterministic_control_locked,
        disposition=payload.disposition,
    )
    inc.org_id = org_id
    db.commit()
    return _inc_summary(inc)


@router.get("/incidents/sla")
def get_sla_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    policies = db.execute(select(IncidentSlaPolicy)).scalars().all()
    breaches = int(
        db.execute(
            select(func.count()).select_from(IncidentSlaEvent).where(IncidentSlaEvent.is_breached)
        ).scalar_one()
    )
    recent_events = (
        db.execute(
            select(IncidentSlaEvent).order_by(IncidentSlaEvent.evaluated_at.desc()).limit(25)
        )
        .scalars()
        .all()
    )
    return {
        "policies": [
            {
                "severity": p.severity,
                "ack_target_minutes": p.ack_target_minutes,
                "triage_target_minutes": p.triage_target_minutes,
                "contain_target_minutes": p.contain_target_minutes,
            }
            for p in policies
        ],
        "total_breaches": breaches,
        "recent_events": [
            {
                "incident_id": e.incident_id,
                "metric_name": e.metric_name,
                "target_minutes": e.target_minutes,
                "actual_minutes": e.actual_minutes,
                "is_breached": e.is_breached,
            }
            for e in recent_events
        ],
    }


@router.get("/incidents/notifications")
def list_incident_notifications(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(ResponseNotification).order_by(ResponseNotification.created_at.desc()).limit(40)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": n.id,
            "incident_id": n.incident_id,
            "event_type": n.event_type,
            "recipient_role": n.recipient_role,
            "title": n.title,
            "message_redacted": n.message_redacted,
            "sink_mode": n.sink_mode,
            "created_at": n.created_at.isoformat(),
        }
        for n in rows
    ]


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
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
    inc = db.get(Incident, incident_id)
    if inc is None or inc.org_id != org_id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    hist = (
        db.execute(
            select(IncidentStatusHistory)
            .where(IncidentStatusHistory.incident_id == inc.id)
            .order_by(IncidentStatusHistory.created_at.asc())
        )
        .scalars()
        .all()
    )
    tasks = (
        db.execute(
            select(IncidentTask)
            .where(IncidentTask.incident_id == inc.id)
            .order_by(IncidentTask.created_at.asc())
        )
        .scalars()
        .all()
    )
    rca = db.execute(
        select(IncidentRootCauseAnalysis).where(IncidentRootCauseAnalysis.incident_id == inc.id)
    ).scalar_one_or_none()
    pir = db.execute(
        select(PostIncidentReview).where(PostIncidentReview.incident_id == inc.id)
    ).scalar_one_or_none()
    corrective = (
        db.execute(select(CorrectiveActionItem).where(CorrectiveActionItem.incident_id == inc.id))
        .scalars()
        .all()
    )
    escalations = (
        db.execute(select(IncidentEscalation).where(IncidentEscalation.incident_id == inc.id))
        .scalars()
        .all()
    )
    return {
        **_inc_summary(inc),
        "summary": inc.summary,
        "status_history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "from_severity": h.from_severity,
                "to_severity": h.to_severity,
                "reason": h.reason,
                "created_at": h.created_at.isoformat(),
            }
            for h in hist
        ],
        "tasks": [
            {
                "id": t.id,
                "task_code": t.task_code,
                "category": t.category,
                "title": t.title,
                "is_mandatory": t.is_mandatory,
                "status": t.status,
                "notes": t.notes,
            }
            for t in tasks
        ],
        "escalations": [
            {
                "role": e.escalated_to_role,
                "reason": e.reason,
                "created_at": e.created_at.isoformat(),
            }
            for e in escalations
        ],
        "rca": {
            "initial_detection_source": rca.initial_detection_source,
            "confirmed_root_cause": rca.confirmed_root_cause,
            "suspected_root_cause": rca.suspected_root_cause,
            "five_whys": json.loads(rca.five_whys_json),
            "control_failures": json.loads(rca.control_failures_json),
        }
        if rca
        else None,
        "pir": {
            "what_happened": pir.what_happened,
            "what_worked": pir.what_worked,
            "what_failed": pir.what_failed,
            "approved_for_tuning": pir.approved_for_tuning,
        }
        if pir
        else None,
        "corrective_actions": [
            {
                "target_domain": c.target_domain,
                "recommendation": c.recommendation,
                "status": c.status,
            }
            for c in corrective
        ],
    }


@router.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        entries = build_incident_forensic_timeline(db, incident_id=incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"incident_id": incident_id, "timezone": "UTC", "events": entries}


@router.post("/incidents/{incident_id}/declare")
def declare_incident_endpoint(
    incident_id: str,
    payload: TransitionIncidentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:declare"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        inc = transition_incident_state(
            db,
            incident_id=incident_id,
            target_status="DECLARED",
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            reason=payload.reason,
            new_severity=payload.new_severity,
            evidence_ref=payload.evidence_ref,
            disposition=payload.disposition,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return _inc_summary(inc)


@router.post("/incidents/{incident_id}/assign")
def assign_incident_endpoint(
    incident_id: str,
    payload: AssignIncidentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:assign"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        inc = assign_incident(
            db,
            incident_id=incident_id,
            assigned_to_user_id=payload.assigned_to_user_id,
            assigned_by_user_id=principal.user.id,
            assigned_by_email=principal.user.email,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return _inc_summary(inc)


@router.post("/incidents/{incident_id}/transition")
def transition_incident_endpoint(
    incident_id: str,
    payload: TransitionIncidentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if payload.target_status.upper() == "CLOSED" and "incidents:close" not in principal.permissions:
        raise HTTPException(status_code=403, detail="incidents:close permission required to close.")
    try:
        inc = transition_incident_state(
            db,
            incident_id=incident_id,
            target_status=payload.target_status,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            reason=payload.reason,
            new_severity=payload.new_severity,
            evidence_ref=payload.evidence_ref,
            disposition=payload.disposition,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return _inc_summary(inc)


@router.post("/incidents/{incident_id}/escalate")
def escalate_incident_endpoint(
    incident_id: str,
    payload: EscalateIncidentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        esc = escalate_incident(
            db,
            incident_id=incident_id,
            escalated_to_role=payload.escalated_to_role,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": esc.id, "escalated_to_role": esc.escalated_to_role}


@router.get("/incidents/{incident_id}/tasks")
def get_incident_tasks(
    incident_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(IncidentTask).where(IncidentTask.incident_id == incident_id))
        .scalars()
        .all()
    )
    return [
        {
            "id": t.id,
            "task_code": t.task_code,
            "category": t.category,
            "title": t.title,
            "priority": t.priority,
            "is_mandatory": t.is_mandatory,
            "status": t.status,
            "notes": t.notes,
        }
        for t in rows
    ]


@router.post("/incidents/{incident_id}/tasks", status_code=status.HTTP_201_CREATED)
def add_incident_task(
    incident_id: str,
    payload: CreateTaskRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        t = create_incident_task(
            db,
            incident_id=incident_id,
            category=payload.category,
            title=payload.title,
            priority=payload.priority,
            is_mandatory=payload.is_mandatory,
            required_evidence=payload.required_evidence,
            due_hours=payload.due_hours,
            actor_user_id=principal.user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": t.id, "task_code": t.task_code, "status": t.status}


@router.post("/incidents/{incident_id}/tasks/{task_id}")
def update_incident_task_endpoint(
    incident_id: str,
    task_id: str,
    payload: UpdateTaskRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        t = update_incident_task(
            db,
            task_id=task_id,
            status=payload.status,
            actor_user_id=principal.user.id,
            notes=payload.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"id": t.id, "task_code": t.task_code, "status": t.status}


@router.get("/incidents/{incident_id}/impact")
def get_incident_impact(
    incident_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        imp = recompute_incident_financial_impact(db, incident_id=incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {
        "incident_id": imp.incident_id,
        "unique_accounts_count": imp.unique_accounts_count,
        "unique_transactions_count": imp.unique_transactions_count,
        "attempted_paise": imp.attempted_paise,
        "executed_paise": imp.executed_paise,
        "pending_paise": imp.pending_paise,
        "held_paise": imp.held_paise,
        "reversed_paise": imp.reversed_paise,
        "confirmed_synthetic_loss_paise": imp.confirmed_synthetic_loss_paise,
        "simulated_prevented_loss_paise": imp.simulated_prevented_loss_paise,
        "simulated_recovered_paise": imp.simulated_recovered_paise,
        "recovery_status": imp.recovery_status,
        "breakdown": json.loads(imp.breakdown_json),
    }


@router.post("/incidents/{incident_id}/rca")
def save_incident_rca(
    incident_id: str,
    payload: RcaRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        rca = upsert_root_cause_analysis(
            db,
            incident_id=incident_id,
            initial_detection_source=payload.initial_detection_source,
            confirmed_root_cause=payload.confirmed_root_cause,
            suspected_root_cause=payload.suspected_root_cause,
            contributing_factors=payload.contributing_factors,
            control_failures=payload.control_failures,
            five_whys=payload.five_whys,
            corrective_actions=payload.corrective_actions,
            actor_user_id=principal.user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": rca.id, "incident_id": rca.incident_id}


@router.post("/incidents/{incident_id}/review")
def submit_incident_pir(
    incident_id: str,
    payload: PirRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pir = submit_post_incident_review(
            db,
            incident_id=incident_id,
            what_happened=payload.what_happened,
            what_worked=payload.what_worked,
            what_failed=payload.what_failed,
            lessons_learned=payload.lessons_learned,
            supervisor_reviewer_id=principal.user.id,
            approved_for_tuning=payload.approved_for_tuning,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": pir.id, "approved_for_tuning": pir.approved_for_tuning}


@router.post("/incidents/{incident_id}/close")
def close_incident_endpoint(
    incident_id: str,
    payload: CloseIncidentRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:close"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        inc = transition_incident_state(
            db,
            incident_id=incident_id,
            target_status="CLOSED",
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            reason=payload.reason,
            force_task_exception_reason=payload.force_task_exception_reason,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return _inc_summary(inc)


@router.get("/incidents/{incident_id}/communication-draft")
def get_communication_draft(
    incident_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("incidents:read"))],
    db: Annotated[Session, Depends(get_db)],
    audience: str = Query(default="SOC_MANAGEMENT"),
) -> dict:
    try:
        return generate_banking_communication_draft(db, incident_id=incident_id, audience=audience)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
