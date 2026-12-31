"""Phase 8 SOAR Playbooks, Queue Worker, Dual-Control Response Approvals & Benchmark APIs."""

import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import verify_and_consume_totp_step
from app.models.soar_forensics import (
    ForensicEvidence,
    Incident,
    IncidentSlaEvent,
    ResponseActionApproval,
    ResponseActionExecution,
    ResponseActionRequest,
    ResponseActionVerification,
    SoarExecution,
    SoarJobQueue,
    SoarPlaybook,
    SoarPlaybookStep,
    SoarStepExecution,
    SoarWorkerLease,
)
from app.soar.playbook_engine import (
    activate_playbook,
    create_draft_playbook,
    ensure_default_soar_playbooks,
    execute_or_dry_run_playbook,
    parse_playbook_definition_safe,
    process_soar_job_queue,
    run_soar_benchmark,
    validate_playbook_definition,
)
from app.soar.response_executor import (
    compensate_response_action,
    create_response_action_request,
    decide_response_approval,
    execute_approved_response,
    test_optional_shuffle_or_wazuh_adapter,
)
from app.soar.response_policy import (
    APPROVAL_REQUIRED_SIMULATED_ACTIONS,
    AUTO_PERMITTED_LOW_RISK_ACTIONS,
)

router = APIRouter(tags=["Phase 8 SOAR & Response Controls"])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreatePlaybookRequest(StrictModel):
    playbook_code: str = Field(min_length=3, max_length=32)
    name: str = Field(min_length=3, max_length=160)
    description: str = Field(min_length=3, max_length=500)
    category: str = Field(min_length=3, max_length=48)
    raw_definition: str = Field(min_length=10, max_length=25000)


class ExecutePlaybookRequest(StrictModel):
    target_entity_type: str = Field(default="CUSTOMER", max_length=32)
    target_entity_id: str = Field(min_length=2, max_length=128)
    trigger_source: str = Field(default="MANUAL_ANALYST", max_length=48)
    incident_id: str | None = None
    investigation_id: str | None = None
    recommendation_expires_at: str | None = None
    idempotency_key: str | None = None


class CreateResponseRequestBody(StrictModel):
    action_type: str = Field(min_length=3, max_length=64)
    target_entity_type: str = Field(default="TRANSACTION", max_length=32)
    target_entity_id: str = Field(min_length=2, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)
    risk_score: float = Field(default=75.0, ge=0.0, le=100.0)
    confidence: float = Field(default=0.80, ge=0.0, le=1.0)
    justification: str = Field(min_length=4, max_length=255)
    expected_impact: str = Field(default="Simulated containment action", max_length=255)
    incident_id: str | None = None
    reversibility: str = Field(default="REVERSIBLE", max_length=32)


class DecideApprovalRequest(StrictModel):
    mfa_code: str | None = Field(default=None, max_length=12)
    comments: str = Field(default="", max_length=255)


class CompensateRequest(StrictModel):
    reason: str = Field(min_length=3, max_length=255)


class WorkerProcessRequest(StrictModel):
    max_jobs: int = Field(default=10, ge=1, le=50)
    simulate_crash_after_step: int | None = Field(default=None, ge=1, le=10)


class AdapterTestRequest(StrictModel):
    adapter_type: str = Field(default="SHUFFLE_CE", max_length=32)
    endpoint_url: str = Field(
        default="https://shuffle-sim.invalid/api/v1/workflows", max_length=255
    )
    live_enabled: bool = False


class SoarBenchmarkRequest(StrictModel):
    incidents_count: int = Field(default=1000, ge=100, le=2000)
    executions_count: int = Field(default=5000, ge=100, le=10000)
    evidence_count: int = Field(default=10000, ge=100, le=20000)


@router.get("/soar/overview")
def get_soar_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    total_inc = int(db.execute(select(func.count()).select_from(Incident)).scalar_one())
    open_inc = int(
        db.execute(
            select(func.count())
            .select_from(Incident)
            .where(Incident.status.notin_(["CLOSED", "RESOLVED", "FALSE_POSITIVE"]))
        ).scalar_one()
    )
    crit_inc = int(
        db.execute(
            select(func.count()).select_from(Incident).where(Incident.severity == "CRITICAL")
        ).scalar_one()
    )
    active_pb = int(
        db.execute(
            select(func.count()).select_from(SoarPlaybook).where(SoarPlaybook.status == "ACTIVE")
        ).scalar_one()
    )
    total_exec = int(db.execute(select(func.count()).select_from(SoarExecution)).scalar_one())
    succ_exec = int(
        db.execute(
            select(func.count())
            .select_from(SoarExecution)
            .where(SoarExecution.status == "COMPLETED")
        ).scalar_one()
    )
    fail_exec = int(
        db.execute(
            select(func.count()).select_from(SoarExecution).where(SoarExecution.status == "FAILED")
        ).scalar_one()
    )
    pend_app = int(
        db.execute(
            select(func.count())
            .select_from(ResponseActionRequest)
            .where(ResponseActionRequest.status == "PENDING_APPROVAL")
        ).scalar_one()
    )
    exp_app = int(
        db.execute(
            select(func.count())
            .select_from(ResponseActionRequest)
            .where(ResponseActionRequest.status == "EXPIRED")
        ).scalar_one()
    )
    ev_cnt = int(db.execute(select(func.count()).select_from(ForensicEvidence)).scalar_one())
    ev_tamper = int(
        db.execute(
            select(func.count())
            .select_from(ForensicEvidence)
            .where(ForensicEvidence.integrity_status != "VERIFIED")
        ).scalar_one()
    )
    sla_breaches = int(
        db.execute(
            select(func.count()).select_from(IncidentSlaEvent).where(IncidentSlaEvent.is_breached)
        ).scalar_one()
    )
    exp_sum = int(
        db.execute(select(func.coalesce(func.sum(Incident.attempted_paise), 0))).scalar_one()
    )
    held_sum = int(db.execute(select(func.coalesce(func.sum(Incident.held_paise), 0))).scalar_one())
    prev_sum = int(
        db.execute(
            select(func.coalesce(func.sum(Incident.simulated_prevented_loss_paise), 0))
        ).scalar_one()
    )
    rec_sum = int(
        db.execute(
            select(func.coalesce(func.sum(Incident.simulated_recovered_paise), 0))
        ).scalar_one()
    )

    ack_events = (
        db.execute(
            select(IncidentSlaEvent.actual_minutes).where(
                IncidentSlaEvent.metric_name == "TIME_TO_ACKNOWLEDGE",
                IncidentSlaEvent.actual_minutes.is_not(None),
            )
        )
        .scalars()
        .all()
    )
    mtta_min = round(sum(ack_events) / len(ack_events), 2) if ack_events else None

    return {
        "total_incidents": total_inc,
        "open_incidents": open_inc,
        "critical_incidents": crit_inc,
        "active_playbooks": active_pb,
        "playbook_executions": total_exec,
        "successful_executions": succ_exec,
        "failed_executions": fail_exec,
        "pending_approvals": pend_app,
        "expired_approvals": exp_app,
        "mean_time_to_acknowledge_minutes": mtta_min,
        "mean_time_to_contain_minutes": None,
        "mean_time_to_resolve_minutes": None,
        "automation_success_rate": round(succ_exec / total_exec, 4) if total_exec else None,
        "evidence_items_collected": ev_cnt,
        "evidence_integrity_failures": ev_tamper,
        "sla_breaches": sla_breaches,
        "estimated_financial_exposure_paise": exp_sum,
        "simulated_held_paise": held_sum,
        "simulated_prevented_loss_paise": prev_sum,
        "simulated_recovery_paise": rec_sum,
        "action_registry": {
            "auto_permitted": sorted(AUTO_PERMITTED_LOW_RISK_ACTIONS),
            "approval_required_simulated": sorted(APPROVAL_REQUIRED_SIMULATED_ACTIONS),
        },
        "disclaimer": (
            "All containment metrics reflect simulated laboratory controls; unavailable MTTx "
            "fields remain null rather than fabricated."
        ),
    }


@router.get("/soar/playbooks")
def list_playbooks(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ensure_default_soar_playbooks(db)
    rows = (
        db.execute(select(SoarPlaybook).order_by(SoarPlaybook.playbook_code.asc())).scalars().all()
    )
    return [
        {
            "id": p.id,
            "playbook_code": p.playbook_code,
            "name": p.name,
            "description": p.description,
            "category": p.category,
            "active_version": p.active_version,
            "status": p.status,
            "is_simulation_default": p.is_simulation_default,
        }
        for p in rows
    ]


@router.post("/soar/playbooks", status_code=status.HTTP_201_CREATED)
def create_playbook_endpoint(
    payload: CreatePlaybookRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("soar:playbook_write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        defn = parse_playbook_definition_safe(payload.raw_definition)
        pb = create_draft_playbook(
            db,
            playbook_code=payload.playbook_code,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            definition=defn,
            author_user_id=principal.user.id,
        )
    except (ValueError, Exception) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"id": pb.id, "playbook_code": pb.playbook_code, "status": pb.status}


@router.get("/soar/playbooks/{playbook_id}")
def get_playbook_detail(
    playbook_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pb = db.get(SoarPlaybook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found.")
    steps = (
        db.execute(
            select(SoarPlaybookStep).where(
                SoarPlaybookStep.playbook_id == pb.id,
                SoarPlaybookStep.version == pb.active_version,
            )
        )
        .scalars()
        .all()
    )
    return {
        "id": pb.id,
        "playbook_code": pb.playbook_code,
        "name": pb.name,
        "category": pb.category,
        "active_version": pb.active_version,
        "status": pb.status,
        "steps": [
            {
                "step_key": s.step_key,
                "name": s.name,
                "action_type": s.action_type,
                "depends_on": json.loads(s.depends_on_json),
                "requires_approval": s.requires_approval,
                "compensation_action": s.compensation_action,
            }
            for s in steps
        ],
    }


@router.post("/soar/playbooks/{playbook_id}/validate")
def validate_playbook_endpoint(
    playbook_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pb = db.get(SoarPlaybook, playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook not found.")
    steps = (
        db.execute(
            select(SoarPlaybookStep).where(
                SoarPlaybookStep.playbook_id == pb.id,
                SoarPlaybookStep.version == pb.active_version,
            )
        )
        .scalars()
        .all()
    )
    defn = {
        "steps": [
            {
                "step_key": s.step_key,
                "action_type": s.action_type,
                "depends_on": json.loads(s.depends_on_json),
                "timeout_seconds": s.timeout_seconds,
                "max_retries": s.max_retries,
            }
            for s in steps
        ]
    }
    errs = validate_playbook_definition(defn)
    return {"valid": len(errs) == 0, "errors": errs}


@router.post("/soar/playbooks/{playbook_id}/dry-run")
def dry_run_playbook_endpoint(
    playbook_id: str,
    payload: ExecutePlaybookRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:execute"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        return execute_or_dry_run_playbook(
            db,
            playbook_id=playbook_id,
            target_entity_type=payload.target_entity_type,
            target_entity_id=payload.target_entity_id,
            trigger_source=payload.trigger_source,
            actor_user_id=principal.user.id,
            actor_roles=principal.roles,
            incident_id=payload.incident_id,
            investigation_id=payload.investigation_id,
            is_dry_run=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/soar/playbooks/{playbook_id}/approve")
@router.post("/soar/playbooks/{playbook_id}/activate")
def activate_playbook_endpoint(
    playbook_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("soar:playbook_activate"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pb = activate_playbook(
            db,
            playbook_id=playbook_id,
            reviewer_user_id=principal.user.id,
            reviewer_email=principal.user.email,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": pb.id, "playbook_code": pb.playbook_code, "status": pb.status}


@router.post("/soar/playbooks/{playbook_id}/execute")
def execute_playbook_endpoint(
    playbook_id: str,
    payload: ExecutePlaybookRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:execute"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        res = execute_or_dry_run_playbook(
            db,
            playbook_id=playbook_id,
            target_entity_type=payload.target_entity_type,
            target_entity_id=payload.target_entity_id,
            trigger_source=payload.trigger_source,
            actor_user_id=principal.user.id,
            actor_roles=principal.roles,
            incident_id=payload.incident_id,
            investigation_id=payload.investigation_id,
            is_dry_run=False,
            recommendation_expires_at=payload.recommendation_expires_at,
            idempotency_key=payload.idempotency_key,
        )
        process_soar_job_queue(db, max_jobs=5)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return res


@router.post("/soar/worker/process")
def run_worker_queue_endpoint(
    payload: WorkerProcessRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:execute"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    out = process_soar_job_queue(
        db,
        max_jobs=payload.max_jobs,
        simulate_crash_after_step=payload.simulate_crash_after_step,
    )
    db.commit()
    return out


@router.get("/soar/executions")
def list_soar_executions(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(select(SoarExecution).order_by(SoarExecution.created_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    return [
        {
            "id": e.id,
            "execution_code": e.execution_code,
            "playbook_code": e.playbook_code,
            "playbook_version": e.playbook_version,
            "incident_id": e.incident_id,
            "status": e.status,
            "trigger_source": e.trigger_source,
            "target_entity": f"{e.target_entity_type}:{e.target_entity_id}",
            "created_at": e.created_at.isoformat(),
        }
        for e in rows
    ]


@router.get("/soar/executions/{execution_id}")
def get_soar_execution_detail(
    execution_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ex = db.get(SoarExecution, execution_id)
    if ex is None:
        raise HTTPException(status_code=404, detail="SOAR execution not found.")
    steps = (
        db.execute(select(SoarStepExecution).where(SoarStepExecution.execution_id == ex.id))
        .scalars()
        .all()
    )
    return {
        "id": ex.id,
        "execution_code": ex.execution_code,
        "playbook_code": ex.playbook_code,
        "status": ex.status,
        "error_message": ex.error_message,
        "steps": [
            {
                "step_key": s.step_key,
                "action_type": s.action_type,
                "status": s.status,
                "duration_ms": s.duration_ms,
                "result": json.loads(s.result_json),
            }
            for s in steps
        ],
    }


@router.post("/soar/executions/{execution_id}/cancel")
def cancel_soar_execution(
    execution_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:cancel"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ex = db.get(SoarExecution, execution_id)
    if ex is None:
        raise HTTPException(status_code=404, detail="SOAR execution not found.")
    if ex.status == "COMPLETED":
        raise HTTPException(status_code=400, detail="Completed execution cannot be cancelled.")
    ex.status = "CANCELLED"
    job = db.execute(
        select(SoarJobQueue).where(SoarJobQueue.execution_id == ex.id)
    ).scalar_one_or_none()
    if job is not None:
        job.status = "CANCELLED"
    db.commit()
    return {"id": ex.id, "status": ex.status}


@router.post("/soar/executions/{execution_id}/retry")
def retry_soar_execution(
    execution_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:cancel"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ex = db.get(SoarExecution, execution_id)
    if ex is None:
        raise HTTPException(status_code=404, detail="SOAR execution not found.")
    job = db.execute(
        select(SoarJobQueue).where(SoarJobQueue.execution_id == ex.id)
    ).scalar_one_or_none()
    if job is not None:
        job.status = "RETRY_SCHEDULED"
    ex.status = "RETRY_SCHEDULED"
    out = process_soar_job_queue(db, max_jobs=5)
    db.commit()
    return {"id": ex.id, "execution_status": ex.status, "worker_result": out}


@router.get("/soar/health")
def get_soar_health(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    leases = db.execute(select(SoarWorkerLease)).scalars().all()
    queued = int(
        db.execute(
            select(func.count()).select_from(SoarJobQueue).where(SoarJobQueue.status == "QUEUED")
        ).scalar_one()
    )
    return {
        "native_engine": "HEALTHY",
        "mode": "PROFILE_A_SQLITE_DURABLE",
        "queued_jobs": queued,
        "workers": [
            {
                "worker_id": w.worker_id,
                "status": w.status,
                "jobs_processed": w.jobs_processed,
                "last_heartbeat": w.last_heartbeat_at.isoformat(),
            }
            for w in leases
        ],
        "optional_adapters": {
            "shuffle_ce": "FIXTURE_SIMULATED (live unavailable)",
            "wazuh_active_response": "FIXTURE_SIMULATED (live disabled by default)",
        },
    }


@router.post("/soar/adapters/test")
def test_soar_adapter(
    payload: AdapterTestRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
) -> dict:
    return test_optional_shuffle_or_wazuh_adapter(
        adapter_type=payload.adapter_type,
        endpoint_url=payload.endpoint_url,
        live_enabled=payload.live_enabled,
    )


@router.post("/soar/benchmark")
def run_soar_benchmark_endpoint(
    payload: SoarBenchmarkRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:execute"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    out = run_soar_benchmark(
        db,
        incidents_count=payload.incidents_count,
        executions_count=payload.executions_count,
        evidence_count=payload.evidence_count,
    )
    db.commit()
    return out


# ---- Response Approval & Controlled Execution Endpoints ----


@router.get("/response/requests")
def list_response_requests(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(
            select(ResponseActionRequest)
            .order_by(ResponseActionRequest.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "request_code": r.request_code,
            "incident_id": r.incident_id,
            "action_type": r.action_type,
            "target_entity_type": r.target_entity_type,
            "target_entity_id": r.target_entity_id,
            "risk_score": r.risk_score,
            "confidence": r.confidence,
            "justification": r.justification,
            "policy_decision": r.policy_decision,
            "status": r.status,
            "is_simulated": r.is_simulated,
            "reversibility": r.reversibility,
            "expires_at": r.expires_at.isoformat(),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/response/requests", status_code=status.HTTP_201_CREATED)
def submit_response_request(
    payload: CreateResponseRequestBody,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("response:request"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        req = create_response_action_request(
            db,
            action_type=payload.action_type,
            target_entity_type=payload.target_entity_type,
            target_entity_id=payload.target_entity_id,
            params=payload.params,
            evidence_refs=payload.evidence_refs,
            risk_score=payload.risk_score,
            confidence=payload.confidence,
            justification=payload.justification,
            expected_impact=payload.expected_impact,
            requested_by_user_id=principal.user.id,
            requested_by_email=principal.user.email,
            requested_by_roles=principal.roles,
            incident_id=payload.incident_id,
            reversibility=payload.reversibility,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"id": req.id, "request_code": req.request_code, "status": req.status}


@router.get("/response/requests/{request_id}")
def get_response_request_detail(
    request_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    r = db.get(ResponseActionRequest, request_id)
    if r is None:
        raise HTTPException(status_code=404, detail="Response action request not found.")
    approvals = (
        db.execute(select(ResponseActionApproval).where(ResponseActionApproval.request_id == r.id))
        .scalars()
        .all()
    )
    exec_rec = db.execute(
        select(ResponseActionExecution).where(ResponseActionExecution.request_id == r.id)
    ).scalar_one_or_none()
    ver_rec = (
        db.execute(
            select(ResponseActionVerification).where(
                ResponseActionVerification.action_execution_id == exec_rec.id
            )
        ).scalar_one_or_none()
        if exec_rec
        else None
    )
    return {
        "id": r.id,
        "request_code": r.request_code,
        "action_type": r.action_type,
        "status": r.status,
        "params": json.loads(r.params_json),
        "approvals": [
            {
                "decision": a.decision,
                "mfa_stepup_verified": a.mfa_stepup_verified,
                "comments": a.comments,
                "created_at": a.created_at.isoformat(),
            }
            for a in approvals
        ],
        "execution": {
            "outcome": exec_rec.outcome,
            "actual_effect": json.loads(exec_rec.actual_effect_json),
        }
        if exec_rec
        else None,
        "verification": {
            "expected_state": ver_rec.expected_state,
            "observed_state": ver_rec.observed_state,
            "passed": ver_rec.passed,
        }
        if ver_rec
        else None,
    }


@router.post("/response/requests/{request_id}/approve")
def approve_response_request(
    request_id: str,
    payload: DecideApprovalRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("response:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if payload.mfa_code and principal.user.mfa_secret:
        from app.core.kms import KmsError
        from app.core.mfa_crypto import decrypt_mfa_secret

        try:
            secret = decrypt_mfa_secret(
                db,
                user_id=principal.user.id,
                stored_value=principal.user.mfa_secret,
                actor_user_id=principal.user.id,
                actor_email=principal.user.email,
            )
        except KmsError as exc:
            raise HTTPException(
                status_code=503, detail="MFA verification unavailable (KMS fail-closed)."
            ) from exc
        stepup_ok = verify_and_consume_totp_step(
            db,
            user_id=principal.user.id,
            secret=secret,
            code=payload.mfa_code,
            purpose="RESPONSE_APPROVAL",
        )
    else:
        stepup_ok = bool(principal.mfa_verified)
    try:
        req = decide_response_approval(
            db,
            request_id=request_id,
            approver_user_id=principal.user.id,
            approver_email=principal.user.email,
            decision="APPROVED",
            mfa_verified=stepup_ok,
            mfa_code=payload.mfa_code,
            comments=payload.comments,
        )
    except PermissionError as exc:
        db.commit()  # persist audit record on denied self-approval
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": req.id, "request_code": req.request_code, "status": req.status}


@router.post("/response/requests/{request_id}/reject")
def reject_response_request(
    request_id: str,
    payload: DecideApprovalRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("response:approve"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        req = decide_response_approval(
            db,
            request_id=request_id,
            approver_user_id=principal.user.id,
            approver_email=principal.user.email,
            decision="REJECTED",
            mfa_verified=True,
            comments=payload.comments,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": req.id, "request_code": req.request_code, "status": req.status}


@router.post("/response/requests/{request_id}/execute")
def execute_response_request_endpoint(
    request_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("response:execute"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        exec_rec, ver_rec = execute_approved_response(
            db,
            request_id=request_id,
            executor_user_id=principal.user.id,
            executor_email=principal.user.email,
            executor_roles=principal.roles,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {
        "execution_id": exec_rec.id,
        "outcome": exec_rec.outcome,
        "verification_passed": ver_rec.passed,
        "observed_state": ver_rec.observed_state,
    }


@router.post("/response/requests/{request_id}/verify")
def verify_response_request_endpoint(
    request_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("soar:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    exec_rec = db.execute(
        select(ResponseActionExecution).where(ResponseActionExecution.request_id == request_id)
    ).scalar_one_or_none()
    if exec_rec is None:
        raise HTTPException(status_code=404, detail="Response action has not been executed.")
    ver_rec = db.execute(
        select(ResponseActionVerification).where(
            ResponseActionVerification.action_execution_id == exec_rec.id
        )
    ).scalar_one()
    return {
        "expected_state": ver_rec.expected_state,
        "observed_state": ver_rec.observed_state,
        "passed": ver_rec.passed,
        "notes": ver_rec.notes,
    }


@router.post("/response/requests/{request_id}/compensate")
def compensate_response_request_endpoint(
    request_id: str,
    payload: CompensateRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("response:compensate"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        comp = compensate_response_action(
            db,
            request_id=request_id,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            reason=payload.reason,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": comp.id, "outcome": comp.compensation_outcome}
