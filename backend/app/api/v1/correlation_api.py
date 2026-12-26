"""Phase 7 Unified Correlation, Unified Risk, Investigations & Threat Hunting APIs."""

import json
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.correlation.correlation_engine import (
    ensure_default_correlation_rules,
    run_temporal_correlation_pass,
)
from app.correlation.evaluation_engine import evaluate_correlation_and_consolidation
from app.correlation.investigations_engine import (
    VALID_INVESTIGATION_CLASSIFICATIONS,
    VALID_INVESTIGATION_STATES,
    build_investigation_evidence_graph,
    consolidate_matches_into_investigations,
    execute_threat_hunting_search,
    merge_investigations,
    split_investigation,
)
from app.correlation.signals_and_lineage import (
    ingest_unified_signal,
)
from app.correlation.unified_risk_engine import (
    approve_and_activate_policy,
    compute_unified_risk_and_confidence,
    create_draft_risk_policy,
    ensure_default_unified_risk_policy,
    rollback_risk_policy,
    shadow_evaluate_risk_policy,
)
from app.models.correlation import (
    CorrelationJob,
    CorrelationMatch,
    CorrelationMetric,
    CorrelationProcessingCheckpoint,
    CorrelationRule,
    CyberFraudInvestigation,
    EvidenceDependencyGroup,
    EvidenceLineage,
    FinancialExposureAssessment,
    InvestigationAssignment,
    InvestigationEvidence,
    InvestigationFeedback,
    InvestigationNote,
    InvestigationRelationship,
    InvestigationStatusHistory,
    InvestigationTimeline,
    SavedHuntQuery,
    SignalEntityLink,
    UnifiedRiskAssessment,
    UnifiedRiskContribution,
    UnifiedRiskPolicy,
    UnifiedSecuritySignal,
)

router = APIRouter(tags=["Phase 7 Unified Cyber-Fraud Correlation"])


class SignalIngestItem(StrictSchema):
    source_module: str
    signal_category: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    source_risk_score: float = Field(ge=0.0, le=100.0)
    customer_id: str | None = None
    bank_account_id: str | None = None
    transaction_id: str | None = None
    employee_id: str | None = None
    device_id: str | None = None
    endpoint_id: str | None = None
    api_client_ref: str | None = None
    root_event_id: str | None = None
    occurred_at_iso: str | None = None


class RunCorrelationJobRequest(StrictSchema):
    job_type: str = Field(default="INCREMENTAL", pattern="^(INCREMENTAL|REPLAY)$")
    window_hours: int = Field(default=168, ge=1, le=720)
    simulate_crash: bool = False


class DraftPolicyRequest(StrictSchema):
    policy_code: str = Field(min_length=4, max_length=48)
    name: str = Field(min_length=4, max_length=120)
    weights: dict[str, float]
    thresholds: dict[str, int]
    change_reason: str = Field(min_length=4, max_length=255)


class RollbackPolicyRequest(StrictSchema):
    reason: str = Field(min_length=4, max_length=255)


class CreateCorrelationRuleRequest(StrictSchema):
    rule_code: str = Field(min_length=4, max_length=48)
    family: str = Field(min_length=3, max_length=32)
    name: str = Field(min_length=4, max_length=160)
    objective: str = Field(min_length=6, max_length=500)
    required_modules: list[str] = Field(min_length=1, max_length=8)
    window_seconds: int = Field(default=3600, ge=60, le=604800)
    min_independent_evidence: int = Field(default=2, ge=1, le=10)
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")


class AssignInvestigationRequest(StrictSchema):
    assigned_to_user_id: str
    reason: str = Field(default="Assigned via SOC correlation queue", max_length=255)


class AddNoteRequest(StrictSchema):
    note: str = Field(min_length=2, max_length=2000)


class ClassifyTransitionRequest(StrictSchema):
    status: str
    classification: str | None = None
    reason: str = Field(min_length=3, max_length=255)


class MergeInvestigationsRequest(StrictSchema):
    target_investigation_id: str
    reason: str = Field(min_length=4, max_length=255)


class SplitInvestigationRequest(StrictSchema):
    signal_ids: list[str] = Field(min_length=1, max_length=50)
    title: str = Field(min_length=4, max_length=200)
    reason: str = Field(min_length=4, max_length=255)


class FeedbackRequest(StrictSchema):
    decision: str
    reason: str = Field(min_length=4, max_length=2000)


class HuntSearchRequest(StrictSchema):
    entity_query: str | None = Field(default=None, max_length=128)
    structured_query: str | None = Field(default=None, max_length=512)
    source_module: str | None = None
    severity: str | None = None
    min_risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    from_iso: str | None = None
    to_iso: str | None = None
    limit: int = Field(default=50, ge=1, le=100)


class SaveHuntQueryRequest(StrictSchema):
    name: str = Field(min_length=3, max_length=120)
    query_params: dict


class CorrelationEvalRequest(StrictSchema):
    profile: str = Field(default="small", pattern="^(micro|small|standard)$")
    seeds: list[int] = Field(
        default_factory=lambda: [20261226, 20261227], min_length=1, max_length=5
    )


class EntityLinkReviewRequest(StrictSchema):
    verification_status: str = Field(pattern="^(CONFIRMED|REJECTED_BY_ANALYST)$")


@router.get("/correlation/overview")
def get_correlation_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ensure_default_correlation_rules(db)
    ensure_default_unified_risk_policy(db)
    db.commit()

    chk = db.execute(
        select(CorrelationProcessingCheckpoint).where(
            CorrelationProcessingCheckpoint.pipeline_name == "UNIFIED_CORRELATION_MAIN"
        )
    ).scalar_one_or_none()
    total_exp = int(
        db.execute(
            select(func.coalesce(func.sum(CyberFraudInvestigation.estimated_exposure_paise), 0))
        ).scalar_one()
    )
    dups_cons = int(
        db.execute(
            select(
                func.coalesce(func.sum(CyberFraudInvestigation.duplicate_alerts_consolidated), 0)
            )
        ).scalar_one()
    )
    return {
        "unified_signals": int(
            db.execute(select(func.count()).select_from(UnifiedSecuritySignal)).scalar_one()
        ),
        "dependency_groups": int(
            db.execute(select(func.count()).select_from(EvidenceDependencyGroup)).scalar_one()
        ),
        "correlation_rules": int(
            db.execute(select(func.count()).select_from(CorrelationRule)).scalar_one()
        ),
        "correlation_matches": int(
            db.execute(select(func.count()).select_from(CorrelationMatch)).scalar_one()
        ),
        "total_investigations": int(
            db.execute(select(func.count()).select_from(CyberFraudInvestigation)).scalar_one()
        ),
        "open_critical_investigations": int(
            db.execute(
                select(func.count())
                .select_from(CyberFraudInvestigation)
                .where(
                    CyberFraudInvestigation.severity == "CRITICAL",
                    CyberFraudInvestigation.status.notin_(["CLOSED", "RESOLVED"]),
                )
            ).scalar_one()
        ),
        "duplicate_alerts_consolidated": dups_cons,
        "estimated_exposure_paise": total_exp,
        "checkpoint_status": chk.status if chk else "NOT_INITIALIZED",
        "last_watermark_at": chk.last_watermark_at.isoformat() if chk else None,
        "metrics_recorded": int(
            db.execute(select(func.count()).select_from(CorrelationMetric)).scalar_one()
        ),
    }


@router.get("/correlation/signals")
def list_unified_signals(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(
            select(UnifiedSecuritySignal)
            .order_by(UnifiedSecuritySignal.occurred_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": s.id,
            "signal_code": s.signal_code,
            "source_module": s.source_module,
            "signal_category": s.signal_category,
            "severity": s.severity,
            "confidence": s.confidence,
            "source_risk_score": s.source_risk_score,
            "root_event_id": s.root_event_id,
            "customer_id": s.customer_id,
            "bank_account_id": s.bank_account_id,
            "transaction_id": s.transaction_id,
            "employee_id": s.employee_id,
            "occurred_at": s.occurred_at.isoformat(),
            "event_to_process_lag_ms": s.event_to_process_lag_ms,
        }
        for s in rows
    ]


@router.post("/correlation/signals/ingest")
def ingest_custom_signal(
    payload: SignalIngestItem,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("correlation:execute"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    from datetime import datetime

    occ = None
    if payload.occurred_at_iso:
        occ = datetime.fromisoformat(payload.occurred_at_iso.replace("Z", "+00:00"))
    corr_id = getattr(request.state, "correlation_id", "api-sig")
    sig, created = ingest_unified_signal(
        db,
        source_module=payload.source_module,
        signal_category=payload.signal_category,
        severity=payload.severity,
        confidence=payload.confidence,
        source_risk_score=payload.source_risk_score,
        occurred_at=occ,
        customer_id=payload.customer_id,
        bank_account_id=payload.bank_account_id,
        transaction_id=payload.transaction_id,
        employee_id=payload.employee_id,
        device_id=payload.device_id,
        endpoint_id=payload.endpoint_id,
        api_client_ref=payload.api_client_ref,
        root_event_id=payload.root_event_id,
        correlation_id=corr_id,
    )
    if sig is None:
        db.commit()
        raise HTTPException(
            status_code=400, detail="Circular derived signal rejected and sent to dead-letter."
        )
    db.commit()
    return {
        "id": sig.id,
        "signal_code": sig.signal_code,
        "created": created,
        "root_event_id": sig.root_event_id,
    }


@router.get("/correlation/signals/{signal_id}/lineage")
def get_signal_lineage(
    signal_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sig = db.get(UnifiedSecuritySignal, signal_id)
    if sig is None:
        raise HTTPException(status_code=404, detail="Signal not found.")
    lin = (
        db.execute(select(EvidenceLineage).where(EvidenceLineage.signal_id == signal_id))
        .scalars()
        .all()
    )
    siblings = (
        db.execute(
            select(EvidenceLineage).where(EvidenceLineage.root_event_id == sig.root_event_id)
        )
        .scalars()
        .all()
    )
    return {
        "signal_code": sig.signal_code,
        "root_event_id": sig.root_event_id,
        "lineage": [
            {
                "dependency_group_id": x.dependency_group_id,
                "is_derived_duplicate": x.is_derived_duplicate,
                "lineage_depth": x.lineage_depth,
                "provenance_note": x.provenance_note,
            }
            for x in lin
        ],
        "same_root_group_count": len(siblings),
    }


@router.get("/correlation/rules")
def list_correlation_rules(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ensure_default_correlation_rules(db)
    db.commit()
    rules = (
        db.execute(select(CorrelationRule).order_by(CorrelationRule.rule_code.asc()))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "rule_code": r.rule_code,
            "family": r.family,
            "name": r.name,
            "severity": r.severity,
            "window_seconds": r.window_seconds,
            "min_independent_evidence": r.min_independent_evidence,
            "sequence_ordered": r.sequence_ordered,
            "required_sources": json.loads(r.required_sources_json),
            "mitre_techniques": json.loads(r.mitre_techniques_json),
            "financial_crime_context": r.financial_crime_context,
            "is_enabled": r.is_enabled,
        }
        for r in rules
    ]


@router.post("/correlation/rules", status_code=status.HTTP_201_CREATED)
def create_correlation_rule(
    payload: CreateCorrelationRuleRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if db.execute(
        select(CorrelationRule).where(CorrelationRule.rule_code == payload.rule_code)
    ).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Rule code already exists.")
    r = CorrelationRule(
        rule_code=payload.rule_code,
        family=payload.family,
        name=payload.name,
        objective=payload.objective,
        required_sources_json=json.dumps(payload.required_modules),
        required_entities_json=json.dumps(["customer_or_account"]),
        correlation_logic_json=json.dumps({"required_modules": payload.required_modules}),
        window_seconds=payload.window_seconds,
        min_independent_evidence=payload.min_independent_evidence,
        sequence_ordered=False,
        severity=payload.severity,
        base_confidence=0.75,
        false_positive_notes="Custom lab correlation rule.",
        financial_crime_context="Custom correlation scenario",
    )
    db.add(r)
    db.commit()
    return {"id": r.id, "rule_code": r.rule_code}


@router.post("/correlation/jobs")
def execute_correlation_job(
    payload: RunCorrelationJobRequest,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("correlation:execute"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    settings = get_settings()
    if payload.simulate_crash and not settings.simulation_mode:
        raise HTTPException(
            status_code=403, detail="Crash simulation allowed in simulation_mode only."
        )
    res = run_temporal_correlation_pass(
        db,
        job_type=payload.job_type,
        window_hours=payload.window_hours,
        simulate_crash=payload.simulate_crash,
    )
    if res["status"] == "COMPLETED":
        cons = consolidate_matches_into_investigations(db)
        res.update(cons)
    db.commit()
    return res


@router.get("/correlation/matches")
def list_correlation_matches(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(
            select(CorrelationMatch).order_by(CorrelationMatch.matched_at.desc()).limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": m.id,
            "match_code": m.match_code,
            "rule_code": m.rule_code,
            "primary_entity_type": m.primary_entity_type,
            "primary_entity_id": m.primary_entity_id,
            "severity": m.severity,
            "confidence": m.confidence,
            "independent_groups_count": m.independent_groups_count,
            "late_events_included": m.late_events_included,
            "investigation_id": m.investigation_id,
            "summary": m.summary,
            "first_signal_at": m.first_signal_at.isoformat(),
            "last_signal_at": m.last_signal_at.isoformat(),
        }
        for m in rows
    ]


@router.post("/correlation/evaluate")
def run_correlation_benchmark(
    payload: CorrelationEvalRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("correlation:execute"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    res = evaluate_correlation_and_consolidation(db, profile=payload.profile, seeds=payload.seeds)
    db.commit()
    return res


@router.get("/correlation/health")
def get_correlation_health(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    chk = db.execute(
        select(CorrelationProcessingCheckpoint).where(
            CorrelationProcessingCheckpoint.pipeline_name == "UNIFIED_CORRELATION_MAIN"
        )
    ).scalar_one_or_none()
    jobs = (
        db.execute(select(CorrelationJob).order_by(CorrelationJob.created_at.desc()).limit(10))
        .scalars()
        .all()
    )
    metrics = (
        db.execute(
            select(CorrelationMetric).order_by(CorrelationMetric.created_at.desc()).limit(25)
        )
        .scalars()
        .all()
    )
    return {
        "checkpoint": {
            "status": chk.status if chk else "NOT_INITIALIZED",
            "signals_processed_total": chk.signals_processed_total if chk else 0,
            "last_job_code": chk.last_job_code if chk else None,
            "last_watermark_at": chk.last_watermark_at.isoformat() if chk else None,
        },
        "recent_jobs": [
            {
                "job_code": j.job_code,
                "job_type": j.job_type,
                "status": j.status,
                "signals_ingested": j.signals_ingested,
                "matches_created": j.matches_created,
                "duration_ms": j.duration_ms,
                "error_message": j.error_message,
            }
            for j in jobs
        ],
        "ablation_metrics": [
            {
                "variant": m.variant,
                "seed": m.seed,
                "precision": m.precision,
                "recall": m.recall,
                "f1_score": m.f1_score,
                "fpr": m.fpr,
                "consolidation_ratio": m.consolidation_ratio,
                "p95_latency_ms": m.p95_latency_ms,
            }
            for m in metrics
        ],
    }


@router.get("/correlation/entity-links")
def list_cross_domain_entity_links(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("correlation:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(SignalEntityLink).order_by(SignalEntityLink.last_observed_at.desc()).limit(80)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": link.id,
            "source_entity_type": link.source_entity_type,
            "source_entity_id": link.source_entity_id,
            "target_entity_type": link.target_entity_type,
            "target_entity_id": link.target_entity_id,
            "relationship_type": link.relationship_type,
            "confidence": link.confidence,
            "is_inferred": link.is_inferred,
            "verification_status": link.verification_status,
        }
        for link in rows
    ]


@router.post("/correlation/entity-links/{link_id}/review")
def review_cross_domain_entity_link(
    link_id: str,
    payload: EntityLinkReviewRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    lk = db.get(SignalEntityLink, link_id)
    if lk is None:
        raise HTTPException(status_code=404, detail="Entity link not found.")
    lk.verification_status = payload.verification_status
    lk.reviewed_by_user_id = principal.user.id
    db.commit()
    return {"id": lk.id, "verification_status": lk.verification_status}


@router.get("/unified-risk/entities/{entity_id}")
def assess_entity_unified_risk(
    entity_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("unified_risk:read"))],
    db: Annotated[Session, Depends(get_db)],
    entity_type: str = Query(default="CUSTOMER"),
) -> dict:
    t0 = time.perf_counter()
    res = compute_unified_risk_and_confidence(
        db, entity_type=entity_type.upper(), entity_id=entity_id
    )
    db.commit()
    res["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


@router.get("/unified-risk/transactions/{txn_id}")
def assess_transaction_unified_risk(
    txn_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("unified_risk:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    res = compute_unified_risk_and_confidence(db, entity_type="TRANSACTION", entity_id=txn_id)
    db.commit()
    return res


@router.get("/unified-risk/assessments/{assessment_id}")
def get_unified_risk_assessment(
    assessment_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("unified_risk:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    a = db.get(UnifiedRiskAssessment, assessment_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    contribs = (
        db.execute(
            select(UnifiedRiskContribution).where(UnifiedRiskContribution.assessment_id == a.id)
        )
        .scalars()
        .all()
    )
    return {
        "assessment_code": a.assessment_code,
        "unified_risk_score": a.unified_risk_score,
        "risk_tier": a.risk_tier,
        "confidence_score": a.confidence_score,
        "confidence_tier": a.confidence_tier,
        "hard_control_decision": a.hard_control_decision,
        "independent_evidence_groups": a.independent_evidence_groups,
        "duplicate_evidence_removed": a.duplicate_evidence_removed,
        "missing_telemetry": json.loads(a.missing_telemetry_json),
        "contextual_adjustments": json.loads(a.contextual_adjustments_json),
        "explanation": json.loads(a.explanation_json),
        "contributions": [
            {
                "dimension": c.dimension,
                "raw_score": c.raw_score,
                "weight": c.weight,
                "weighted_contribution": c.weighted_contribution,
            }
            for c in contribs
        ],
    }


@router.get("/unified-risk/policies")
def list_unified_policies(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("unified_risk:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ensure_default_unified_risk_policy(db)
    db.commit()
    rows = (
        db.execute(select(UnifiedRiskPolicy).order_by(UnifiedRiskPolicy.created_at.desc()))
        .scalars()
        .all()
    )
    return [
        {
            "id": p.id,
            "policy_code": p.policy_code,
            "name": p.name,
            "status": p.status,
            "active_version": p.active_version,
            "weights": json.loads(p.weights_json),
            "thresholds": json.loads(p.thresholds_json),
            "shadow_eval": json.loads(p.shadow_eval_summary_json),
            "author_user_id": p.author_user_id,
            "reviewer_user_id": p.reviewer_user_id,
        }
        for p in rows
    ]


@router.post("/unified-risk/policies", status_code=status.HTTP_201_CREATED)
def create_unified_policy_draft(
    payload: DraftPolicyRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("unified_risk:policy_write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pol = create_draft_risk_policy(
            db,
            policy_code=payload.policy_code,
            name=payload.name,
            weights=payload.weights,
            thresholds=payload.thresholds,
            change_reason=payload.change_reason,
            author_user_id=principal.user.id,
            author_email=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"id": pol.id, "policy_code": pol.policy_code, "status": pol.status}


@router.post("/unified-risk/policies/{policy_id}/evaluate")
def shadow_evaluate_policy(
    policy_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("unified_risk:policy_write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        summary = shadow_evaluate_risk_policy(db, policy_id=policy_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return summary


@router.post("/unified-risk/policies/{policy_id}/activate")
def approve_activate_policy(
    policy_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("unified_risk:policy_review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pol = approve_and_activate_policy(
            db,
            policy_id=policy_id,
            reviewer_user_id=principal.user.id,
            reviewer_email=principal.user.email,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": pol.id, "policy_code": pol.policy_code, "status": pol.status}


@router.post("/unified-risk/policies/{policy_id}/rollback")
def rollback_policy(
    policy_id: str,
    payload: RollbackPolicyRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("unified_risk:policy_review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        pol = rollback_risk_policy(
            db,
            target_policy_id=policy_id,
            reviewer_user_id=principal.user.id,
            reviewer_email=principal.user.email,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": pol.id, "policy_code": pol.policy_code, "status": pol.status}


@router.get("/investigations")
def list_investigations(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=60, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(
            select(CyberFraudInvestigation)
            .order_by(CyberFraudInvestigation.priority_score.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": i.id,
            "investigation_code": i.investigation_code,
            "title": i.title,
            "category": i.category,
            "severity": i.severity,
            "unified_risk_score": i.unified_risk_score,
            "risk_confidence": i.risk_confidence,
            "confidence_tier": i.confidence_tier,
            "status": i.status,
            "classification": i.classification,
            "primary_entity_type": i.primary_entity_type,
            "primary_entity_id": i.primary_entity_id,
            "priority_score": i.priority_score,
            "estimated_exposure_paise": i.estimated_exposure_paise,
            "independent_groups_count": i.independent_groups_count,
            "duplicate_alerts_consolidated": i.duplicate_alerts_consolidated,
            "hard_control_decision": i.hard_control_decision,
            "created_at": i.created_at.isoformat(),
        }
        for i in rows
    ]


@router.get("/investigations/{investigation_id}")
def get_investigation_detail(
    investigation_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    exp = db.execute(
        select(FinancialExposureAssessment).where(
            FinancialExposureAssessment.investigation_id == inv.id
        )
    ).scalar_one_or_none()
    timeline = (
        db.execute(
            select(InvestigationTimeline)
            .where(InvestigationTimeline.investigation_id == inv.id)
            .order_by(InvestigationTimeline.occurred_at.asc())
        )
        .scalars()
        .all()
    )
    evidence = (
        db.execute(
            select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == inv.id)
        )
        .scalars()
        .all()
    )
    notes = (
        db.execute(
            select(InvestigationNote)
            .where(InvestigationNote.investigation_id == inv.id)
            .order_by(InvestigationNote.created_at.desc())
        )
        .scalars()
        .all()
    )
    history = (
        db.execute(
            select(InvestigationStatusHistory)
            .where(InvestigationStatusHistory.investigation_id == inv.id)
            .order_by(InvestigationStatusHistory.created_at.desc())
        )
        .scalars()
        .all()
    )
    rels = (
        db.execute(
            select(InvestigationRelationship).where(
                (InvestigationRelationship.source_investigation_id == inv.id)
                | (InvestigationRelationship.target_investigation_id == inv.id)
            )
        )
        .scalars()
        .all()
    )
    return {
        "investigation": {
            "id": inv.id,
            "investigation_code": inv.investigation_code,
            "title": inv.title,
            "severity": inv.severity,
            "unified_risk_score": inv.unified_risk_score,
            "risk_confidence": inv.risk_confidence,
            "confidence_tier": inv.confidence_tier,
            "status": inv.status,
            "classification": inv.classification,
            "hard_control_decision": inv.hard_control_decision,
            "soar_recommendations": json.loads(inv.soar_recommendations_json),
        },
        "exposure": {
            "total_suspicious_paise": exp.total_suspicious_paise if exp else 0,
            "executed_paise": exp.executed_paise if exp else 0,
            "pending_paise": exp.pending_paise if exp else 0,
            "held_paise": exp.held_paise if exp else 0,
            "reversed_paise": exp.reversed_paise if exp else 0,
            "related_balance_paise": exp.related_balance_paise if exp else 0,
            "unique_account_count": exp.unique_account_count if exp else 0,
            "unique_txn_count": exp.unique_txn_count if exp else 0,
        },
        "timeline": [
            {
                "occurred_at": t.occurred_at.isoformat(),
                "source_module": t.source_module,
                "stage_label": t.stage_label,
                "observed_activity": t.observed_activity,
                "confidence": t.confidence,
                "mitre_technique": t.mitre_technique,
                "evidence_ref": t.evidence_ref,
            }
            for t in timeline
        ],
        "evidence": [
            {
                "type": e.evidence_type,
                "reference_id": e.reference_id,
                "root_event_id": e.root_event_id,
                "summary": e.summary,
                "sha256_hash": e.sha256_hash,
            }
            for e in evidence
        ],
        "notes": [
            {"author": n.author_email, "note": n.note, "at": n.created_at.isoformat()}
            for n in notes
        ],
        "history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "reason": h.reason,
                "at": h.created_at.isoformat(),
            }
            for h in history
        ],
        "relationships": [
            {
                "type": r.relationship_type,
                "source_id": r.source_investigation_id,
                "target_id": r.target_investigation_id,
                "reason": r.reason,
            }
            for r in rels
        ],
    }


@router.get("/investigations/{investigation_id}/graph")
def get_investigation_evidence_graph(
    investigation_id: str,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
    max_nodes: int = Query(default=80, ge=10, le=120),
) -> dict:
    t0 = time.perf_counter()
    try:
        g = build_investigation_evidence_graph(
            db, investigation_id=investigation_id, max_nodes=max_nodes
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    g["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return g


@router.post("/investigations/{investigation_id}/assign")
def assign_investigation(
    investigation_id: str,
    payload: AssignInvestigationRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:assign"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    inv.assigned_to_user_id = payload.assigned_to_user_id
    if inv.status == "NEW":
        inv.status = "ASSIGNED"
    db.add(
        InvestigationAssignment(
            investigation_id=inv.id,
            assigned_to_user_id=payload.assigned_to_user_id,
            assigned_by_user_id=principal.user.id,
            reason=payload.reason,
        )
    )
    db.commit()
    return {"id": inv.id, "status": inv.status, "assigned_to_user_id": inv.assigned_to_user_id}


@router.post("/investigations/{investigation_id}/notes")
def add_investigation_note(
    investigation_id: str,
    payload: AddNoteRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    n = InvestigationNote(
        investigation_id=inv.id,
        author_user_id=principal.user.id,
        author_email=principal.user.email,
        note=payload.note,
    )
    db.add(n)
    db.commit()
    return {"id": n.id}


@router.post("/investigations/{investigation_id}/classify")
def transition_classify_investigation(
    investigation_id: str,
    payload: ClassifyTransitionRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:review"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if payload.status not in VALID_INVESTIGATION_STATES:
        raise HTTPException(status_code=400, detail="Invalid investigation status.")
    if payload.classification and payload.classification not in VALID_INVESTIGATION_CLASSIFICATIONS:
        raise HTTPException(status_code=400, detail="Invalid investigation classification.")
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    prev = inv.status
    inv.status = payload.status
    if payload.classification:
        inv.classification = payload.classification
    db.add(
        InvestigationStatusHistory(
            investigation_id=inv.id,
            from_status=prev,
            to_status=payload.status,
            classification=payload.classification,
            actor_user_id=principal.user.id,
            reason=payload.reason,
        )
    )
    record_audit_log(
        db,
        action="INVESTIGATION_STATUS_CHANGED",
        resource_type="cyber_fraud_investigation",
        resource_id=inv.id,
        outcome="SUCCESS",
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        details={"from": prev, "to": payload.status, "classification": payload.classification},
    )
    db.commit()
    return {"id": inv.id, "status": inv.status, "classification": inv.classification}


@router.post("/investigations/{investigation_id}/merge")
def merge_investigation_endpoint(
    investigation_id: str,
    payload: MergeInvestigationsRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:merge"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        tgt = merge_investigations(
            db,
            source_id=investigation_id,
            target_id=payload.target_investigation_id,
            reason=payload.reason,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"merged_into_id": tgt.id, "investigation_code": tgt.investigation_code}


@router.post("/investigations/{investigation_id}/split")
def split_investigation_endpoint(
    investigation_id: str,
    payload: SplitInvestigationRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:merge"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        child = split_investigation(
            db,
            source_id=investigation_id,
            signal_ids=payload.signal_ids,
            title=payload.title,
            reason=payload.reason,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return {"child_id": child.id, "investigation_code": child.investigation_code}


@router.post("/investigations/{investigation_id}/feedback")
def submit_investigation_feedback(
    investigation_id: str,
    payload: FeedbackRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("investigation:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if payload.decision not in VALID_INVESTIGATION_CLASSIFICATIONS:
        raise HTTPException(status_code=400, detail="Invalid feedback classification.")
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    fb = InvestigationFeedback(
        investigation_id=inv.id,
        decision=payload.decision,
        reason=payload.reason,
        reviewer_user_id=principal.user.id,
        approved_for_tuning=False,  # Governed: requires separate authorized review before tuning
    )
    db.add(fb)
    db.commit()
    return {"id": fb.id, "approved_for_tuning": fb.approved_for_tuning}


@router.post("/threat-hunting/search")
def search_threat_hunting(
    payload: HuntSearchRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_hunting:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        return execute_threat_hunting_search(
            db,
            entity_query=payload.entity_query,
            structured_query=payload.structured_query,
            source_module=payload.source_module,
            severity=payload.severity,
            min_risk_score=payload.min_risk_score,
            from_iso=payload.from_iso,
            to_iso=payload.to_iso,
            limit=payload.limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/threat-hunting/saved-queries")
def list_saved_hunt_queries(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_hunting:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(SavedHuntQuery).order_by(SavedHuntQuery.created_at.desc()))
        .scalars()
        .all()
    )
    return [
        {"id": q.id, "name": q.name, "query_params": json.loads(q.query_params_json)} for q in rows
    ]


@router.post("/threat-hunting/saved-queries", status_code=status.HTTP_201_CREATED)
def save_hunt_query(
    payload: SaveHuntQueryRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_hunting:read"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    q = SavedHuntQuery(
        name=payload.name,
        query_params_json=json.dumps(payload.query_params),
        created_by_user_id=principal.user.id,
    )
    db.add(q)
    db.commit()
    return {"id": q.id, "name": q.name}
