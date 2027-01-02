"""Phase 6 Security Analytics REST APIs under /api/v1/security-analytics."""

import json
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.models.security_analytics import (
    ApiInventory,
    ApiSecurityFinding,
    ApiTelemetry,
    AtoAssessment,
    AtoIndicator,
    BehaviouralAnomaly,
    BehaviouralBaseline,
    EndpointInventory,
    EndpointSecurityFinding,
    EntityRiskPolicy,
    EntityRiskPolicyVersion,
    EntityRiskScore,
    InsiderInvestigation,
    InsiderInvestigationEvidence,
    InsiderInvestigationHistory,
    InsiderThreatFinding,
    NetworkFlow,
    NetworkSecurityFinding,
    PeerGroup,
    SecurityAnalyticsJob,
    SecurityAnalyticsMetric,
    SecurityEntityProfile,
    ThreatIndicatorMatch,
    ThreatIntelligenceSource,
    VulnerabilityIntelligence,
)
from app.models.siem import ThreatIndicator
from app.security_analytics.api_security import (
    OWASP_API_TOP_10_2023,
    analyze_api_security_telemetry,
    sync_api_inventory_from_app,
    validate_external_url_safe,
)
from app.security_analytics.ato_engine import ATO_INDICATOR_CATALOG, assess_customer_ato_risk
from app.security_analytics.entity_risk_and_rules import (
    compute_unified_entity_risk_score,
    ensure_phase6_mitre_and_rules,
)
from app.security_analytics.insider_engine import (
    INSIDER_CLASSIFICATIONS,
    INSIDER_INDICATORS_CATALOG,
    evaluate_employee_insider_risk,
    open_insider_investigation,
    review_insider_investigation,
)
from app.security_analytics.network_endpoint import (
    ENDPOINT_CATEGORIES_15,
    NETWORK_CATEGORIES_15,
    ingest_endpoint_telemetry_records,
    ingest_network_telemetry_records,
)
from app.security_analytics.synthetic_telemetry import generate_synthetic_security_telemetry
from app.security_analytics.threat_intel_feeds import (
    fetch_optional_feed_with_ssrf_guard,
    import_stix21_bundle,
    run_threat_intel_match_sweep,
)
from app.security_analytics.ueba_engine import (
    compute_behavioural_baselines,
    run_ueba_algorithm_comparison,
)

router = APIRouter(prefix="/security-analytics", tags=["Phase 6 Security Analytics & UEBA"])


class AtoAssessRequest(StrictSchema):
    customer_id: str
    window_hours: int = Field(default=24, ge=1, le=720)


class InsiderEvalRequest(StrictSchema):
    employee_id: str
    window_hours: int = Field(default=168, ge=1, le=720)


class OpenInsiderCaseRequest(StrictSchema):
    employee_id: str
    title: str = Field(min_length=4, max_length=180)
    notes: str = Field(default="", max_length=2000)


class ReviewInsiderCaseRequest(StrictSchema):
    classification: str
    supervisor_notes: str = Field(min_length=4, max_length=2000)


class NetworkIngestRequest(StrictSchema):
    records: list[dict] = Field(min_length=1, max_length=200)


class EndpointIngestRequest(StrictSchema):
    records: list[dict] = Field(min_length=1, max_length=200)


class StixImportRequest(StrictSchema):
    bundle: dict
    source_code: str = Field(default="STIX_2_1", max_length=48)


class UebaCompareRequest(StrictSchema):
    profile: str = Field(default="micro", pattern="^(micro|small|standard)$")
    seed: int = Field(default=20261226)


class EntityRiskEvalRequest(StrictSchema):
    entity_profile_id: str
    window_hours: int = Field(default=168, ge=1, le=720)


class RiskPolicyUpdateRequest(StrictSchema):
    weights: dict[str, float]
    thresholds: dict[str, int]
    change_reason: str = Field(min_length=4, max_length=255)


class SsrfUrlCheckRequest(StrictSchema):
    url: str = Field(min_length=4, max_length=500)


@router.get("/overview")
def security_analytics_overview(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("system:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sync_api_inventory_from_app(db, request.app)
    db.commit()
    return {
        "entity_profiles": int(
            db.execute(select(func.count()).select_from(SecurityEntityProfile)).scalar_one()
        ),
        "ato_assessments": int(
            db.execute(select(func.count()).select_from(AtoAssessment)).scalar_one()
        ),
        "ato_high_or_critical": int(
            db.execute(
                select(func.count())
                .select_from(AtoAssessment)
                .where(AtoAssessment.risk_tier.in_(["HIGH", "CRITICAL"]))
            ).scalar_one()
        ),
        "ueba_baselines": int(
            db.execute(select(func.count()).select_from(BehaviouralBaseline)).scalar_one()
        ),
        "ueba_anomalies": int(
            db.execute(select(func.count()).select_from(BehaviouralAnomaly)).scalar_one()
        ),
        "peer_groups": int(db.execute(select(func.count()).select_from(PeerGroup)).scalar_one()),
        "insider_findings": int(
            db.execute(select(func.count()).select_from(InsiderThreatFinding)).scalar_one()
        ),
        "insider_open_cases": int(
            db.execute(
                select(func.count())
                .select_from(InsiderInvestigation)
                .where(InsiderInvestigation.status.in_(["OPEN", "ESCALATED"]))
            ).scalar_one()
        ),
        "api_endpoints_inventoried": int(
            db.execute(select(func.count()).select_from(ApiInventory)).scalar_one()
        ),
        "api_security_findings": int(
            db.execute(select(func.count()).select_from(ApiSecurityFinding)).scalar_one()
        ),
        "network_flows": int(
            db.execute(select(func.count()).select_from(NetworkFlow)).scalar_one()
        ),
        "network_findings": int(
            db.execute(select(func.count()).select_from(NetworkSecurityFinding)).scalar_one()
        ),
        "endpoints_tracked": int(
            db.execute(select(func.count()).select_from(EndpointInventory)).scalar_one()
        ),
        "endpoint_findings": int(
            db.execute(select(func.count()).select_from(EndpointSecurityFinding)).scalar_one()
        ),
        "open_cve_intel": int(
            db.execute(select(func.count()).select_from(VulnerabilityIntelligence)).scalar_one()
        ),
        "ti_sources": int(
            db.execute(select(func.count()).select_from(ThreatIntelligenceSource)).scalar_one()
        ),
        "ti_indicators": int(
            db.execute(
                select(func.count())
                .select_from(ThreatIndicator)
                .where(ThreatIndicator.is_active.is_(True))
            ).scalar_one()
        ),
    }


@router.get("/entities")
def list_security_entities(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:read"))],
    db: Annotated[Session, Depends(get_db)],
    entity_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    stmt = select(SecurityEntityProfile).order_by(SecurityEntityProfile.latest_risk_score.desc())
    if entity_type:
        stmt = stmt.where(SecurityEntityProfile.entity_type == entity_type)
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [
        {
            "id": r.id,
            "entity_type": r.entity_type,
            "external_id": r.external_id,
            "display_label": r.display_label,
            "role_or_category": r.role_or_category,
            "department": r.department,
            "associated_alert_count": r.associated_alert_count,
            "latest_risk_score": r.latest_risk_score,
            "latest_risk_tier": r.latest_risk_tier,
            "risk_confidence": r.risk_confidence,
            "data_freshness_at": r.data_freshness_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/entities/risk-score")
def assess_entity_risk(
    payload: EntityRiskEvalRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    t0 = time.perf_counter()
    try:
        res = compute_unified_entity_risk_score(
            db,
            entity_profile_id=payload.entity_profile_id,
            window_hours=payload.window_hours,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            correlation_id=corr_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    res["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


@router.get("/entities/{profile_id}/history")
def entity_risk_history(
    profile_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(EntityRiskScore)
            .where(EntityRiskScore.entity_profile_id == profile_id)
            .order_by(EntityRiskScore.assessed_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "risk_score": r.risk_score,
            "risk_tier": r.risk_tier,
            "confidence": r.confidence,
            "policy_version": r.policy_version,
            "ato_component": r.ato_component,
            "ueba_component": r.ueba_component,
            "insider_component": r.insider_component,
            "api_component": r.api_component,
            "network_component": r.network_component,
            "endpoint_component": r.endpoint_component,
            "threat_intel_component": r.threat_intel_component,
            "contributing_factors": json.loads(r.contributing_factors_json),
            "legitimate_alternatives": json.loads(r.legit_alternatives_json),
            "assessed_at": r.assessed_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/ato/assess")
def run_ato_assessment(
    payload: AtoAssessRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ato:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    try:
        res = assess_customer_ato_risk(
            db,
            customer_id=payload.customer_id,
            window_hours=payload.window_hours,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            correlation_id=corr_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return res


@router.get("/ato/assessments")
def list_ato_assessments(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ato:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=40, ge=1, le=200),
) -> list[dict]:
    rows = (
        db.execute(select(AtoAssessment).order_by(AtoAssessment.assessed_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    out = []
    for a in rows:
        inds = (
            db.execute(select(AtoIndicator).where(AtoIndicator.assessment_id == a.id))
            .scalars()
            .all()
        )
        out.append(
            {
                "id": a.id,
                "assessment_code": a.assessment_code,
                "subject_ref": a.subject_ref,
                "ato_risk_score": a.ato_risk_score,
                "risk_tier": a.risk_tier,
                "confidence": a.confidence,
                "triggered_count": a.triggered_count,
                "analyst_status": a.analyst_status,
                "legitimate_alternatives": json.loads(a.legit_alternatives_json),
                "recommended_actions": json.loads(a.recommended_actions_json),
                "indicators": [
                    {
                        "code": i.indicator_code,
                        "name": i.indicator_name,
                        "severity": i.severity,
                        "summary": i.evidence_summary,
                    }
                    for i in inds
                ],
                "assessed_at": a.assessed_at.isoformat(),
            }
        )
    return out


@router.get("/ato/catalog")
def get_ato_catalog(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ato:read"))],
) -> list[dict]:
    return [
        {"code": c, "name": n, "severity": s, "weight": w, "description": d}
        for c, n, s, w, d in ATO_INDICATOR_CATALOG
    ]


@router.post("/ueba/baselines/compute")
def trigger_ueba_baselines(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:write"))],
    db: Annotated[Session, Depends(get_db)],
    window_days: int = Query(default=14, ge=1, le=90),
) -> dict:
    res = compute_behavioural_baselines(db, window_days=window_days)
    db.commit()
    return res


@router.get("/ueba/baselines")
def list_ueba_baselines(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
) -> dict:
    baselines = (
        db.execute(
            select(BehaviouralBaseline).order_by(BehaviouralBaseline.updated_at.desc()).limit(limit)
        )
        .scalars()
        .all()
    )
    groups = db.execute(select(PeerGroup).order_by(PeerGroup.group_code.asc())).scalars().all()
    anoms = (
        db.execute(
            select(BehaviouralAnomaly).order_by(BehaviouralAnomaly.detected_at.desc()).limit(50)
        )
        .scalars()
        .all()
    )
    return {
        "baselines": [
            {
                "id": b.id,
                "entity_profile_id": b.entity_profile_id,
                "entity_type": b.entity_type,
                "domain": b.domain,
                "current_version": b.current_version,
                "sample_count": b.sample_count,
                "incident_excluded_count": b.incident_excluded_count,
                "is_cold_start": b.is_cold_start,
                "drift_score": b.drift_score,
                "stats": json.loads(b.baseline_stats_json),
            }
            for b in baselines
        ],
        "peer_groups": [
            {
                "id": g.id,
                "group_code": g.group_code,
                "name": g.name,
                "scope": g.entity_scope,
                "member_count": g.member_count,
            }
            for g in groups
        ],
        "anomalies": [
            {
                "id": a.id,
                "entity_profile_id": a.entity_profile_id,
                "domain": a.domain,
                "algorithm": a.algorithm,
                "metric_name": a.metric_name,
                "observed_value": a.observed_value,
                "baseline_expected": a.baseline_expected,
                "anomaly_score": a.anomaly_score,
                "severity": a.severity,
                "is_experimental_ml": a.is_experimental_ml,
                "detected_at": a.detected_at.isoformat(),
            }
            for a in anoms
        ],
    }


@router.post("/ueba/evaluate")
def compare_ueba_algorithms(
    payload: UebaCompareRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    res = run_ueba_algorithm_comparison(db, profile=payload.profile, seed=payload.seed)
    db.commit()
    return res


@router.get("/ueba/metrics")
def list_ueba_eval_metrics(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    jobs = (
        db.execute(
            select(SecurityAnalyticsJob).order_by(SecurityAnalyticsJob.created_at.desc()).limit(10)
        )
        .scalars()
        .all()
    )
    metrics = (
        db.execute(
            select(SecurityAnalyticsMetric)
            .order_by(SecurityAnalyticsMetric.created_at.desc())
            .limit(40)
        )
        .scalars()
        .all()
    )
    return {
        "jobs": [
            {
                "job_code": j.job_code,
                "job_type": j.job_type,
                "status": j.status,
                "entities_evaluated": j.entities_evaluated,
                "duration_ms": j.duration_ms,
                "p95_latency_ms": j.p95_latency_ms,
            }
            for j in jobs
        ],
        "metrics": [
            {
                "algorithm": m.algorithm,
                "dataset_profile": m.dataset_profile,
                "precision": m.precision,
                "recall": m.recall,
                "f1_score": m.f1_score,
                "false_positive_rate": m.false_positive_rate,
                "is_experimental": m.is_experimental,
            }
            for m in metrics
        ],
    }


@router.get("/insider/catalog")
def get_insider_catalog(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:read"))],
) -> dict:
    return {
        "indicators": [
            {"code": c, "name": n, "severity": s, "weight": w}
            for c, n, s, w in INSIDER_INDICATORS_CATALOG
        ],
        "classifications": sorted(INSIDER_CLASSIFICATIONS),
    }


@router.post("/insider/evaluate")
def evaluate_insider_risk(
    payload: InsiderEvalRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    try:
        res = evaluate_employee_insider_risk(
            db,
            employee_id=payload.employee_id,
            window_hours=payload.window_hours,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            correlation_id=corr_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return res


@router.get("/insider/cases")
def list_insider_cases(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    cases = (
        db.execute(
            select(InsiderInvestigation).order_by(InsiderInvestigation.created_at.desc()).limit(50)
        )
        .scalars()
        .all()
    )
    findings = (
        db.execute(
            select(InsiderThreatFinding).order_by(InsiderThreatFinding.detected_at.desc()).limit(50)
        )
        .scalars()
        .all()
    )
    return {
        "cases": [
            {
                "id": c.id,
                "case_code": c.case_code,
                "employee_ref": c.employee_ref,
                "role_context": c.role_context,
                "department_context": c.department_context,
                "title": c.title,
                "status": c.status,
                "classification": c.classification,
                "investigator_user_id": c.investigator_user_id,
                "supervisor_reviewer_id": c.supervisor_reviewer_id,
                "investigator_notes": c.investigator_notes,
                "supervisor_notes": c.supervisor_notes,
                "created_at": c.created_at.isoformat(),
            }
            for c in cases
        ],
        "findings": [
            {
                "finding_code": f.finding_code,
                "employee_ref": f.employee_ref,
                "indicator_code": f.indicator_code,
                "indicator_name": f.indicator_name,
                "severity": f.severity,
                "peer_deviation_summary": f.peer_deviation_summary,
                "legit_context_note": f.legit_context_note,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in findings
        ],
    }


@router.post("/insider/cases", status_code=status.HTTP_201_CREATED)
def create_insider_case(
    payload: OpenInsiderCaseRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    try:
        inv = open_insider_investigation(
            db,
            employee_id=payload.employee_id,
            title=payload.title,
            notes=payload.notes,
            investigator_user_id=principal.user.id,
            investigator_email=principal.user.email,
            correlation_id=corr_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    db.commit()
    return {"id": inv.id, "case_code": inv.case_code, "status": inv.status}


@router.post("/insider/cases/{case_id}/review")
def review_insider_case(
    case_id: str,
    payload: ReviewInsiderCaseRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    try:
        inv = review_insider_investigation(
            db,
            investigation_id=case_id,
            classification=payload.classification,
            supervisor_notes=payload.supervisor_notes,
            supervisor_user_id=principal.user.id,
            supervisor_email=principal.user.email,
            correlation_id=corr_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    db.commit()
    return {
        "id": inv.id,
        "case_code": inv.case_code,
        "status": inv.status,
        "classification": inv.classification,
    }


@router.get("/insider/cases/{case_id}/history")
def get_insider_case_history(
    case_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("insider:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ev = (
        db.execute(
            select(InsiderInvestigationEvidence).where(
                InsiderInvestigationEvidence.investigation_id == case_id
            )
        )
        .scalars()
        .all()
    )
    hist = (
        db.execute(
            select(InsiderInvestigationHistory).where(
                InsiderInvestigationHistory.investigation_id == case_id
            )
        )
        .scalars()
        .all()
    )
    return {
        "evidence": [
            {"type": e.evidence_type, "ref": e.reference_id, "summary": e.summary} for e in ev
        ],
        "history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "classification": h.classification,
                "notes": h.notes,
                "at": h.created_at.isoformat(),
            }
            for h in hist
        ],
    }


@router.get("/api-security/inventory")
def list_api_inventory_and_findings(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("api_sec:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sync_api_inventory_from_app(db, request.app)
    db.commit()
    inv = (
        db.execute(select(ApiInventory).order_by(ApiInventory.path_template.asc()).limit(250))
        .scalars()
        .all()
    )
    findings = (
        db.execute(
            select(ApiSecurityFinding).order_by(ApiSecurityFinding.detected_at.desc()).limit(50)
        )
        .scalars()
        .all()
    )
    tel = (
        db.execute(select(ApiTelemetry).order_by(ApiTelemetry.recorded_at.desc()).limit(40))
        .scalars()
        .all()
    )
    return {
        "owasp_top_10_2023": OWASP_API_TOP_10_2023,
        "inventory": [
            {
                "id": r.id,
                "method": r.method,
                "path_template": r.path_template,
                "auth_required": r.auth_required,
                "is_sensitive_flow": r.is_sensitive_flow,
                "request_count": r.request_count,
                "error_4xx_count": r.error_4xx_count,
                "error_5xx_count": r.error_5xx_count,
                "owasp_categories": json.loads(r.owasp_categories_json),
                "preventive_controls": json.loads(r.preventive_controls_json),
            }
            for r in inv
        ],
        "findings": [
            {
                "finding_code": f.finding_code,
                "owasp_api_id": f.owasp_api_id,
                "owasp_title": f.owasp_title,
                "control_layer": f.control_layer,
                "severity": f.severity,
                "endpoint_path": f.endpoint_path,
                "actor_or_ip": f.actor_or_ip,
                "summary": f.summary,
                "remediation_note": f.remediation_note,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in findings
        ],
        "recent_telemetry": [
            {
                "method": t.method,
                "path": t.path,
                "status_code": t.status_code,
                "duration_ms": t.duration_ms,
                "client_ip": t.client_ip,
                "actor_ref": t.actor_ref,
                "recorded_at": t.recorded_at.isoformat(),
            }
            for t in tel
        ],
    }


@router.post("/api-security/analyze")
def run_api_security_analysis(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("api_sec:read"))],
    db: Annotated[Session, Depends(get_db)],
    window_minutes: int = Query(default=60, ge=1, le=1440),
) -> dict:
    res = analyze_api_security_telemetry(db, window_minutes=window_minutes)
    db.commit()
    return res


@router.post("/api-security/ssrf-check")
def check_ssrf_url_guard(
    payload: SsrfUrlCheckRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("api_sec:read"))],
) -> dict:
    ok, reason = validate_external_url_safe(payload.url)
    return {"allowed": ok, "reason": reason}


@router.post("/network/ingest")
def ingest_network_events(
    payload: NetworkIngestRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("network:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    res = ingest_network_telemetry_records(db, records=payload.records, correlation_id=corr_id)
    db.commit()
    return res


@router.get("/network/overview")
def network_security_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("network:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    flows = (
        db.execute(select(NetworkFlow).order_by(NetworkFlow.observed_at.desc()).limit(60))
        .scalars()
        .all()
    )
    findings = (
        db.execute(
            select(NetworkSecurityFinding)
            .order_by(NetworkSecurityFinding.detected_at.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    return {
        "categories_catalog": [
            {"code": c, "category": cat, "name": n, "severity": s, "mitre": m}
            for c, cat, n, s, m in NETWORK_CATEGORIES_15
        ],
        "adapter_status": {
            "suricata_eve": "FIXTURE_VERIFIED (Live Suricata daemon offline in lightweight mode)",
            "zeek_json": "FIXTURE_VERIFIED (Live Zeek sensor offline in lightweight mode)",
        },
        "flows": [
            {
                "id": fl.id,
                "source_sensor": fl.source_sensor,
                "log_type": fl.log_type,
                "src_ip": fl.src_ip,
                "dst_ip": fl.dst_ip,
                "dst_port": fl.dst_port,
                "protocol": fl.protocol,
                "domain_query": fl.domain_query,
                "bytes_out": fl.bytes_out,
                "severity": fl.severity,
                "is_ti_matched": fl.is_ti_matched,
                "observed_at": fl.observed_at.isoformat(),
            }
            for fl in flows
        ],
        "findings": [
            {
                "finding_code": f.finding_code,
                "category": f.category,
                "source_sensor": f.source_sensor,
                "severity": f.severity,
                "src_ip": f.src_ip,
                "dst_ip_or_domain": f.dst_ip_or_domain,
                "summary": f.summary,
                "mitre_technique_id": f.mitre_technique_id,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in findings
        ],
    }


@router.post("/endpoint/ingest")
def ingest_endpoint_events(
    payload: EndpointIngestRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "unknown")
    res = ingest_endpoint_telemetry_records(db, records=payload.records, correlation_id=corr_id)
    db.commit()
    return res


@router.get("/endpoint/overview")
def endpoint_security_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("endpoint:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    eps = (
        db.execute(select(EndpointInventory).order_by(EndpointInventory.risk_score.desc()))
        .scalars()
        .all()
    )
    finds = (
        db.execute(
            select(EndpointSecurityFinding)
            .order_by(EndpointSecurityFinding.detected_at.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    vulns = (
        db.execute(
            select(VulnerabilityIntelligence).order_by(VulnerabilityIntelligence.cvss_score.desc())
        )
        .scalars()
        .all()
    )
    from app.core.config import get_settings
    from app.models.endpoint_telemetry import EndpointAgent
    from app.models.vuln_management import VulnerabilityAdvisory

    settings = get_settings()
    win_agents = int(
        db.execute(
            select(func.count(EndpointAgent.id)).where(EndpointAgent.os_family == "windows")
        ).scalar_one()
    )
    lin_agents = int(
        db.execute(
            select(func.count(EndpointAgent.id)).where(EndpointAgent.os_family == "linux")
        ).scalar_one()
    )
    kev_adv = int(
        db.execute(
            select(func.count(VulnerabilityAdvisory.id)).where(
                VulnerabilityAdvisory.is_kev.is_(True)
            )
        ).scalar_one()
    )
    win_status = (
        f"LIVE_VERIFIED ({win_agents} registered Go collector agent(s))"
        if win_agents > 0 and settings.operating_mode == "LIVE"
        else (
            f"AGENT_REGISTERED ({win_agents} Go agent(s); mode={settings.operating_mode})"
            if win_agents > 0
            else "READY_OPTIONAL (Start Go collector in LIVE mode)"
        )
    )
    lin_status = (
        f"AGENT_REPORTING ({lin_agents} Linux agent(s) registered)"
        if lin_agents > 0
        else "FIXTURE_VERIFIED (Linux collector supported; none registered)"
    )
    cve_status = (
        f"DB_CATALOG_ACTIVE ({kev_adv} KEV advisories indexed)"
        if kev_adv > 0
        else "LOCAL_SCHEMA_READY (Run KEV sync or ingest OSV advisories)"
    )
    return {
        "categories_catalog": [
            {"code": c, "category": cat, "name": n, "severity": s, "mitre": m}
            for c, cat, n, s, m in ENDPOINT_CATEGORIES_15
        ],
        "adapter_status": {
            "windows_event_log": win_status,
            "linux_auditd": lin_status,
            "wazuh_endpoint": "FIXTURE_VERIFIED (Optional Profile B Wazuh container)",
            "cve_kev_epss": cve_status,
        },
        "endpoints": [
            {
                "id": e.id,
                "hostname": e.hostname,
                "os_family": e.os_family,
                "agent_type": e.agent_type,
                "agent_status": e.agent_status,
                "ip_address": e.ip_address,
                "open_findings_count": e.open_findings_count,
                "open_vuln_count": e.open_vuln_count,
                "risk_score": e.risk_score,
            }
            for e in eps
        ],
        "findings": [
            {
                "finding_code": f.finding_code,
                "hostname": f.hostname,
                "source_type": f.source_type,
                "category": f.category,
                "severity": f.severity,
                "process_name": f.process_name,
                "event_code": f.event_code,
                "summary": f.summary,
                "mitre_technique_id": f.mitre_technique_id,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in finds
        ],
        "vulnerabilities": [
            {
                "cve_id": v.cve_id,
                "package_name": v.package_name,
                "affected_version": v.affected_version,
                "cvss_score": v.cvss_score,
                "epss_score": v.epss_score,
                "is_kev": v.is_kev,
                "severity": v.severity,
                "source_feed": v.source_feed,
                "summary": v.summary,
                "remediation": v.remediation,
            }
            for v in vulns
        ],
    }


@router.get("/threat-intel/sources")
def list_ti_sources_and_matches(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    sources = (
        db.execute(
            select(ThreatIntelligenceSource).order_by(ThreatIntelligenceSource.source_code.asc())
        )
        .scalars()
        .all()
    )
    indicators = (
        db.execute(select(ThreatIndicator).order_by(ThreatIndicator.confidence.desc()).limit(60))
        .scalars()
        .all()
    )
    matches = (
        db.execute(
            select(ThreatIndicatorMatch).order_by(ThreatIndicatorMatch.matched_at.desc()).limit(40)
        )
        .scalars()
        .all()
    )
    return {
        "sources": [
            {
                "source_code": s.source_code,
                "name": s.name,
                "feed_format": s.feed_format,
                "license_note": s.license_note,
                "adapter_status": s.adapter_status,
                "fixture_verified": s.fixture_verified,
                "indicator_count": s.indicator_count,
                "last_error": s.last_error,
            }
            for s in sources
        ],
        "indicators": [
            {
                "id": i.id,
                "indicator_type": i.indicator_type,
                "indicator_value": i.indicator_value,
                "threat_tag": i.threat_tag,
                "confidence": i.confidence,
                "source": i.source,
                "is_active": i.is_active,
                "expires_at": i.expires_at.isoformat(),
            }
            for i in indicators
        ],
        "matches": [
            {
                "indicator_id": m.indicator_id,
                "matched_entity_ref": m.matched_entity_ref,
                "matched_context": m.matched_context,
                "confidence": m.confidence,
                "matched_at": m.matched_at.isoformat(),
            }
            for m in matches
        ],
    }


@router.post("/threat-intel/stix/import")
def import_stix_bundle(
    payload: StixImportRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_intel:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    res = import_stix21_bundle(db, bundle=payload.bundle, source_code=payload.source_code)
    db.commit()
    return res


@router.post("/threat-intel/match-sweep")
def trigger_ti_match_sweep(
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_intel:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    res = run_threat_intel_match_sweep(db)
    db.commit()
    return res


@router.post("/threat-intel/probe-feed")
def probe_external_ti_feed(
    payload: SsrfUrlCheckRequest,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("threat_intel:write"))
    ],
) -> dict:
    return fetch_optional_feed_with_ssrf_guard(payload.url)


@router.post("/synthetic-telemetry/generate")
def generate_phase6_telemetry(
    payload: UebaCompareRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("analytics:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    from app.core.config import get_settings

    settings = get_settings()
    if settings.operating_mode == "LIVE" or not settings.simulation_mode:
        raise HTTPException(
            status_code=403,
            detail="Synthetic telemetry generation is disabled in LIVE operating mode.",
        )
    corr_id = getattr(request.state, "correlation_id", "unknown")
    sim = generate_synthetic_security_telemetry(profile=payload.profile, seed=payload.seed)
    net_res = ingest_network_telemetry_records(
        db, records=sim["network_fixtures"], correlation_id=corr_id
    )
    end_res = ingest_endpoint_telemetry_records(
        db, records=sim["endpoint_fixtures"], correlation_id=corr_id
    )
    db.commit()
    return {
        "profile": payload.profile,
        "seed": payload.seed,
        "summary": sim["summary"],
        "network_ingested": net_res,
        "endpoint_ingested": end_res,
    }


@router.get("/policy")
def get_entity_risk_policy(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("ueba:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ensure_phase6_mitre_and_rules(db)
    db.commit()
    pol = db.execute(
        select(EntityRiskPolicy).where(EntityRiskPolicy.is_active.is_(True))
    ).scalar_one()
    return {
        "policy_name": pol.policy_name,
        "active_version": pol.active_version,
        "weights": json.loads(pol.weights_json),
        "thresholds": json.loads(pol.thresholds_json),
        "auto_actions_disabled_note": pol.auto_actions_disabled_note,
    }


@router.post("/policy")
def update_entity_risk_policy(
    payload: RiskPolicyUpdateRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("analytics:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pol = db.execute(
        select(EntityRiskPolicy).where(EntityRiskPolicy.is_active.is_(True))
    ).scalar_one()
    pol.active_version += 1
    pol.weights_json = json.dumps(payload.weights)
    pol.thresholds_json = json.dumps(payload.thresholds)
    db.add(
        EntityRiskPolicyVersion(
            policy_id=pol.id,
            version=pol.active_version,
            weights_json=pol.weights_json,
            thresholds_json=pol.thresholds_json,
            change_reason=payload.change_reason,
            changed_by_user_id=principal.user.id,
        )
    )
    db.commit()
    return {"policy_name": pol.policy_name, "active_version": pol.active_version}
