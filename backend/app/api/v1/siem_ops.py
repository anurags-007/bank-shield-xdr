"""SIEM Overview, Metrics, Log Sources, MITRE Coverage, Threat Intel, Integrations & SSE Stream."""

import asyncio
import json
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.core.audit import record_audit_log
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import decode_access_token, utc_now
from app.models.siem import (
    DeadLetterEvent,
    DetectionRule,
    DetectionRuleExecution,
    EventProcessingCheckpoint,
    EventSource,
    IntegrationConfiguration,
    IntegrationHealth,
    MitreTactic,
    MitreTechnique,
    RuleMitreMapping,
    SecurityAlert,
    ThreatIndicator,
)
from app.models.telemetry import SecurityEvent
from app.siem.adapters import probe_integration_connection
from app.siem.correlation import run_correlation_engine
from app.siem.rule_engine import run_detection_pipeline
from app.siem.scenarios import run_lab_scenario
from app.siem.stream import broadcaster

router = APIRouter(tags=["SIEM Operations, MITRE & Integrations"])


class CreateIndicatorRequest(StrictSchema):
    indicator_type: str = Field(pattern="^(IP|DOMAIN|URL|SHA256)$")
    indicator_value: str = Field(min_length=3, max_length=255)
    threat_tag: str = Field(min_length=2, max_length=64)
    confidence: int = Field(default=85, ge=1, le=100)
    source: str = Field(default="LOCAL_SOC_ANALYST", min_length=2, max_length=64)


@router.get("/siem/overview")
def siem_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    events_total = db.execute(select(func.count(SecurityEvent.id))).scalar_one()
    alerts_total = db.execute(select(func.count(SecurityAlert.id))).scalar_one()
    critical_alerts = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.severity == "CRITICAL")
    ).scalar_one()
    high_alerts = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.severity == "HIGH")
    ).scalar_one()
    open_alerts = db.execute(
        select(func.count(SecurityAlert.id)).where(
            SecurityAlert.status.in_(
                ["NEW", "ACKNOWLEDGED", "ASSIGNED", "INVESTIGATING", "ESCALATED"]
            )
        )
    ).scalar_one()
    assigned_alerts = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.assigned_to_user_id.is_not(None))
    ).scalar_one()
    resolved_alerts = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.status.in_(["RESOLVED", "CLOSED"]))
    ).scalar_one()
    rules_total = db.execute(select(func.count(DetectionRule.id))).scalar_one()
    rules_enabled = db.execute(
        select(func.count(DetectionRule.id)).where(DetectionRule.is_enabled.is_(True))
    ).scalar_one()
    rules_active_tel = db.execute(
        select(func.count(DetectionRule.id)).where(
            DetectionRule.is_enabled.is_(True), DetectionRule.telemetry_available.is_(True)
        )
    ).scalar_one()
    dlq_count = db.execute(select(func.count(DeadLetterEvent.id))).scalar_one()

    tp_count = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.classification == "TRUE_POSITIVE")
    ).scalar_one()
    fp_count = db.execute(
        select(func.count(SecurityAlert.id)).where(SecurityAlert.classification == "FALSE_POSITIVE")
    ).scalar_one()
    classified_total = tp_count + fp_count

    cp = db.execute(
        select(EventProcessingCheckpoint).where(
            EventProcessingCheckpoint.pipeline_name == "siem_detection"
        )
    ).scalar_one_or_none()
    processed_total = cp.events_processed_total if cp else 0
    backlog = max(0, events_total - processed_total)

    # Actual Mean Time to Acknowledge (seconds) across acknowledged alerts
    acked_rows = db.execute(
        select(SecurityAlert.created_at, SecurityAlert.acknowledged_at).where(
            SecurityAlert.acknowledged_at.is_not(None)
        )
    ).all()
    mtta_seconds: float | None = None
    if acked_rows:
        deltas = [
            max(0.0, (ack_ts.replace(tzinfo=None) - crt_ts.replace(tzinfo=None)).total_seconds())
            for crt_ts, ack_ts in acked_rows
        ]
        mtta_seconds = round(sum(deltas) / len(deltas), 2)

    avg_det_ms = db.execute(select(func.avg(DetectionRuleExecution.execution_ms))).scalar_one()

    return {
        "events_total": events_total,
        "events_processed": processed_total,
        "processing_backlog": backlog,
        "dead_letter_count": dlq_count,
        "alerts_total": alerts_total,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "open_alerts": open_alerts,
        "assigned_alerts": assigned_alerts,
        "resolved_alerts": resolved_alerts,
        "true_positive_rate": round(tp_count / classified_total, 4)
        if classified_total > 0
        else None,
        "false_positive_rate": round(fp_count / classified_total, 4)
        if classified_total > 0
        else None,
        "mean_time_to_acknowledge_seconds": mtta_seconds,
        "avg_rule_execution_ms": round(float(avg_det_ms), 2) if avg_det_ms is not None else None,
        "rules_total": rules_total,
        "rules_enabled": rules_enabled,
        "rules_with_active_telemetry": rules_active_tel,
        "detection_coverage_pct": round((rules_active_tel / rules_total) * 100, 1)
        if rules_total
        else 0.0,
    }


@router.get("/siem/metrics")
def siem_metrics(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    execs = (
        db.execute(
            select(DetectionRuleExecution)
            .order_by(DetectionRuleExecution.created_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    alerts_by_rule = db.execute(
        select(
            SecurityAlert.rule_code,
            func.count(SecurityAlert.id),
            func.sum(SecurityAlert.occurrence_count),
        ).group_by(SecurityAlert.rule_code)
    ).all()
    return {
        "recent_executions": [
            {
                "id": ex.id,
                "rule_id": ex.rule_id,
                "mode": ex.mode,
                "events_evaluated": ex.events_evaluated,
                "matches_found": ex.matches_found,
                "execution_ms": ex.execution_ms,
                "created_at": ex.created_at.isoformat(),
            }
            for ex in execs
        ],
        "dedup_effectiveness": [
            {
                "rule_code": rc,
                "unique_alerts": int(u_cnt),
                "total_occurrences": int(occ_sum or u_cnt),
            }
            for rc, u_cnt, occ_sum in alerts_by_rule
        ],
    }


@router.get("/siem/sources")
def list_event_sources(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    sources = (
        db.execute(select(EventSource).order_by(EventSource.source_name.asc())).scalars().all()
    )
    return [
        {
            "id": s.id,
            "source_name": s.source_name,
            "source_type": s.source_type,
            "status": s.status,
            "events_ingested": s.events_ingested,
            "last_event_at": s.last_event_at.isoformat() if s.last_event_at else None,
        }
        for s in sources
    ]


@router.post("/siem/process-pending")
def process_pending_events(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=10000, ge=1, le=20000),
) -> dict:
    cp = db.execute(
        select(EventProcessingCheckpoint).where(
            EventProcessingCheckpoint.pipeline_name == "siem_detection"
        )
    ).scalar_one_or_none()
    stmt = select(SecurityEvent)
    if cp and cp.last_processed_at:
        stmt = stmt.where(SecurityEvent.occurred_at > cp.last_processed_at)
    events = list(
        db.execute(stmt.order_by(SecurityEvent.occurred_at.asc()).limit(limit)).scalars().all()
    )
    det = run_detection_pipeline(db, events=events, mode="LIVE", executed_by=principal.user.id)
    corr = run_correlation_engine(db, events=events)
    return {"detection": det, "correlation": corr}


@router.post("/siem/lab-scenarios/{scenario_name}")
def trigger_lab_scenario(
    scenario_name: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:ingest"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    corr_id = getattr(request.state, "correlation_id", "lab")
    try:
        return run_lab_scenario(
            db,
            scenario_name=scenario_name,
            actor_user_id=principal.user.id,
            correlation_id=corr_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/siem/stream")
async def stream_siem_events(
    request: Request,
    token: str = Query(min_length=20),
):
    """Authenticated Server-Sent Events stream for live SOC alerts and events."""
    try:
        payload = decode_access_token(token)
        perms = set(payload.get("perms") or [])
        if "siem:read" not in perms and "system:read" not in perms:
            raise HTTPException(status_code=403, detail="Insufficient permissions for live stream.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid stream token.") from exc

    queue = broadcaster.subscribe()

    async def _gen():
        try:
            yield f"event: connected\ndata: {json.dumps({'status': 'connected'})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            broadcaster.unsubscribe(queue)

    return StreamingResponse(_gen(), media_type="text/event-stream")


@router.get("/mitre/coverage")
def mitre_coverage(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    tactics = db.execute(select(MitreTactic).order_by(MitreTactic.tactic_id.asc())).scalars().all()
    techniques = (
        db.execute(select(MitreTechnique).order_by(MitreTechnique.technique_id.asc()))
        .scalars()
        .all()
    )
    mappings = db.execute(
        select(
            RuleMitreMapping.technique_id,
            DetectionRule.rule_code,
            DetectionRule.name,
            DetectionRule.is_enabled,
        ).join(DetectionRule, DetectionRule.id == RuleMitreMapping.rule_id)
    ).all()

    tech_rules: dict[str, list[dict]] = {}
    for tid, r_code, r_name, enabled in mappings:
        tech_rules.setdefault(tid, []).append(
            {"rule_code": r_code, "name": r_name, "is_enabled": enabled}
        )

    tactic_lookup = {t.id: t for t in tactics}
    covered_count = sum(1 for tech in techniques if tech_rules.get(tech.id))
    return {
        "attack_version": "16.1",
        "tactics_count": len(tactics),
        "techniques_total": len(techniques),
        "techniques_covered": covered_count,
        "techniques": [
            {
                "technique_id": tech.technique_id,
                "name": tech.name,
                "tactic_id": tactic_lookup[tech.tactic_id].tactic_id,
                "tactic_name": tactic_lookup[tech.tactic_id].name,
                "description": tech.description,
                "url": tech.url,
                "mapped_rules": tech_rules.get(tech.id, []),
            }
            for tech in techniques
        ],
    }


@router.get("/integrations/health")
def list_integrations_health(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("integrations:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    configs = db.execute(select(IntegrationConfiguration)).scalars().all()
    health_map = {
        h.integration_id: h for h in db.execute(select(IntegrationHealth)).scalars().all()
    }
    return [
        {
            "id": c.id,
            "integration_type": c.integration_type,
            "name": c.name,
            "endpoint_url": c.endpoint_url or "(not configured)",
            "verify_tls": c.verify_tls,
            "is_enabled": c.is_enabled,
            "status": health_map[c.id].status if c.id in health_map else "NOT_CONFIGURED",
            "latency_ms": health_map[c.id].latency_ms if c.id in health_map else 0.0,
            "last_error": health_map[c.id].last_error if c.id in health_map else None,
            "checked_at": health_map[c.id].checked_at.isoformat() if c.id in health_map else None,
        }
        for c in configs
    ]


@router.post("/integrations/{integration_id}/test")
def test_integration(
    integration_id: str,
    request: Request,
    principal: Annotated[
        AuthenticatedPrincipal, Depends(require_permissions("integrations:write"))
    ],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    cfg = db.get(IntegrationConfiguration, integration_id)
    if cfg is None:
        raise HTTPException(status_code=404, detail="Integration not found.")
    h = probe_integration_connection(db, cfg)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="INTEGRATION_HEALTH_TESTED",
        resource_type="integration",
        resource_id=cfg.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
        details={"name": cfg.name, "status": h.status},
    )
    db.commit()
    return {
        "integration_id": cfg.id,
        "name": cfg.name,
        "status": h.status,
        "latency_ms": h.latency_ms,
        "last_error": h.last_error,
        "checked_at": h.checked_at.isoformat(),
    }


@router.get("/threat-intelligence/indicators")
def list_threat_indicators(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(ThreatIndicator).order_by(ThreatIndicator.last_seen_at.desc()))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "indicator_type": r.indicator_type,
            "indicator_value": r.indicator_value,
            "threat_tag": r.threat_tag,
            "confidence": r.confidence,
            "source": r.source,
            "is_active": r.is_active,
            "expires_at": r.expires_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/threat-intelligence/indicators", status_code=status.HTTP_201_CREATED)
def add_threat_indicator(
    payload: CreateIndicatorRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    existing = db.execute(
        select(ThreatIndicator).where(
            ThreatIndicator.indicator_type == payload.indicator_type,
            ThreatIndicator.indicator_value == payload.indicator_value.strip(),
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Indicator already exists.")
    now = utc_now()
    ind = ThreatIndicator(
        indicator_type=payload.indicator_type,
        indicator_value=payload.indicator_value.strip(),
        threat_tag=payload.threat_tag.strip(),
        confidence=payload.confidence,
        source=payload.source.strip(),
        is_active=True,
        first_seen_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(days=90),
    )
    db.add(ind)
    db.commit()
    return {"id": ind.id, "indicator_value": ind.indicator_value}
