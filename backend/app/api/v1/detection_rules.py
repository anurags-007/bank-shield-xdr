"""Detection Rule CRUD, Versioning, Safe YAML/Sigma Validation, Testing, and Replay APIs."""

import json
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.core.audit import record_audit_log
from app.core.database import get_db
from app.core.events import emit_security_event
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.tenant import resolve_effective_org_id
from app.models.siem import (
    DetectionRule,
    DetectionRuleExecution,
    DetectionRuleVersion,
    MitreTechnique,
    RuleMitreMapping,
    SecurityAlert,
)
from app.models.telemetry import SecurityEvent
from app.siem.rule_engine import (
    RuleParseError,
    parse_rule_definition,
    run_detection_pipeline,
    test_rule_dry_run,
)

router = APIRouter(prefix="/detection-rules", tags=["SIEM — Detection Rules"])


class CreateRuleRequest(StrictSchema):
    rule_code: str = Field(min_length=4, max_length=64)
    name: str = Field(min_length=4, max_length=150)
    description: str = Field(min_length=5, max_length=1000)
    rule_format: Literal["YAML", "JSON", "SIGMA_SUBSET"] = "YAML"
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    category: str = Field(min_length=2, max_length=48)
    raw_definition: str = Field(min_length=10, max_length=16000)
    time_window_seconds: int = Field(default=300, ge=10, le=86400)
    threshold_count: int = Field(default=1, ge=1, le=1000)
    group_by_fields: list[str] = Field(default_factory=list, max_length=5)
    mitre_technique_ids: list[str] = Field(default_factory=list, max_length=10)
    false_positive_notes: str = Field(default="", max_length=500)
    investigation_steps: str = Field(default="", max_length=1000)


class UpdateRuleRequest(StrictSchema):
    name: str | None = Field(default=None, min_length=4, max_length=150)
    description: str | None = Field(default=None, min_length=5, max_length=1000)
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    raw_definition: str | None = Field(default=None, min_length=10, max_length=16000)
    time_window_seconds: int | None = Field(default=None, ge=10, le=86400)
    threshold_count: int | None = Field(default=None, ge=1, le=1000)
    change_reason: str = Field(default="Rule updated by SOC engineer", max_length=255)


class ReplayRequest(StrictSchema):
    rule_ids: list[str] | None = None
    limit: int = Field(default=2000, ge=1, le=15000)


def _rule_out(db: Session, r: DetectionRule) -> dict:
    mitre_ids = (
        db.execute(
            select(MitreTechnique.technique_id)
            .join(RuleMitreMapping, RuleMitreMapping.technique_id == MitreTechnique.id)
            .where(RuleMitreMapping.rule_id == r.id)
        )
        .scalars()
        .all()
    )
    return {
        "id": r.id,
        "rule_code": r.rule_code,
        "name": r.name,
        "description": r.description,
        "rule_format": r.rule_format,
        "current_version": r.current_version,
        "author": r.author,
        "severity": r.severity,
        "category": r.category,
        "required_sources": json.loads(r.required_sources_json or "[]"),
        "conditions": json.loads(r.conditions_json),
        "raw_definition": r.raw_definition,
        "time_window_seconds": r.time_window_seconds,
        "threshold_count": r.threshold_count,
        "group_by_fields": json.loads(r.group_by_fields_json or "[]"),
        "mitre_techniques": list(mitre_ids),
        "false_positive_notes": r.false_positive_notes,
        "investigation_steps": r.investigation_steps,
        "is_enabled": r.is_enabled,
        "is_critical_control": r.is_critical_control,
        "telemetry_available": r.telemetry_available,
        "created_at": r.created_at.isoformat(),
        "updated_at": r.updated_at.isoformat(),
    }


@router.get("")
def list_detection_rules(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    enabled_only: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
) -> dict:
    org_id = resolve_effective_org_id(
        db=db,
        principal_org_id=principal.org_id,
        principal_roles=principal.roles,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        request=request,
    )
    stmt = select(DetectionRule).where(DetectionRule.org_id.in_(["default-org", org_id]))
    count_stmt = select(func.count(DetectionRule.id)).where(
        DetectionRule.org_id.in_(["default-org", org_id])
    )
    if category:
        stmt = stmt.where(DetectionRule.category == category)
        count_stmt = count_stmt.where(DetectionRule.category == category)
    if severity:
        stmt = stmt.where(DetectionRule.severity == severity)
        count_stmt = count_stmt.where(DetectionRule.severity == severity)
    if enabled_only:
        stmt = stmt.where(DetectionRule.is_enabled.is_(True))
        count_stmt = count_stmt.where(DetectionRule.is_enabled.is_(True))
    if search and search.strip():
        q = f"%{search.strip()}%"
        cond = DetectionRule.name.ilike(q) | DetectionRule.rule_code.ilike(q)
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            stmt.order_by(DetectionRule.rule_code.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [_rule_out(db, r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_detection_rule(
    payload: CreateRuleRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if db.execute(
        select(DetectionRule).where(DetectionRule.rule_code == payload.rule_code)
    ).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Rule code already exists.")

    fmt = "JSON" if payload.rule_format == "JSON" else "YAML"
    try:
        parsed = parse_rule_definition(payload.raw_definition, fmt=fmt)
    except RuleParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    cond_json = json.dumps(parsed["conditions"], sort_keys=True)
    rule = DetectionRule(
        rule_code=payload.rule_code.strip().upper(),
        name=payload.name.strip(),
        description=payload.description.strip(),
        rule_format=payload.rule_format,
        current_version=1,
        author=principal.user.email,
        severity=payload.severity,
        category=payload.category.strip().upper(),
        required_sources_json=json.dumps(parsed.get("required_sources", [])),
        conditions_json=cond_json,
        raw_definition=payload.raw_definition,
        time_window_seconds=payload.time_window_seconds,
        threshold_count=payload.threshold_count,
        group_by_fields_json=json.dumps(payload.group_by_fields),
        false_positive_notes=payload.false_positive_notes,
        investigation_steps=payload.investigation_steps,
        is_enabled=True,
        is_critical_control=False,
        telemetry_available=True,
    )
    db.add(rule)
    db.flush()
    db.add(
        DetectionRuleVersion(
            rule_id=rule.id,
            version=1,
            conditions_json=cond_json,
            raw_definition=payload.raw_definition,
            changed_by_user_id=principal.user.id,
            change_reason="Created via SOC rule management API",
        )
    )
    for tid in payload.mitre_technique_ids:
        tech = db.execute(
            select(MitreTechnique).where(MitreTechnique.technique_id == tid)
        ).scalar_one_or_none()
        if tech:
            db.add(RuleMitreMapping(rule_id=rule.id, technique_id=tech.id))

    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="DETECTION_RULE_CREATED",
        resource_type="detection_rule",
        resource_id=rule.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"rule_code": rule.rule_code},
    )
    db.commit()
    db.refresh(rule)
    return _rule_out(db, rule)


@router.get("/{rule_id}")
def get_detection_rule(
    rule_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    return _rule_out(db, rule)


@router.patch("/{rule_id}")
def update_detection_rule(
    rule_id: str,
    payload: UpdateRuleRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")

    if payload.name is not None:
        rule.name = payload.name.strip()
    if payload.description is not None:
        rule.description = payload.description.strip()
    if payload.severity is not None:
        rule.severity = payload.severity
    if payload.time_window_seconds is not None:
        rule.time_window_seconds = payload.time_window_seconds
    if payload.threshold_count is not None:
        rule.threshold_count = payload.threshold_count

    if payload.raw_definition is not None:
        fmt = "JSON" if rule.rule_format == "JSON" else "YAML"
        try:
            parsed = parse_rule_definition(payload.raw_definition, fmt=fmt)
        except RuleParseError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        rule.conditions_json = json.dumps(parsed["conditions"], sort_keys=True)
        rule.raw_definition = payload.raw_definition

    rule.current_version += 1
    db.add(
        DetectionRuleVersion(
            rule_id=rule.id,
            version=rule.current_version,
            conditions_json=rule.conditions_json,
            raw_definition=rule.raw_definition,
            changed_by_user_id=principal.user.id,
            change_reason=payload.change_reason,
        )
    )

    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    emit_security_event(
        db,
        event_type="DETECTION_RULE_MODIFIED",
        category="ADMIN",
        severity="MEDIUM",
        summary=(
            f"Rule {rule.rule_code} updated to v{rule.current_version} by {principal.user.email}"
        ),
        correlation_id=corr_id,
        actor_user_id=principal.user.id,
        ip_address=ip_addr,
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="DETECTION_RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=rule.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"rule_code": rule.rule_code, "version": rule.current_version},
    )
    db.commit()
    db.refresh(rule)
    return _rule_out(db, rule)


@router.get("/{rule_id}/versions")
def list_rule_versions(
    rule_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(DetectionRuleVersion)
            .where(DetectionRuleVersion.rule_id == rule_id)
            .order_by(DetectionRuleVersion.version.desc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": v.id,
            "version": v.version,
            "change_reason": v.change_reason,
            "raw_definition": v.raw_definition,
            "created_at": v.created_at.isoformat(),
        }
        for v in rows
    ]


@router.post("/{rule_id}/enable")
def enable_rule(
    rule_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    rule.is_enabled = True
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="DETECTION_RULE_ENABLED",
        resource_type="detection_rule",
        resource_id=rule.id,
        outcome="SUCCESS",
        ip_address=request.client.host if request.client else "127.0.0.1",
        correlation_id=getattr(request.state, "correlation_id", "unknown"),
    )
    db.commit()
    return {"rule_code": rule.rule_code, "is_enabled": True}


@router.post("/{rule_id}/disable")
def disable_rule(
    rule_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    if rule.is_critical_control and "super_admin" not in principal.roles:
        raise HTTPException(
            status_code=403,
            detail=(
                "Critical banking security control rules cannot be disabled without "
                "Super Admin authorization."
            ),
        )
    rule.is_enabled = False
    ip_addr = request.client.host if request.client else "127.0.0.1"
    corr_id = getattr(request.state, "correlation_id", "unknown")
    emit_security_event(
        db,
        event_type="DETECTION_RULE_DISABLED",
        category="ADMIN",
        severity="HIGH",
        summary=f"Rule {rule.rule_code} disabled by {principal.user.email}",
        correlation_id=corr_id,
        actor_user_id=principal.user.id,
        ip_address=ip_addr,
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="DETECTION_RULE_DISABLED",
        resource_type="detection_rule",
        resource_id=rule.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    db.commit()
    return {"rule_code": rule.rule_code, "is_enabled": False}


@router.post("/{rule_id}/test")
def test_single_rule(
    rule_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=1000, ge=1, le=10000),
) -> dict:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    events = list(
        db.execute(select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    return test_rule_dry_run(db, rule=rule, events=events)


@router.post("/replay")
def replay_rules_over_history(
    payload: ReplayRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    events = list(
        db.execute(
            select(SecurityEvent).order_by(SecurityEvent.occurred_at.asc()).limit(payload.limit)
        )
        .scalars()
        .all()
    )
    return run_detection_pipeline(
        db,
        events=events,
        rule_ids=payload.rule_ids,
        mode="REPLAY",
        executed_by=principal.user.id,
    )


@router.get("/analytics/summary")
def detection_rule_analytics_summary(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("siem:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """Compute per-rule execution, false-positive rate, precision, and confidence analytics."""
    rules = (
        db.execute(select(DetectionRule).order_by(DetectionRule.rule_code.asc())).scalars().all()
    )
    alert_rows = db.execute(
        select(
            SecurityAlert.rule_code,
            SecurityAlert.classification,
            func.count(SecurityAlert.id),
            func.avg(SecurityAlert.confidence),
        ).group_by(SecurityAlert.rule_code, SecurityAlert.classification)
    ).all()

    alert_stats: dict[str, dict] = {}
    for rc, cls_val, cnt, avg_conf in alert_rows:
        entry = alert_stats.setdefault(
            rc, {"alerts_total": 0, "true_positive": 0, "false_positive": 0, "avg_confidence": 0.0}
        )
        entry["alerts_total"] += int(cnt)
        if cls_val == "TRUE_POSITIVE":
            entry["true_positive"] += int(cnt)
        elif cls_val == "FALSE_POSITIVE":
            entry["false_positive"] += int(cnt)
        if avg_conf is not None:
            entry["avg_confidence"] = round(float(avg_conf), 1)

    exec_rows = db.execute(
        select(
            DetectionRuleExecution.rule_id,
            func.count(DetectionRuleExecution.id),
            func.sum(DetectionRuleExecution.matches_found),
            func.avg(DetectionRuleExecution.execution_ms),
        ).group_by(DetectionRuleExecution.rule_id)
    ).all()
    exec_map = {
        rid: {"executions": int(ec), "matches": int(mf or 0), "avg_ms": round(float(am or 0.0), 2)}
        for rid, ec, mf, am in exec_rows
    }

    items = []
    for r in rules:
        st = alert_stats.get(
            r.rule_code,
            {"alerts_total": 0, "true_positive": 0, "false_positive": 0, "avg_confidence": 0.0},
        )
        labeled = st["true_positive"] + st["false_positive"]
        prec = round(st["true_positive"] / labeled, 4) if labeled > 0 else None
        fpr = round(st["false_positive"] / labeled, 4) if labeled > 0 else None
        ex = exec_map.get(r.id, {"executions": 0, "matches": 0, "avg_ms": 0.0})
        items.append(
            {
                "rule_code": r.rule_code,
                "name": r.name,
                "severity": r.severity,
                "category": r.category,
                "current_version": r.current_version,
                "is_enabled": r.is_enabled,
                "executions": ex["executions"],
                "matches_found": ex["matches"],
                "avg_execution_ms": ex["avg_ms"],
                "alerts_total": st["alerts_total"],
                "true_positives": st["true_positive"],
                "false_positives": st["false_positive"],
                "empirical_precision": prec,
                "empirical_fp_rate": fpr,
                "avg_confidence": st["avg_confidence"],
            }
        )
    return {"rules_count": len(items), "analytics": items}
