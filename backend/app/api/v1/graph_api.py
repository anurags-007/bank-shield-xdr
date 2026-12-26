"""Phase 5 Graph Intelligence, Mule Detection, Entity Resolution & AML APIs."""

import json
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.banking import service as banking_service
from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.core.security import utc_now
from app.graph.aml_workflow import (
    create_aml_case,
    create_mule_investigation,
    generate_simulated_aml_report,
    transition_aml_case,
)
from app.graph.analytics import (
    compute_account_graph_risk_score,
    ensure_default_graph_rules_and_policy,
    get_bounded_entity_neighborhood,
    run_graph_analytics_job,
    search_bounded_paths,
)
from app.graph.ingestion import (
    create_point_in_time_snapshot,
    sync_graph_from_banking_and_siem,
    verify_graph_reconciliation,
)
from app.graph.neo4j_adapter import Neo4jCommunityAdapter
from app.graph.network_ml import evaluate_graph_ml_experiment
from app.models.banking import BankAccount, Transaction
from app.models.graph import (
    AmlCase,
    AmlCaseEvidence,
    AmlCaseHistory,
    AmlCaseNote,
    EntityResolutionRecord,
    GraphAnalyticsJob,
    GraphCommunity,
    GraphCommunityMember,
    GraphDetectionEvidence,
    GraphDetectionResult,
    GraphEntity,
    GraphPerformanceMetric,
    GraphRelationship,
    GraphRiskPolicy,
    GraphRiskPolicyVersion,
    GraphRiskScore,
    GraphSyncCheckpoint,
    MuleInvestigation,
    SimulatedAmlReport,
)

router = APIRouter(tags=["Mule Graph Intelligence & AML"])


class SyncGraphRequest(StrictSchema):
    full_rebuild: bool = False
    cutoff_timestamp: datetime | None = None


class RunAnalyticsRequest(StrictSchema):
    window_hours: int = Field(default=720, ge=1, le=8760)
    cutoff_timestamp: datetime | None = None
    simulate_failure: bool = False


class PathSearchRequest(StrictSchema):
    source_entity_id: str
    target_entity_id: str
    max_depth: int = Field(default=4, ge=1, le=5)
    max_paths: int = Field(default=10, ge=1, le=20)


class GraphPolicyPatchRequest(StrictSchema):
    weights: dict[str, float] | None = None
    thresholds: dict[str, int] | None = None
    shadow_mode: bool | None = None
    approved_for_decisioning: bool | None = None
    change_reason: str = Field(default="Authorized graph policy update", max_length=255)


class AccountRiskOverrideRequest(StrictSchema):
    override_score: float = Field(ge=0.0, le=100.0)
    reason: str = Field(min_length=5, max_length=255)


class ReviewEntityLinkRequest(StrictSchema):
    decision: Literal["CONFIRMED", "REJECTED_LEGITIMATE"]
    notes: str = Field(default="", max_length=500)


class CreateMuleInvestigationRequest(StrictSchema):
    title: str = Field(min_length=4, max_length=160)
    primary_account_id: str | None = None
    summary: str = Field(default="", max_length=2000)
    entity_ids: list[str] = Field(default_factory=list, max_length=50)


class AddNoteRequest(StrictSchema):
    note: str = Field(min_length=3, max_length=2000)


class CreateAmlCaseRequest(StrictSchema):
    title: str = Field(min_length=4, max_length=180)
    primary_account_id: str | None = None
    priority: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    risk_score: float = Field(default=75.0, ge=0.0, le=100.0)
    findings_summary: str = Field(min_length=5, max_length=3000)
    alternative_explanations: str = Field(default="Pending verification.", max_length=2000)


class AmlActionRequest(StrictSchema):
    reason: str = Field(min_length=3, max_length=255)
    assignee_user_id: str | None = None


class GraphMlEvalRequest(StrictSchema):
    profile: Literal["micro", "small"] = "small"
    seed: int = Field(default=20261226, ge=1, le=2_147_483_647)


class SnapshotRequest(StrictSchema):
    cutoff_timestamp: datetime | None = None


def _req_meta(request: Request) -> tuple[str, str]:
    return (
        request.client.host if request.client else "127.0.0.1",
        getattr(request.state, "correlation_id", "unknown"),
    )


@router.get("/graph/overview")
@router.get("/mule/overview")
def graph_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ensure_default_graph_rules_and_policy(db)
    total_entities = db.execute(select(func.count(GraphEntity.id))).scalar_one()
    total_rels = db.execute(select(func.count(GraphRelationship.id))).scalar_one()
    total_accts = db.execute(
        select(func.count(GraphEntity.id)).where(GraphEntity.entity_type == "ACCOUNT")
    ).scalar_one()
    high_risk_accts = db.execute(
        select(func.count(GraphRiskScore.id)).where(
            GraphRiskScore.risk_level.in_(["HIGH", "CRITICAL"])
        )
    ).scalar_one()
    susp_comms = db.execute(
        select(func.count(GraphCommunity.id)).where(GraphCommunity.is_suspicious.is_(True))
    ).scalar_one()
    shared_dev = db.execute(
        select(func.count(GraphDetectionResult.id)).where(
            GraphDetectionResult.category == "SHARED_DEVICE_CLUSTER"
        )
    ).scalar_one()
    open_aml = db.execute(
        select(func.count(AmlCase.id)).where(AmlCase.status.notin_(["CLOSED", "APPROVED"]))
    ).scalar_one()
    pending_inv = db.execute(
        select(func.count(MuleInvestigation.id)).where(MuleInvestigation.status != "CLOSED")
    ).scalar_one()
    latest_job = (
        db.execute(select(GraphAnalyticsJob).order_by(GraphAnalyticsJob.created_at.desc()).limit(1))
        .scalars()
        .first()
    )
    cp = (
        db.execute(
            select(GraphSyncCheckpoint).order_by(GraphSyncCheckpoint.updated_at.desc()).limit(1)
        )
        .scalars()
        .first()
    )
    neo = Neo4jCommunityAdapter().check_health()

    return {
        "total_entities": total_entities,
        "total_relationships": total_rels,
        "analysed_accounts": total_accts,
        "accounts_requiring_investigation": high_risk_accts,
        "suspicious_communities": susp_comms,
        "shared_device_clusters": shared_dev,
        "open_aml_cases": open_aml,
        "pending_investigations": pending_inv,
        "graph_sync_lag_seconds": cp.freshness_lag_seconds if cp else None,
        "last_analytics_ms": latest_job.duration_ms if latest_job else None,
        "last_job_status": latest_job.status if latest_job else "NOT_RUN_YET",
        "neo4j_status": neo["status"],
        "neo4j_mode": neo["mode"],
    }


@router.get("/graph/health")
@router.get("/graph/neo4j/health")
def graph_health(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    neo = Neo4jCommunityAdapter().check_health()
    checkpoints = db.execute(select(GraphSyncCheckpoint)).scalars().all()
    return {
        "networkx_engine": "HEALTHY",
        "neo4j": neo,
        "checkpoints": [
            {
                "source_name": c.source_name,
                "records_processed": c.records_processed,
                "status": c.status,
                "freshness_lag_seconds": c.freshness_lag_seconds,
                "last_synced_at": c.last_synced_at.isoformat() if c.last_synced_at else None,
            }
            for c in checkpoints
        ],
    }


@router.post("/graph/neo4j/sync")
def sync_to_neo4j(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return Neo4jCommunityAdapter().sync_batch_from_db(db)


@router.post("/graph/sync")
def sync_graph_endpoint(
    payload: SyncGraphRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return sync_graph_from_banking_and_siem(
        db,
        full_rebuild=payload.full_rebuild,
        cutoff_ts=payload.cutoff_timestamp,
        actor_user_id=principal.user.id,
    )


@router.get("/graph/sync/status")
@router.get("/graph/reconcile")
def graph_sync_reconcile(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rec = verify_graph_reconciliation(db)
    cps = db.execute(select(GraphSyncCheckpoint)).scalars().all()
    return {
        "reconciliation": rec,
        "checkpoints": [
            {
                "source_name": c.source_name,
                "records_processed": c.records_processed,
                "freshness_lag_seconds": c.freshness_lag_seconds,
                "status": c.status,
            }
            for c in cps
        ],
    }


@router.post("/graph/snapshots", status_code=status.HTTP_201_CREATED)
def create_snapshot(
    payload: SnapshotRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    snap = create_point_in_time_snapshot(
        db,
        cutoff_ts=payload.cutoff_timestamp or utc_now(),
        actor_user_id=principal.user.id,
    )
    return {
        "id": snap.id,
        "snapshot_tag": snap.snapshot_tag,
        "cutoff_timestamp": snap.cutoff_timestamp.isoformat(),
        "node_count": snap.node_count,
        "edge_count": snap.edge_count,
        "graph_hash_sha256": snap.graph_hash_sha256,
    }


@router.get("/graph/entities")
def list_graph_entities(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    entity_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    q = select(GraphEntity)
    cq = select(func.count(GraphEntity.id))
    if entity_type:
        q = q.where(GraphEntity.entity_type == entity_type)
        cq = cq.where(GraphEntity.entity_type == entity_type)
    if search and search.strip():
        like = f"%{search.strip()}%"
        q = q.where(GraphEntity.label.ilike(like) | GraphEntity.external_id.ilike(like))
        cq = cq.where(GraphEntity.label.ilike(like) | GraphEntity.external_id.ilike(like))
    total = db.execute(cq).scalar_one()
    rows = (
        db.execute(
            q.order_by(GraphEntity.risk_score.desc(), GraphEntity.last_seen_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": e.id,
                "entity_key": e.entity_key,
                "entity_type": e.entity_type,
                "external_id": e.external_id,
                "label": e.label,
                "risk_score": e.risk_score,
                "properties": json.loads(e.properties_json),
                "first_seen_at": e.first_seen_at.isoformat(),
                "last_seen_at": e.last_seen_at.isoformat(),
            }
            for e in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/graph/entities/{entity_id}")
def get_graph_entity(
    entity_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    e = db.get(GraphEntity, entity_id)
    if e is None:
        raise HTTPException(status_code=404, detail="Graph entity not found.")
    return {
        "id": e.id,
        "entity_key": e.entity_key,
        "entity_type": e.entity_type,
        "external_id": e.external_id,
        "label": e.label,
        "risk_score": e.risk_score,
        "properties": json.loads(e.properties_json),
        "first_seen_at": e.first_seen_at.isoformat(),
        "last_seen_at": e.last_seen_at.isoformat(),
    }


@router.get("/graph/entities/{entity_id}/neighbors")
def get_entity_neighbors(
    entity_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    depth: int = Query(default=1, ge=1, le=3),
    max_nodes: int = Query(default=60, ge=5, le=150),
    rel_type: str | None = Query(default=None),
) -> dict:
    try:
        return get_bounded_entity_neighborhood(
            db,
            entity_id=entity_id,
            depth=depth,
            max_nodes=max_nodes,
            rel_type_filter=rel_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/graph/relationships")
def list_graph_relationships(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    rel_type: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    q = select(GraphRelationship)
    cq = select(func.count(GraphRelationship.id))
    if rel_type:
        q = q.where(GraphRelationship.rel_type == rel_type)
        cq = cq.where(GraphRelationship.rel_type == rel_type)
    total = db.execute(cq).scalar_one()
    rows = (
        db.execute(
            q.order_by(
                GraphRelationship.total_amount_paise.desc(), GraphRelationship.last_seen_at.desc()
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "rel_type": r.rel_type,
                "source_entity_id": r.source_entity_id,
                "target_entity_id": r.target_entity_id,
                "txn_count": r.txn_count,
                "total_amount_paise": r.total_amount_paise,
                "currency": r.currency,
                "confidence": r.confidence,
                "is_inferred": r.is_inferred,
                "last_seen_at": r.last_seen_at.isoformat(),
            }
            for r in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/graph/accounts/{account_id}")
@router.get("/mule/accounts/{account_id}")
def get_account_graph_view(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    depth: int = Query(default=2, ge=1, le=3),
) -> dict:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    ent = db.execute(
        select(GraphEntity).where(GraphEntity.entity_key == f"ACCOUNT:{acct.id}")
    ).scalar_one_or_none()
    if ent is None:
        return {"account_id": acct.id, "graph_available": False, "nodes": [], "edges": []}

    sub = get_bounded_entity_neighborhood(db, entity_id=ent.id, depth=depth, max_nodes=80)
    return {"account_id": acct.id, "graph_available": True, **sub}


@router.get("/graph/accounts/{account_id}/risk")
def get_account_graph_risk(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    recompute: bool = Query(default=False),
) -> dict:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    latest = (
        db.execute(
            select(GraphRiskScore)
            .where(GraphRiskScore.bank_account_id == acct.id)
            .order_by(GraphRiskScore.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if latest is None or recompute:
        latest = compute_account_graph_risk_score(
            db, account_id=acct.id, actor_user_id=principal.user.id
        )

    return {
        "id": latest.id,
        "account_id": acct.id,
        "account_number": acct.account_number,
        "graph_risk_score": latest.graph_risk_score,
        "risk_level": latest.risk_level,
        "confidence": latest.confidence,
        "triggered_categories": json.loads(latest.triggered_categories_json),
        "component_breakdown": json.loads(latest.component_breakdown_json),
        "explanation": json.loads(latest.explanation_json),
        "legitimate_alternatives": json.loads(latest.legit_alternatives_json),
        "missing_evidence": json.loads(latest.missing_evidence_json),
        "created_at": latest.created_at.isoformat(),
    }


@router.post("/graph/accounts/{account_id}/risk/override")
def override_account_graph_risk(
    account_id: str,
    payload: AccountRiskOverrideRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rs = compute_account_graph_risk_score(
        db,
        account_id=account_id,
        actor_user_id=principal.user.id,
        override_score=payload.override_score,
        override_reason=payload.reason,
    )
    return {
        "id": rs.id,
        "graph_risk_score": rs.graph_risk_score,
        "risk_level": rs.risk_level,
        "override_reason": rs.override_reason,
    }


@router.get("/graph/accounts/{account_id}/timeline")
def get_account_timeline(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    txns = (
        db.execute(
            select(Transaction)
            .where(
                (Transaction.source_account_id == acct.id)
                | (Transaction.destination_account_id == acct.id)
            )
            .order_by(Transaction.created_at.desc())
            .limit(40)
        )
        .scalars()
        .all()
    )
    return [
        {
            "timestamp": (t.executed_at or t.created_at).isoformat(),
            "txn_id": t.id,
            "txn_reference": t.txn_reference,
            "direction": "OUTBOUND" if t.source_account_id == acct.id else "INBOUND",
            "counterparty_account_id": (
                t.destination_account_id if t.source_account_id == acct.id else t.source_account_id
            ),
            "channel": t.channel,
            "amount_paise": t.amount_paise,
            "currency": t.currency,
            "status": t.status,
        }
        for t in txns
    ]


@router.post("/graph/paths/search")
def search_paths(
    payload: PathSearchRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    try:
        return search_bounded_paths(
            db,
            source_entity_id=payload.source_entity_id,
            target_entity_id=payload.target_entity_id,
            max_depth=payload.max_depth,
            max_paths=payload.max_paths,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/graph/analytics/run")
def run_analytics(
    payload: RunAnalyticsRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    if payload.simulate_failure:
        settings = get_settings()
        if not settings.simulation_mode or settings.app_env.lower() == "production":
            raise HTTPException(
                status_code=403,
                detail="Graph failure simulation permitted only in laboratory mode.",
            )
        if "graph:admin" not in principal.permissions:
            raise HTTPException(
                status_code=403,
                detail="graph:admin permission required to simulate graph engine failure.",
            )
    return run_graph_analytics_job(
        db,
        window_hours=payload.window_hours,
        cutoff_ts=payload.cutoff_timestamp,
        actor_user_id=principal.user.id,
        simulate_failure=payload.simulate_failure,
    )


@router.get("/graph/analytics/jobs")
def list_analytics_jobs(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    jobs = (
        db.execute(
            select(GraphAnalyticsJob).order_by(GraphAnalyticsJob.created_at.desc()).limit(25)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": j.id,
            "job_code": j.job_code,
            "status": j.status,
            "node_count": j.node_count,
            "edge_count": j.edge_count,
            "communities_found": j.communities_found,
            "detections_found": j.detections_found,
            "duration_ms": j.duration_ms,
            "peak_memory_mb": j.peak_memory_mb,
            "error_message": j.error_message,
            "created_at": j.created_at.isoformat(),
        }
        for j in jobs
    ]


@router.get("/graph/detections")
def list_graph_detections(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
) -> list[dict]:
    q = select(GraphDetectionResult)
    if severity:
        q = q.where(GraphDetectionResult.severity == severity)
    rows = (
        db.execute(q.order_by(GraphDetectionResult.detected_at.desc()).limit(100)).scalars().all()
    )
    return [
        {
            "id": d.id,
            "rule_code": d.rule_code,
            "category": d.category,
            "primary_account_id": d.primary_account_id,
            "severity": d.severity,
            "confidence": d.confidence,
            "affected_accounts": json.loads(d.affected_accounts_json),
            "risk_indicators": json.loads(d.risk_indicators_json),
            "legitimate_alternatives": d.legitimate_alternatives,
            "recommendations": json.loads(d.recommendations_json),
            "detected_at": d.detected_at.isoformat(),
        }
        for d in rows
    ]


@router.get("/graph/detections/{detection_id}")
def get_detection_detail(
    detection_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    d = db.get(GraphDetectionResult, detection_id)
    if d is None:
        raise HTTPException(status_code=404, detail="Graph detection not found.")
    evs = (
        db.execute(
            select(GraphDetectionEvidence).where(GraphDetectionEvidence.detection_result_id == d.id)
        )
        .scalars()
        .all()
    )
    return {
        "id": d.id,
        "rule_code": d.rule_code,
        "category": d.category,
        "severity": d.severity,
        "confidence": d.confidence,
        "affected_accounts": json.loads(d.affected_accounts_json),
        "risk_indicators": json.loads(d.risk_indicators_json),
        "legitimate_alternatives": d.legitimate_alternatives,
        "recommendations": json.loads(d.recommendations_json),
        "evidence": [
            {
                "evidence_type": ev.evidence_type,
                "reference_id": ev.reference_id,
                "summary": ev.summary,
                "details": json.loads(ev.details_json),
            }
            for ev in evs
        ],
    }


@router.get("/graph/communities")
@router.get("/mule/networks")
def list_communities(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(GraphCommunity).order_by(GraphCommunity.created_at.desc()).limit(50))
        .scalars()
        .all()
    )
    return [
        {
            "id": c.id,
            "community_code": c.community_code,
            "algorithm": c.algorithm,
            "member_count": c.member_count,
            "density": c.density,
            "total_volume_paise": c.total_volume_paise,
            "is_suspicious": c.is_suspicious,
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@router.get("/graph/communities/{community_id}")
@router.get("/mule/networks/{community_id}")
def get_community_detail(
    community_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    c = db.get(GraphCommunity, community_id)
    if c is None:
        raise HTTPException(status_code=404, detail="Graph community not found.")
    members = db.execute(
        select(GraphCommunityMember, GraphEntity)
        .join(GraphEntity, GraphEntity.id == GraphCommunityMember.entity_id)
        .where(GraphCommunityMember.community_id == c.id)
        .order_by(GraphCommunityMember.pagerank.desc())
        .limit(100)
    ).all()
    return {
        "id": c.id,
        "community_code": c.community_code,
        "algorithm": c.algorithm,
        "member_count": c.member_count,
        "density": c.density,
        "total_volume_paise": c.total_volume_paise,
        "is_suspicious": c.is_suspicious,
        "members": [
            {
                "entity_id": e.id,
                "account_id": m.account_id,
                "label": e.label,
                "pagerank": m.pagerank,
                "betweenness": m.betweenness,
                "in_degree": m.in_degree,
                "out_degree": m.out_degree,
                "weighted_degree_paise": m.weighted_degree_paise,
            }
            for m, e in members
        ],
    }


@router.get("/graph/metrics")
def get_graph_performance_metrics(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(GraphPerformanceMetric)
            .order_by(GraphPerformanceMetric.recorded_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    return [
        {
            "metric_name": m.metric_name,
            "dataset_profile": m.dataset_profile,
            "node_count": m.node_count,
            "edge_count": m.edge_count,
            "latency_ms": m.latency_ms,
            "memory_mb": m.memory_mb,
            "details": json.loads(m.details_json),
            "recorded_at": m.recorded_at.isoformat(),
        }
        for m in rows
    ]


@router.get("/graph/risk-policies")
def list_graph_policies(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ensure_default_graph_rules_and_policy(db)
    policies = db.execute(select(GraphRiskPolicy)).scalars().all()
    out = []
    for p in policies:
        pv = db.execute(
            select(GraphRiskPolicyVersion).where(
                GraphRiskPolicyVersion.policy_id == p.id,
                GraphRiskPolicyVersion.version == p.current_version,
            )
        ).scalar_one_or_none()
        out.append(
            {
                "id": p.id,
                "policy_code": p.policy_code,
                "name": p.name,
                "current_version": p.current_version,
                "shadow_mode": p.shadow_mode,
                "approved_for_decisioning": p.approved_for_decisioning,
                "weights": json.loads(pv.weights_json) if pv else {},
                "thresholds": json.loads(pv.thresholds_json) if pv else {},
            }
        )
    return out


@router.patch("/graph/risk-policies/{policy_id}")
def update_graph_policy(
    policy_id: str,
    payload: GraphPolicyPatchRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pol = db.get(GraphRiskPolicy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail="Graph risk policy not found.")
    curr = db.execute(
        select(GraphRiskPolicyVersion).where(
            GraphRiskPolicyVersion.policy_id == pol.id,
            GraphRiskPolicyVersion.version == pol.current_version,
        )
    ).scalar_one()
    weights = payload.weights or json.loads(curr.weights_json)
    thresholds = payload.thresholds or json.loads(curr.thresholds_json)
    if abs(sum(weights.values()) - 1.0) > 0.05:
        raise HTTPException(status_code=422, detail="Graph policy weights must sum roughly to 1.0.")

    if payload.shadow_mode is not None:
        pol.shadow_mode = payload.shadow_mode
    if payload.approved_for_decisioning is not None:
        pol.approved_for_decisioning = payload.approved_for_decisioning
    pol.current_version += 1
    db.add(
        GraphRiskPolicyVersion(
            policy_id=pol.id,
            version=pol.current_version,
            weights_json=json.dumps(weights),
            thresholds_json=json.dumps(thresholds),
            changed_by_user_id=principal.user.id,
            change_reason=payload.change_reason,
        )
    )
    ip_addr, corr_id = _req_meta(request)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="GRAPH_RISK_POLICY_UPDATED",
        resource_type="graph_risk_policy",
        resource_id=pol.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={
            "version": pol.current_version,
            "shadow_mode": pol.shadow_mode,
            "approved_for_decisioning": pol.approved_for_decisioning,
        },
    )
    db.commit()
    return {
        "id": pol.id,
        "current_version": pol.current_version,
        "shadow_mode": pol.shadow_mode,
        "approved_for_decisioning": pol.approved_for_decisioning,
    }


@router.get("/graph/entity-resolution")
def list_entity_resolution(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(EntityResolutionRecord)
            .order_by(EntityResolutionRecord.confidence.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "link_code": r.link_code,
            "entity_a_id": r.entity_a_id,
            "entity_b_id": r.entity_b_id,
            "link_reason": r.link_reason,
            "shared_attribute_type": r.shared_attribute_type,
            "shared_attribute_ref": r.shared_attribute_ref,
            "confidence": r.confidence,
            "status": r.status,
            "legitimate_context": r.legitimate_context,
        }
        for r in rows
    ]


@router.post("/graph/entity-resolution/{link_id}/review")
def review_entity_resolution(
    link_id: str,
    payload: ReviewEntityLinkRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rec = db.get(EntityResolutionRecord, link_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Entity resolution record not found.")
    rec.status = payload.decision
    rec.reviewed_by_user_id = principal.user.id
    rec.reviewed_at = utc_now()
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ENTITY_RESOLUTION_REVIEWED",
        resource_type="entity_resolution",
        resource_id=rec.id,
        outcome="SUCCESS",
        details={"decision": payload.decision, "notes": payload.notes},
    )
    db.commit()
    return {"id": rec.id, "status": rec.status}


@router.post("/graph/export")
def export_bounded_graph(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:export"))],
    db: Annotated[Session, Depends(get_db)],
    entity_id: str = Query(...),
) -> dict:
    try:
        sub = get_bounded_entity_neighborhood(db, entity_id=entity_id, depth=2, max_nodes=80)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="GRAPH_SNAPSHOT_EXPORTED",
        resource_type="graph_entity",
        resource_id=entity_id,
        outcome="SUCCESS",
        details={"nodes_exported": len(sub["nodes"]), "edges_exported": len(sub["edges"])},
    )
    db.commit()
    return {"disclaimer": "SIMULATION ONLY — PROTECTED SYNTHETIC GRAPH EXPORT", **sub}


@router.post("/graph/ml/evaluate")
def run_graph_ml_eval(
    payload: GraphMlEvalRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:write"))],
) -> dict:
    return evaluate_graph_ml_experiment(profile=payload.profile, seed=payload.seed)


@router.get("/mule/accounts")
def list_suspected_mule_accounts(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("graph:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = db.execute(
        select(GraphRiskScore, BankAccount)
        .join(BankAccount, BankAccount.id == GraphRiskScore.bank_account_id)
        .order_by(GraphRiskScore.graph_risk_score.desc())
        .limit(50)
    ).all()
    return [
        {
            "account_id": acct.id,
            "account_number": acct.account_number,
            "account_type": acct.account_type,
            "graph_risk_score": rs.graph_risk_score,
            "risk_level": rs.risk_level,
            "confidence": rs.confidence,
            "triggered_categories": json.loads(rs.triggered_categories_json),
            "created_at": rs.created_at.isoformat(),
        }
        for rs, acct in rows
    ]


@router.get("/mule/investigations")
def list_mule_investigations(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(
            select(MuleInvestigation).order_by(MuleInvestigation.created_at.desc()).limit(30)
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": inv.id,
            "investigation_code": inv.investigation_code,
            "title": inv.title,
            "primary_account_id": inv.primary_account_id,
            "status": inv.status,
            "priority": inv.priority,
            "notes": json.loads(inv.notes_json),
            "created_at": inv.created_at.isoformat(),
        }
        for inv in rows
    ]


@router.post("/mule/investigations", status_code=status.HTTP_201_CREATED)
def create_mule_inv_endpoint(
    payload: CreateMuleInvestigationRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ip_addr, _ = _req_meta(request)
    inv = create_mule_investigation(
        db,
        title=payload.title,
        primary_account_id=payload.primary_account_id,
        summary=payload.summary,
        entity_ids=payload.entity_ids,
        principal=principal,
        ip_address=ip_addr,
    )
    return {"id": inv.id, "investigation_code": inv.investigation_code, "status": inv.status}


@router.post("/mule/investigations/{inv_id}/notes")
def add_mule_inv_note(
    inv_id: str,
    payload: AddNoteRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    inv = db.get(MuleInvestigation, inv_id)
    if inv is None:
        raise HTTPException(status_code=404, detail="Mule investigation not found.")
    notes = json.loads(inv.notes_json)
    notes.append(
        {"author": principal.user.email, "note": payload.note, "at": utc_now().isoformat()}
    )
    inv.notes_json = json.dumps(notes)
    db.commit()
    return {"id": inv.id, "notes_count": len(notes)}


@router.get("/aml/cases")
def list_aml_cases(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = db.execute(select(AmlCase).order_by(AmlCase.created_at.desc()).limit(50)).scalars().all()
    return [
        {
            "id": c.id,
            "case_code": c.case_code,
            "title": c.title,
            "primary_account_id": c.primary_account_id,
            "status": c.status,
            "priority": c.priority,
            "risk_score": c.risk_score,
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@router.post("/aml/cases", status_code=status.HTTP_201_CREATED)
def create_aml_case_endpoint(
    payload: CreateAmlCaseRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ip_addr, _ = _req_meta(request)
    c = create_aml_case(
        db,
        title=payload.title,
        primary_account_id=payload.primary_account_id,
        priority=payload.priority,
        risk_score=payload.risk_score,
        findings_summary=payload.findings_summary,
        alternative_explanations=payload.alternative_explanations,
        principal=principal,
        ip_address=ip_addr,
    )
    return {"id": c.id, "case_code": c.case_code, "status": c.status}


@router.get("/aml/cases/{case_id}")
def get_aml_case_detail(
    case_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    c = db.get(AmlCase, case_id)
    if c is None:
        raise HTTPException(status_code=404, detail="AML case not found.")
    notes = db.execute(select(AmlCaseNote).where(AmlCaseNote.case_id == c.id)).scalars().all()
    evs = db.execute(select(AmlCaseEvidence).where(AmlCaseEvidence.case_id == c.id)).scalars().all()
    hist = db.execute(select(AmlCaseHistory).where(AmlCaseHistory.case_id == c.id)).scalars().all()
    reps = (
        db.execute(select(SimulatedAmlReport).where(SimulatedAmlReport.case_id == c.id))
        .scalars()
        .all()
    )
    return {
        "case": {
            "id": c.id,
            "case_code": c.case_code,
            "title": c.title,
            "status": c.status,
            "priority": c.priority,
            "risk_score": c.risk_score,
            "findings_summary": c.findings_summary,
            "alternative_explanations": c.alternative_explanations,
            "primary_account_id": c.primary_account_id,
            "created_at": c.created_at.isoformat(),
        },
        "notes": [
            {"id": n.id, "author": n.author_email, "note": n.note, "at": n.created_at.isoformat()}
            for n in notes
        ],
        "evidence": [
            {
                "id": e.id,
                "type": e.evidence_type,
                "ref": e.reference_id,
                "sha256": e.sha256_hash,
                "summary": e.summary,
            }
            for e in evs
        ],
        "history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "reason": h.reason,
                "at": h.created_at.isoformat(),
            }
            for h in hist
        ],
        "reports": [
            {
                "id": r.id,
                "report_code": r.report_code,
                "disclaimer": r.disclaimer,
                "sha256": r.report_sha256,
            }
            for r in reps
        ],
    }


@router.post("/aml/cases/{case_id}/notes")
def add_aml_note(
    case_id: str,
    payload: AddNoteRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    c = db.get(AmlCase, case_id)
    if c is None:
        raise HTTPException(status_code=404, detail="AML case not found.")
    note = AmlCaseNote(
        case_id=c.id,
        author_user_id=principal.user.id,
        author_email=principal.user.email,
        note=payload.note,
    )
    db.add(note)
    db.commit()
    return {"id": note.id, "case_id": c.id}


@router.post("/aml/cases/{case_id}/reports", status_code=status.HTTP_201_CREATED)
def generate_aml_report_endpoint(
    case_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    c = db.get(AmlCase, case_id)
    if c is None:
        raise HTTPException(status_code=404, detail="AML case not found.")
    ip_addr, _ = _req_meta(request)
    rep = generate_simulated_aml_report(db, case=c, principal=principal, ip_address=ip_addr)
    return {
        "id": rep.id,
        "report_code": rep.report_code,
        "disclaimer": rep.disclaimer,
        "report_sha256": rep.report_sha256,
        "report": json.loads(rep.report_json),
    }


@router.post("/aml/cases/{case_id}/{action}")
def transition_aml_endpoint(
    case_id: str,
    action: Literal["assign", "escalate", "submit-review", "approve", "close", "reopen"],
    payload: AmlActionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:write"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    c = db.get(AmlCase, case_id)
    if c is None:
        raise HTTPException(status_code=404, detail="AML case not found.")
    ip_addr, _ = _req_meta(request)
    act_norm = "submit_review" if action == "submit-review" else action
    try:
        updated = transition_aml_case(
            db,
            case=c,
            action=act_norm,
            reason=payload.reason,
            principal=principal,
            assignee_user_id=payload.assignee_user_id,
            ip_address=ip_addr,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"id": updated.id, "case_code": updated.case_code, "status": updated.status}


@router.get("/aml/reports/{report_id}")
def get_aml_report(
    report_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("aml:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rep = db.get(SimulatedAmlReport, report_id)
    if rep is None:
        raise HTTPException(status_code=404, detail="Simulated AML report not found.")
    return {
        "id": rep.id,
        "report_code": rep.report_code,
        "disclaimer": rep.disclaimer,
        "report_sha256": rep.report_sha256,
        "report": json.loads(rep.report_json),
    }
