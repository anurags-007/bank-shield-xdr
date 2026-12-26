"""Phase 5 NetworkX Graph Analytics, 15 Mule Detection Rules & Explainable Graph Risk Scoring."""

import hashlib
import json
import math
import time
import tracemalloc
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.security import utc_now
from app.models.fraud import RiskScore
from app.models.graph import (
    EntityResolutionRecord,
    GraphAnalyticsJob,
    GraphCommunity,
    GraphCommunityMember,
    GraphDetectionEvidence,
    GraphDetectionResult,
    GraphDetectionRule,
    GraphDetectionRuleVersion,
    GraphEntity,
    GraphFeatureSnapshot,
    GraphPerformanceMetric,
    GraphRelationship,
    GraphRiskPolicy,
    GraphRiskPolicyVersion,
    GraphRiskScore,
)

GRAPH_FEATURE_SCHEMA_VERSION = "1.0.0"

# 15 explainable mule & financial network detection categories
DEFAULT_MULE_RULES: list[dict[str, Any]] = [
    {
        "rule_code": "MULE-001",
        "category": "ABNORMAL_FAN_IN",
        "name": "Abnormal Fan-In Transfer Activity",
        "severity": "HIGH",
        "description": "Account receives funds from unusually many distinct sender accounts.",
        "thresholds": {"min_distinct_senders": 5},
        "legit_alternatives": (
            "Legitimate merchant settlement accounts, e-commerce aggregators, or charity pools."
        ),
    },
    {
        "rule_code": "MULE-002",
        "category": "ABNORMAL_FAN_OUT",
        "name": "Abnormal Fan-Out Transfer Activity",
        "severity": "HIGH",
        "description": "Account disperses funds rapidly across unusually many recipient accounts.",
        "thresholds": {"min_distinct_recipients": 5},
        "legit_alternatives": "Corporate payroll disbursement, vendor payouts, or dividend runs.",
    },
    {
        "rule_code": "MULE-003",
        "category": "RAPID_PASS_THROUGH",
        "name": "Rapid Incoming & Outgoing Fund-Flow Anomaly",
        "severity": "CRITICAL",
        "description": (
            "Account receives substantial funds and transfers out >= 75% across multiple hops."
        ),
        "thresholds": {"min_inflow_paise": 500_000, "min_pass_through_ratio": 0.75},
        "legit_alternatives": (
            "Active treasury clearing, escrow settlement, or legitimate brokerage float."
        ),
    },
    {
        "rule_code": "MULE-004",
        "category": "CIRCULAR_FUND_FLOW",
        "name": "Circular Fund-Flow Relationship (Bounded Cycle)",
        "severity": "CRITICAL",
        "description": (
            "Directed funds return back to an originating account through 2-5 intermediate hops."
        ),
        "thresholds": {"max_cycle_hops": 5},
        "legit_alternatives": (
            "Erroneous transfer reversals or inter-subsidiary working capital balancing."
        ),
    },
    {
        "rule_code": "MULE-005",
        "category": "MULTI_HOP_LAYERING",
        "name": "Suspicious Multi-Hop Layering Chain",
        "severity": "HIGH",
        "description": (
            "Bounded multi-hop transfer chain spanning >= 3 distinct accounts within window."
        ),
        "thresholds": {"min_hops": 3},
        "legit_alternatives": "Multi-tier wholesale supply chain or marketplace escrow payouts.",
    },
    {
        "rule_code": "MULE-006",
        "category": "SHARED_DEVICE_CLUSTER",
        "name": "Unusual Shared-Device Customer Cluster",
        "severity": "HIGH",
        "description": (
            "Multiple distinct customer entities linked to the same physical device fingerprint."
        ),
        "thresholds": {"min_customers_per_device": 3},
        "legit_alternatives": "Shared household tablet/PC or banking kiosk device.",
    },
    {
        "rule_code": "MULE-007",
        "category": "SHARED_IDENTIFIER_CLUSTER",
        "name": "Unusual Shared-Identifier Cluster",
        "severity": "MEDIUM",
        "description": (
            "Distinct customers linked via shared protected synthetic contact/address reference."
        ),
        "thresholds": {"min_customers": 2},
        "legit_alternatives": "Joint family households or corporate affiliate registered offices.",
    },
    {
        "rule_code": "MULE-008",
        "category": "ABNORMAL_BENEFICIARY_CONCENTRATION",
        "name": "Abnormal Beneficiary Concentration",
        "severity": "HIGH",
        "description": (
            "Multiple distinct customers register the exact same destination beneficiary."
        ),
        "thresholds": {"min_senders": 3},
        "legit_alternatives": "Shared landlord, tuition institute, or legitimate utility vendor.",
    },
    {
        "rule_code": "MULE-009",
        "category": "DORMANT_NETWORK_ACTIVATION",
        "name": "Dormant-Account Network Activation",
        "severity": "HIGH",
        "description": (
            "Aged account with long low activity engages abruptly in multi-counterparty transfers."
        ),
        "thresholds": {"min_age_days": 90, "min_recent_counterparties": 3},
        "legit_alternatives": (
            "Customer returning from extended travel or reactivating matured savings."
        ),
    },
    {
        "rule_code": "MULE-010",
        "category": "NEW_ACCOUNT_CLUSTER",
        "name": "Newly Created Account Suspicious Cluster",
        "severity": "HIGH",
        "description": (
            "Recently opened accounts (< 45 days) exchanging high volume within one community."
        ),
        "thresholds": {"max_age_days": 45, "min_txns": 3},
        "legit_alternatives": (
            "Coordinated onboarding campaign for employees or university cohorts."
        ),
    },
    {
        "rule_code": "MULE-011",
        "category": "FINANCIAL_INTERMEDIARY_ANOMALY",
        "name": "Unusual Financial Intermediary Bridge (Betweenness)",
        "severity": "MEDIUM",
        "description": (
            "Account exhibits elevated betweenness centrality bridging otherwise separate groups."
        ),
        "thresholds": {"min_betweenness": 0.08, "min_degree": 4},
        "legit_alternatives": (
            "Regional clearing hub, high-traffic merchant, or aggregator account."
        ),
    },
    {
        "rule_code": "MULE-012",
        "category": "SUSPICIOUS_COMMUNITY",
        "name": "Suspicious Dense Account Community",
        "severity": "HIGH",
        "description": (
            "Louvain community exhibits dense internal transfers alongside high-risk signals."
        ),
        "thresholds": {"min_members": 3, "min_density": 0.4},
        "legit_alternatives": "Tight-knit family/friend UPI split-bill group or micro-cooperative.",
    },
    {
        "rule_code": "MULE-013",
        "category": "ATO_FINANCIAL_NETWORK",
        "name": "Account Takeover Signals Connected to Network",
        "severity": "CRITICAL",
        "description": (
            "Account linked to SIEM authentication/ATO alert also transferring externally."
        ),
        "thresholds": {"min_alerts": 1},
        "legit_alternatives": (
            "Legitimate customer travel triggering geo/device login alert before real payment."
        ),
    },
    {
        "rule_code": "MULE-014",
        "category": "SUSPICIOUS_EMPLOYEE_NETWORK",
        "name": "Suspicious Employee-Account Relationship",
        "severity": "HIGH",
        "description": (
            "Multiple transactions across a community created or handled by one internal employee."
        ),
        "thresholds": {"min_txns_handled": 4},
        "legit_alternatives": (
            "Authorized corporate relationship manager processing routine branch batch."
        ),
    },
    {
        "rule_code": "MULE-015",
        "category": "MULTI_ALERT_CONNECTED_ACCOUNT",
        "name": "Multi-Alert Connected Network Account",
        "severity": "HIGH",
        "description": (
            "Account directly connected in the graph to >= 2 independent security alerts."
        ),
        "thresholds": {"min_alerts": 2},
        "legit_alternatives": (
            "False-positive alert burst during legitimate testing or batch maintenance."
        ),
    },
]


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return utc_now()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def ensure_default_graph_rules_and_policy(
    db: Session,
) -> tuple[GraphRiskPolicy, GraphRiskPolicyVersion]:
    """Ensure all 15 mule detection rules and default shadow-mode policy exist."""
    for rule_spec in DEFAULT_MULE_RULES:
        row = db.execute(
            select(GraphDetectionRule).where(GraphDetectionRule.rule_code == rule_spec["rule_code"])
        ).scalar_one_or_none()
        if row is None:
            row = GraphDetectionRule(
                rule_code=rule_spec["rule_code"],
                category=rule_spec["category"],
                name=rule_spec["name"],
                description=rule_spec["description"],
                current_version=1,
                severity=rule_spec["severity"],
                threshold_config_json=json.dumps(rule_spec["thresholds"]),
                legit_alternatives=rule_spec["legit_alternatives"],
                is_enabled=True,
            )
            db.add(row)
            db.flush()
            db.add(
                GraphDetectionRuleVersion(
                    rule_id=row.id,
                    version=1,
                    threshold_config_json=row.threshold_config_json,
                    change_reason="Phase 5 default mule detection catalog",
                )
            )

    policy = db.execute(
        select(GraphRiskPolicy).where(GraphRiskPolicy.policy_code == "DEFAULT_GRAPH_SHADOW_V1")
    ).scalar_one_or_none()
    if policy is None:
        policy = GraphRiskPolicy(
            policy_code="DEFAULT_GRAPH_SHADOW_V1",
            name="Default Graph Mule & Network Risk Policy (Shadow Mode)",
            description=(
                "Configurable 0-100 graph risk scoring weights running in controlled shadow mode "
                "until explicitly approved for transaction decisioning."
            ),
            current_version=1,
            is_active=True,
            shadow_mode=True,
            approved_for_decisioning=False,
        )
        db.add(policy)
        db.flush()
        pv = GraphRiskPolicyVersion(
            policy_id=policy.id,
            version=1,
            weights_json=json.dumps(
                {
                    "network_anomaly": 0.30,
                    "flow_velocity": 0.20,
                    "shared_infrastructure": 0.15,
                    "community_risk": 0.15,
                    "fraud_ml_context": 0.10,
                    "siem_alert_context": 0.10,
                }
            ),
            thresholds_json=json.dumps(
                {"low_max": 29, "medium_max": 59, "high_max": 79, "critical_min": 80}
            ),
            change_reason="Initial Phase 5 shadow-mode weights",
        )
        db.add(pv)
        db.flush()
    else:
        pv = db.execute(
            select(GraphRiskPolicyVersion).where(
                GraphRiskPolicyVersion.policy_id == policy.id,
                GraphRiskPolicyVersion.version == policy.current_version,
            )
        ).scalar_one()

    db.commit()
    return policy, pv


def build_networkx_graphs(
    db: Session,
    *,
    window_hours: int = 720,
    cutoff_ts: datetime | None = None,
    max_nodes: int = 25_000,
) -> tuple[nx.DiGraph, nx.Graph, dict[str, GraphEntity], list[GraphRelationship]]:
    """Construct bounded CPU-efficient NetworkX DiGraph (account transfers) & full Entity Graph."""
    cutoff_utc = _ensure_utc(cutoff_ts) if cutoff_ts else utc_now()
    window_start = cutoff_utc - timedelta(hours=window_hours)

    entities = (
        db.execute(
            select(GraphEntity)
            .where(GraphEntity.first_seen_at <= cutoff_utc)
            .order_by(GraphEntity.last_seen_at.desc())
            .limit(max_nodes)
        )
        .scalars()
        .all()
    )
    ent_by_id = {e.id: e for e in entities}

    rels = (
        db.execute(
            select(GraphRelationship)
            .where(
                GraphRelationship.first_seen_at <= cutoff_utc,
                GraphRelationship.last_seen_at >= window_start,
            )
            .limit(max_nodes * 4)
        )
        .scalars()
        .all()
    )

    acct_digraph = nx.DiGraph()
    full_graph = nx.Graph()

    for e in entities:
        full_graph.add_node(
            e.id,
            entity_type=e.entity_type,
            external_id=e.external_id,
            label=e.label,
            risk_score=e.risk_score,
        )
        if e.entity_type == "ACCOUNT":
            acct_digraph.add_node(
                e.id,
                external_id=e.external_id,
                label=e.label,
                properties=json.loads(e.properties_json),
            )

    valid_rels: list[GraphRelationship] = []
    for r in rels:
        if r.source_entity_id not in ent_by_id or r.target_entity_id not in ent_by_id:
            continue
        valid_rels.append(r)
        full_graph.add_edge(
            r.source_entity_id,
            r.target_entity_id,
            rel_type=r.rel_type,
            amount_paise=r.total_amount_paise,
            txn_count=r.txn_count,
        )
        if (
            r.rel_type == "TRANSFERRED_TO"
            and r.source_entity_id in acct_digraph
            and r.target_entity_id in acct_digraph
        ):
            acct_digraph.add_edge(
                r.source_entity_id,
                r.target_entity_id,
                amount_paise=r.total_amount_paise,
                txn_count=r.txn_count,
                weight=max(1.0, float(r.total_amount_paise) / 100.0),
                evidence_refs=json.loads(r.evidence_refs_json),
            )

    return acct_digraph, full_graph, ent_by_id, valid_rels


def _record_detection(
    db: Session,
    *,
    job_id: str,
    rule: GraphDetectionRule,
    window_hours: int,
    primary_account_id: str | None,
    affected_accounts: list[str],
    related_entities: list[str],
    indicators: list[str],
    evidence_items: list[tuple[str, str, str, dict[str, Any]]],
    confidence: float,
    recommendations: list[str],
) -> GraphDetectionResult | None:
    fp = hashlib.sha256(
        json.dumps(
            {
                "rule": rule.rule_code,
                "ver": rule.current_version,
                "primary": primary_account_id,
                "affected": sorted(affected_accounts[:10]),
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    existing = db.execute(
        select(GraphDetectionResult).where(GraphDetectionResult.dedup_fingerprint == fp)
    ).scalar_one_or_none()
    if existing is not None:
        return None

    res = GraphDetectionResult(
        job_id=job_id,
        rule_code=rule.rule_code,
        rule_version=rule.current_version,
        category=rule.category,
        primary_account_id=primary_account_id,
        severity=rule.severity,
        confidence=round(min(0.99, max(0.1, confidence)), 3),
        observation_window_hours=window_hours,
        affected_accounts_json=json.dumps(affected_accounts),
        related_entities_json=json.dumps(related_entities),
        risk_indicators_json=json.dumps(indicators),
        legitimate_alternatives=rule.legit_alternatives,
        recommendations_json=json.dumps(recommendations),
        dedup_fingerprint=fp,
    )
    db.add(res)
    db.flush()
    for ev_type, ref_id, summary, details in evidence_items[:15]:
        db.add(
            GraphDetectionEvidence(
                detection_result_id=res.id,
                evidence_type=ev_type,
                reference_id=str(ref_id)[:128],
                summary=summary[:255],
                details_json=json.dumps(details),
            )
        )
    return res


def run_graph_analytics_job(
    db: Session,
    *,
    window_hours: int = 720,
    cutoff_ts: datetime | None = None,
    actor_user_id: str | None = None,
    simulate_failure: bool = False,
) -> dict[str, Any]:
    """Execute bounded NetworkX algorithms + 15 mule detection rules outside ad-hoc requests."""
    ensure_default_graph_rules_and_policy(db)
    t0 = time.perf_counter()
    tracemalloc.start()
    job_code = f"GJOB-{uuid.uuid4().hex[:8].upper()}"

    if simulate_failure:
        tracemalloc.stop()
        job = GraphAnalyticsJob(
            job_code=job_code,
            job_type="FULL_SCAN",
            status="FAILED",
            window_hours=window_hours,
            error_message="Simulated graph analytics engine failure (authorized laboratory mode).",
            started_by_user_id=actor_user_id,
            completed_at=utc_now(),
        )
        db.add(job)
        emit_security_event(
            db,
            event_type="GRAPH_ANALYTICS_FAILURE",
            category="GRAPH_INTELLIGENCE",
            severity="HIGH",
            summary="Graph analytics engine unavailable (laboratory simulation).",
            actor_user_id=actor_user_id,
            metadata={"job_code": job_code, "simulated": True},
        )
        db.commit()
        return {"job_code": job_code, "status": "FAILED", "error": job.error_message}

    acct_dg, full_g, ent_by_id, valid_rels = build_networkx_graphs(
        db, window_hours=window_hours, cutoff_ts=cutoff_ts
    )

    job = GraphAnalyticsJob(
        job_code=job_code,
        job_type="FULL_SCAN",
        status="RUNNING",
        window_hours=window_hours,
        node_count=full_g.number_of_nodes(),
        edge_count=full_g.number_of_edges(),
        started_by_user_id=actor_user_id,
    )
    db.add(job)
    db.flush()

    rules_map = {
        r.rule_code: r
        for r in db.execute(
            select(GraphDetectionRule).where(GraphDetectionRule.is_enabled.is_(True))
        )
        .scalars()
        .all()
    }

    # 1. Centrality metrics on account DiGraph (CPU-bounded with periodic-cycle fallback)
    pagerank_map: dict[str, float] = {}
    if acct_dg.number_of_nodes() > 0:
        try:
            pagerank_map = nx.pagerank(acct_dg, alpha=0.85, max_iter=200, tol=1e-4)
        except nx.PowerIterationFailedConvergence:
            pagerank_map = {n: 1.0 / acct_dg.number_of_nodes() for n in acct_dg.nodes()}
    n_acct = acct_dg.number_of_nodes()
    bet_k = min(80, n_acct) if n_acct > 0 else None
    betweenness_map = nx.betweenness_centrality(acct_dg, k=bet_k, seed=2026) if n_acct > 1 else {}
    closeness_map = nx.closeness_centrality(acct_dg) if 1 < n_acct <= 1500 else {}
    deg_cent_map = nx.degree_centrality(acct_dg) if n_acct > 1 else {}

    # 2. Community detection (Louvain on undirected projection of account transfers)
    acct_ug = acct_dg.to_undirected()
    communities: list[set[str]] = []
    if acct_ug.number_of_nodes() > 0 and acct_ug.number_of_edges() > 0:
        try:
            communities = list(nx.community.louvain_communities(acct_ug, seed=2026))
        except Exception:
            communities = list(nx.connected_components(acct_ug))
    else:
        communities = [{n} for n in acct_ug.nodes()]

    acct_to_comm: dict[str, tuple[str, float, int]] = {}
    suspicious_comms_count = 0
    new_detections: list[GraphDetectionResult] = []

    for idx, members in enumerate(communities):
        if len(members) < 2:
            for m_id in members:
                acct_to_comm[m_id] = (f"COM-SINGLE-{idx}", 0.0, 1)
            continue
        sub = acct_dg.subgraph(members)
        density = float(nx.density(sub))
        vol_paise = sum(int(d.get("amount_paise", 0)) for _, _, d in sub.edges(data=True))
        comm_code = f"COM-{job_code[-4:]}-{idx + 1:03d}"
        is_susp = len(members) >= 3 and density >= 0.35 and vol_paise > 0
        if is_susp:
            suspicious_comms_count += 1
        c_row = GraphCommunity(
            job_id=job.id,
            community_code=comm_code,
            algorithm="louvain",
            member_count=len(members),
            density=round(density, 4),
            total_volume_paise=vol_paise,
            avg_risk_score=0.0,
            is_suspicious=is_susp,
            summary_json=json.dumps({"edge_count": sub.number_of_edges()}),
        )
        db.add(c_row)
        db.flush()

        for ent_id in members:
            acct_to_comm[ent_id] = (comm_code, density, len(members))
            in_deg = acct_dg.in_degree(ent_id)
            out_deg = acct_dg.out_degree(ent_id)
            w_deg = sum(
                int(d.get("amount_paise", 0)) for _, _, d in acct_dg.in_edges(ent_id, data=True)
            ) + sum(
                int(d.get("amount_paise", 0)) for _, _, d in acct_dg.out_edges(ent_id, data=True)
            )
            db.add(
                GraphCommunityMember(
                    community_id=c_row.id,
                    entity_id=ent_id,
                    account_id=ent_by_id[ent_id].external_id,
                    pagerank=round(float(pagerank_map.get(ent_id, 0.0)), 6),
                    betweenness=round(float(betweenness_map.get(ent_id, 0.0)), 6),
                    closeness=round(float(closeness_map.get(ent_id, 0.0)), 6),
                    degree_centrality=round(float(deg_cent_map.get(ent_id, 0.0)), 6),
                    in_degree=in_deg,
                    out_degree=out_deg,
                    weighted_degree_paise=w_deg,
                )
            )

        # MULE-012 Suspicious Dense Community
        if is_susp and "MULE-012" in rules_map:
            r12 = rules_map["MULE-012"]
            th = json.loads(r12.threshold_config_json)
            if len(members) >= th["min_members"] and density >= th["min_density"]:
                acct_ext_ids = [ent_by_id[eid].external_id for eid in members]
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=r12,
                    window_hours=window_hours,
                    primary_account_id=acct_ext_ids[0],
                    affected_accounts=acct_ext_ids,
                    related_entities=list(members),
                    indicators=[
                        (
                            f"Louvain community {comm_code}: "
                            f"{len(members)} accounts, density={density:.2f}"
                        )
                    ],
                    evidence_items=[
                        (
                            "COMMUNITY",
                            comm_code,
                            f"Dense transfer cluster {comm_code}",
                            {"volume_paise": vol_paise},
                        )
                    ],
                    confidence=min(0.92, 0.55 + density * 0.4),
                    recommendations=[
                        "Inspect all member counterparties and shared infrastructure links."
                    ],
                )
                if det:
                    new_detections.append(det)

    treasury_eids = {
        eid
        for eid in acct_dg.nodes()
        if "TREASURY" in ent_by_id[eid].label.upper()
        or acct_dg.nodes[eid].get("properties", {}).get("account_type") == "SYSTEM_TREASURY"
    }

    # 3. Node-level rules (Fan-In/Out, Pass-Through, Dormant, New Cluster, Bridge, Alerts)
    for ent_id in acct_dg.nodes():
        if ent_id in treasury_eids:
            continue
        ent = ent_by_id[ent_id]
        ext_acct_id = ent.external_id
        props = acct_dg.nodes[ent_id].get("properties", {})
        in_edges = [
            (u, v, d) for u, v, d in acct_dg.in_edges(ent_id, data=True) if u not in treasury_eids
        ]
        out_edges = [
            (u, v, d) for u, v, d in acct_dg.out_edges(ent_id, data=True) if v not in treasury_eids
        ]
        in_deg = len(in_edges)
        out_deg = len(out_edges)
        in_sum = sum(int(d.get("amount_paise", 0)) for _, _, d in in_edges)
        out_sum = sum(int(d.get("amount_paise", 0)) for _, _, d in out_edges)

        # MULE-001 Fan-In (contextual: exclude corporate/merchant hubs unless corroborated)
        if "MULE-001" in rules_map:
            r1 = rules_map["MULE-001"]
            min_in = json.loads(r1.threshold_config_json)["min_distinct_senders"]
            acct_type = str(props.get("account_type", "SAVINGS")).upper()
            age_d = float(props.get("account_age_days", 90.0))
            corroborated = (out_deg >= 2 and in_sum > 0 and (out_sum / float(in_sum)) >= 0.55) or (
                age_d < 45.0
            )
            eff_min_in = min_in + 3 if acct_type in {"CORPORATE", "MERCHANT"} else min_in
            if in_deg >= eff_min_in and (acct_type != "CORPORATE" or corroborated):
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=r1,
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=[u for u, _, _ in in_edges],
                    indicators=[
                        f"Received from {in_deg} distinct accounts totaling {in_sum} paise "
                        f"(context={acct_type}, age={age_d:.0f}d, corroborated={corroborated})."
                    ],
                    evidence_items=[
                        (
                            "TRANSACTION",
                            (d.get("evidence_refs") or ["agg"])[0],
                            f"Inflow from {ent_by_id[u].label}",
                            {"amount_paise": d.get("amount_paise", 0)},
                        )
                        for u, _, d in in_edges[:10]
                    ],
                    confidence=min(
                        0.95,
                        (0.62 if corroborated else 0.44) + 0.04 * min(8, in_deg),
                    ),
                    recommendations=["Verify customer KYC profile against sudden fan-in sources."],
                )
                if det:
                    new_detections.append(det)

        # MULE-002 Fan-Out (contextual corporate/merchant payroll handling)
        if "MULE-002" in rules_map:
            r2 = rules_map["MULE-002"]
            min_out = json.loads(r2.threshold_config_json)["min_distinct_recipients"]
            acct_type = str(props.get("account_type", "SAVINGS")).upper()
            age_d = float(props.get("account_age_days", 90.0))
            eff_min_out = min_out + 3 if acct_type in {"CORPORATE", "MERCHANT"} else min_out
            corroborated = (in_deg >= 2 and in_sum > 0 and (out_sum / float(in_sum)) >= 0.65) or (
                age_d < 45.0
            )
            if out_deg >= eff_min_out and (acct_type != "CORPORATE" or corroborated):
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=r2,
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=[v for _, v, _ in out_edges],
                    indicators=[
                        f"Dispersed funds to {out_deg} recipients totaling {out_sum} paise "
                        f"(context={acct_type}, age={age_d:.0f}d, corroborated={corroborated})."
                    ],
                    evidence_items=[
                        (
                            "TRANSACTION",
                            (d.get("evidence_refs") or ["agg"])[0],
                            f"Outflow to {ent_by_id[v].label}",
                            {"amount_paise": d.get("amount_paise", 0)},
                        )
                        for _, v, d in out_edges[:10]
                    ],
                    confidence=min(
                        0.95,
                        (0.62 if corroborated else 0.44) + 0.04 * min(8, out_deg),
                    ),
                    recommendations=[
                        "Review outgoing beneficiary cooling periods and purpose descriptions."
                    ],
                )
                if det:
                    new_detections.append(det)

        # MULE-003 Rapid Pass-Through
        if "MULE-003" in rules_map:
            r3 = rules_map["MULE-003"]
            th3 = json.loads(r3.threshold_config_json)
            if in_sum >= th3["min_inflow_paise"] and out_sum > 0:
                ratio = out_sum / float(in_sum)
                if ratio >= th3["min_pass_through_ratio"] and in_deg >= 1 and out_deg >= 1:
                    det = _record_detection(
                        db,
                        job_id=job.id,
                        rule=r3,
                        window_hours=window_hours,
                        primary_account_id=ext_acct_id,
                        affected_accounts=[ext_acct_id],
                        related_entities=[u for u, _, _ in in_edges] + [v for _, v, _ in out_edges],
                        indicators=[
                            f"Pass-through ratio {ratio:.2f} (in={in_sum}, out={out_sum} paise)."
                        ],
                        evidence_items=[
                            (
                                "FUND_FLOW",
                                ext_acct_id,
                                "Rapid inflow-outflow turnover",
                                {
                                    "ratio": round(ratio, 3),
                                    "in_paise": in_sum,
                                    "out_paise": out_sum,
                                },
                            )
                        ],
                        confidence=min(0.96, 0.72 + min(0.2, (ratio - 0.75))),
                        recommendations=[
                            "Open AML case investigation for suspected mule layering behavior."
                        ],
                    )
                    if det:
                        new_detections.append(det)

        # MULE-011 High Betweenness Financial Intermediary (multi-evidence required for aged hubs)
        if "MULE-011" in rules_map:
            r11 = rules_map["MULE-011"]
            th11 = json.loads(r11.threshold_config_json)
            bw = betweenness_map.get(ent_id, 0.0)
            acct_type = str(props.get("account_type", "SAVINGS")).upper()
            age_d = float(props.get("account_age_days", 90.0))
            if (
                bw >= th11["min_betweenness"]
                and (in_deg + out_deg) >= th11["min_degree"]
                and (acct_type != "CORPORATE" or age_d < 45.0)
            ):
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=r11,
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=[ent_id],
                    indicators=[f"Elevated betweenness centrality={bw:.4f} bridging flow paths."],
                    evidence_items=[
                        (
                            "CENTRALITY",
                            ext_acct_id,
                            f"Betweenness={bw:.4f}",
                            {"in_deg": in_deg, "out_deg": out_deg},
                        )
                    ],
                    confidence=0.70,
                    recommendations=[
                        "Verify whether account acts as an authorized clearing intermediary."
                    ],
                )
                if det:
                    new_detections.append(det)

        # MULE-009 Dormant Network Activation & MULE-010 New Account Cluster
        age_days = float(props.get("account_age_days", 90.0))
        if (
            "MULE-009" in rules_map
            and age_days >= 90.0
            and (in_deg + out_deg) >= 3
            and props.get("account_type") != "CORPORATE"
        ):
            # Check if account's oldest transaction is recent vs account age
            oldest_edge = min(
                [
                    r.first_seen_at
                    for r in valid_rels
                    if ent_id in (r.source_entity_id, r.target_entity_id)
                    and r.rel_type == "TRANSFERRED_TO"
                ],
                default=None,
            )
            if (
                oldest_edge
                and (_ensure_utc(oldest_edge) - _ensure_utc(ent.first_seen_at)).total_seconds()
                > 30 * 86400
            ):
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-009"],
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=[ent_id],
                    indicators=[
                        "Aged account showed abrupt network activation after long dormancy."
                    ],
                    evidence_items=[
                        (
                            "TEMPORAL",
                            ext_acct_id,
                            "Abrupt reactivation across counterparties",
                            {"age_days": age_days},
                        )
                    ],
                    confidence=0.74,
                    recommendations=["Confirm customer re-KYC and authentication device history."],
                )
                if det:
                    new_detections.append(det)

        if "MULE-010" in rules_map and age_days < 45.0 and (in_deg + out_deg) >= 3:
            det = _record_detection(
                db,
                job_id=job.id,
                rule=rules_map["MULE-010"],
                window_hours=window_hours,
                primary_account_id=ext_acct_id,
                affected_accounts=[ext_acct_id],
                related_entities=[ent_id],
                indicators=[
                    f"New account (age {age_days:.1f}d) active in {in_deg + out_deg} network edges."
                ],
                evidence_items=[
                    (
                        "AGE_VELOCITY",
                        ext_acct_id,
                        "High young-account degree",
                        {"age_days": age_days},
                    )
                ],
                confidence=0.72,
                recommendations=["Inspect onboarding cohort and device fingerprints."],
            )
            if det:
                new_detections.append(det)

        # MULE-013 & MULE-015 Connected Security Alerts
        alert_neighbors = [
            nbr
            for nbr in full_g.neighbors(ent_id)
            if ent_by_id[nbr].entity_type == "SECURITY_ALERT"
        ]
        if alert_neighbors:
            if "MULE-013" in rules_map and out_deg >= 1:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-013"],
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=alert_neighbors,
                    indicators=[
                        "Account connected to alert(s) also executed outgoing fund transfers."
                    ],
                    evidence_items=[
                        ("SECURITY_ALERT", ent_by_id[aid].external_id, ent_by_id[aid].label, {})
                        for aid in alert_neighbors
                    ],
                    confidence=0.88,
                    recommendations=[
                        "Correlate auth anomaly timeline with outgoing beneficiary payout."
                    ],
                )
                if det:
                    new_detections.append(det)
            if len(alert_neighbors) >= 2 and "MULE-015" in rules_map:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-015"],
                    window_hours=window_hours,
                    primary_account_id=ext_acct_id,
                    affected_accounts=[ext_acct_id],
                    related_entities=alert_neighbors,
                    indicators=[
                        f"Account connected to {len(alert_neighbors)} independent security alerts."
                    ],
                    evidence_items=[
                        ("SECURITY_ALERT", ent_by_id[aid].external_id, ent_by_id[aid].label, {})
                        for aid in alert_neighbors
                    ],
                    confidence=0.85,
                    recommendations=["Escalate correlated cyber-financial incident to SOC L3."],
                )
                if det:
                    new_detections.append(det)

    # 4. MULE-004 Bounded Circular Flows via SCC (size >= 2 and <= 30) & MULE-005 Multi-hop Layering
    sccs = [c for c in nx.strongly_connected_components(acct_dg) if 2 <= len(c) <= 30]
    for scc in sccs:
        sub_scc = acct_dg.subgraph(scc)
        cycle_path: list[str] | None = None
        for cyc in nx.simple_cycles(sub_scc, length_bound=5):
            if len(cyc) >= 2:
                cycle_path = cyc
                break
        if cycle_path and "MULE-004" in rules_map:
            acct_list = [ent_by_id[n].external_id for n in cycle_path]
            det = _record_detection(
                db,
                job_id=job.id,
                rule=rules_map["MULE-004"],
                window_hours=window_hours,
                primary_account_id=acct_list[0],
                affected_accounts=acct_list,
                related_entities=cycle_path,
                indicators=[
                    "Circular transfer cycle detected: "
                    + " -> ".join(ent_by_id[n].label for n in cycle_path + [cycle_path[0]])
                ],
                evidence_items=[
                    (
                        "CYCLE_PATH",
                        acct_list[0],
                        "Bounded directed cycle",
                        {"hops": len(cycle_path), "accounts": acct_list},
                    )
                ],
                confidence=0.93,
                recommendations=[
                    "Review cycle timestamps and business rationale for round-trip transfers."
                ],
            )
            if det:
                new_detections.append(det)

    # MULE-005 Multi-hop layering (bounded depth-3/4 chains)
    if "MULE-005" in rules_map:
        roots = [
            n for n in acct_dg.nodes() if acct_dg.out_degree(n) >= 1 and acct_dg.in_degree(n) == 0
        ][:50]
        if not roots:
            roots = list(acct_dg.nodes())[:30]
        for src in roots:
            lengths = nx.single_source_shortest_path_length(acct_dg, src, cutoff=4)
            deep_targets = [t for t, d in lengths.items() if d >= 3]
            if deep_targets:
                path = nx.shortest_path(acct_dg, src, deep_targets[0])
                acct_chain = [ent_by_id[p].external_id for p in path]
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-005"],
                    window_hours=window_hours,
                    primary_account_id=acct_chain[0],
                    affected_accounts=acct_chain,
                    related_entities=path,
                    indicators=[
                        f"{len(path) - 1}-hop layering chain: "
                        + " -> ".join(ent_by_id[p].label for p in path)
                    ],
                    evidence_items=[
                        (
                            "CHAIN",
                            acct_chain[0],
                            f"{len(path) - 1}-hop directed fund chain",
                            {"chain": acct_chain},
                        )
                    ],
                    confidence=0.78,
                    recommendations=["Inspect intermediary accounts along multi-hop chain."],
                )
                if det:
                    new_detections.append(det)
                break

    # 5. Shared Device, Shared Identifier, Beneficiary Concentration, Employee Activity
    for eid, ent in ent_by_id.items():
        if ent.entity_type == "DEVICE" and "MULE-006" in rules_map:
            cust_nbrs = [n for n in full_g.neighbors(eid) if ent_by_id[n].entity_type == "CUSTOMER"]
            th6 = json.loads(rules_map["MULE-006"].threshold_config_json)
            if len(cust_nbrs) >= th6["min_customers_per_device"]:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-006"],
                    window_hours=window_hours,
                    primary_account_id=None,
                    affected_accounts=[],
                    related_entities=[eid, *cust_nbrs],
                    indicators=[f"Device {ent.label} linked to {len(cust_nbrs)} customers."],
                    evidence_items=[
                        (
                            "SHARED_DEVICE",
                            ent.external_id,
                            ent.label,
                            {"customer_count": len(cust_nbrs)},
                        )
                    ],
                    confidence=0.76,
                    recommendations=[
                        "Verify whether customers belong to one household before taking action."
                    ],
                )
                if det:
                    new_detections.append(det)

        if ent.entity_type == "IDENTIFIER" and "MULE-007" in rules_map:
            cust_nbrs = [n for n in full_g.neighbors(eid) if ent_by_id[n].entity_type == "CUSTOMER"]
            if len(cust_nbrs) >= 2:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-007"],
                    window_hours=window_hours,
                    primary_account_id=None,
                    affected_accounts=[],
                    related_entities=[eid, *cust_nbrs],
                    indicators=[
                        f"Protected ref {ent.label} shared across {len(cust_nbrs)} customers."
                    ],
                    evidence_items=[
                        (
                            "SHARED_IDENTIFIER",
                            ent.external_id,
                            ent.label,
                            {"customers": len(cust_nbrs)},
                        )
                    ],
                    confidence=0.68,
                    recommendations=[
                        "Review entity-resolution provenance before merging or escalating."
                    ],
                )
                if det:
                    new_detections.append(det)

        if ent.entity_type == "BENEFICIARY" and "MULE-008" in rules_map:
            reg_senders = [
                n for n in full_g.neighbors(eid) if ent_by_id[n].entity_type == "CUSTOMER"
            ]
            th8 = json.loads(rules_map["MULE-008"].threshold_config_json)
            if len(reg_senders) >= th8["min_senders"]:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-008"],
                    window_hours=window_hours,
                    primary_account_id=None,
                    affected_accounts=[],
                    related_entities=[eid, *reg_senders],
                    indicators=[
                        f"Beneficiary {ent.label} registered by {len(reg_senders)} customers."
                    ],
                    evidence_items=[
                        ("BENEFICIARY", ent.external_id, ent.label, {"senders": len(reg_senders)})
                    ],
                    confidence=0.77,
                    recommendations=["Confirm beneficiary is not an informal mule cash-out hub."],
                )
                if det:
                    new_detections.append(det)

        if ent.entity_type == "EMPLOYEE" and "MULE-014" in rules_map:
            txns_nbrs = [
                n for n in full_g.neighbors(eid) if ent_by_id[n].entity_type == "TRANSACTION"
            ]
            th14 = json.loads(rules_map["MULE-014"].threshold_config_json)
            if len(txns_nbrs) >= th14["min_txns_handled"]:
                det = _record_detection(
                    db,
                    job_id=job.id,
                    rule=rules_map["MULE-014"],
                    window_hours=window_hours,
                    primary_account_id=None,
                    affected_accounts=[],
                    related_entities=[eid, *txns_nbrs[:10]],
                    indicators=[
                        f"Employee {ent.label} handled {len(txns_nbrs)} network transactions."
                    ],
                    evidence_items=[
                        (
                            "EMPLOYEE_ACTIVITY",
                            ent.external_id,
                            ent.label,
                            {"txn_count": len(txns_nbrs)},
                        )
                    ],
                    confidence=0.70,
                    recommendations=[
                        "Verify employee branch authorization and peer-group activity baseline."
                    ],
                )
                if det:
                    new_detections.append(det)

    # 6. Emit concise SIEM telemetry for critical/high network detections (loop-safe)
    for det in new_detections[:10]:
        if det.severity in {"HIGH", "CRITICAL"}:
            evt_type = (
                "CIRCULAR_FLOW_INDICATOR"
                if det.category == "CIRCULAR_FUND_FLOW"
                else (
                    "SHARED_DEVICE_CLUSTER"
                    if det.category == "SHARED_DEVICE_CLUSTER"
                    else (
                        "HIGH_RISK_COMMUNITY"
                        if det.category == "SUSPICIOUS_COMMUNITY"
                        else "MULE_ACCOUNT_INDICATOR"
                    )
                )
            )
            emit_security_event(
                db,
                event_type=evt_type,
                category="GRAPH_INTELLIGENCE",
                severity=det.severity,
                summary=(
                    f"[{det.rule_code}] {det.category}: "
                    f"{json.loads(det.risk_indicators_json)[0][:180]}"
                ),
                actor_user_id=actor_user_id,
                bank_account_id=det.primary_account_id,
                metadata={
                    "detection_id": det.id,
                    "rule_code": det.rule_code,
                    "confidence": det.confidence,
                },
            )

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    peak_mb = round(peak_bytes / 1048576.0, 2)

    job.status = "COMPLETED"
    job.communities_found = len(communities)
    job.detections_found = len(new_detections)
    job.duration_ms = dur_ms
    job.peak_memory_mb = peak_mb
    job.completed_at = utc_now()

    db.add(
        GraphPerformanceMetric(
            metric_name="graph_analytics_job",
            dataset_profile="live_db",
            node_count=full_g.number_of_nodes(),
            edge_count=full_g.number_of_edges(),
            latency_ms=dur_ms,
            memory_mb=peak_mb,
            details_json=json.dumps(
                {"communities": len(communities), "new_detections": len(new_detections)}
            ),
        )
    )
    db.commit()

    return {
        "job_id": job.id,
        "job_code": job_code,
        "status": "COMPLETED",
        "node_count": job.node_count,
        "edge_count": job.edge_count,
        "communities_found": job.communities_found,
        "suspicious_communities": suspicious_comms_count,
        "new_detections": len(new_detections),
        "duration_ms": dur_ms,
        "peak_memory_mb": peak_mb,
    }


def extract_account_graph_features(
    db: Session,
    *,
    account_id: str,
    cutoff_ts: datetime | None = None,
) -> dict[str, Any]:
    """Extract point-in-time graph features for an account strictly <= cutoff_ts."""
    cutoff_utc = _ensure_utc(cutoff_ts) if cutoff_ts else utc_now()
    acct_ent = db.execute(
        select(GraphEntity).where(GraphEntity.entity_key == f"ACCOUNT:{account_id}")
    ).scalar_one_or_none()
    if acct_ent is None or _ensure_utc(acct_ent.first_seen_at) > cutoff_utc:
        return {
            "available": False,
            "features": {
                "in_degree": 0.0,
                "out_degree": 0.0,
                "weighted_degree_log": 0.0,
                "counterparty_diversity": 0.0,
                "pagerank": 0.0,
                "community_size": 1.0,
                "community_density": 0.0,
                "shared_device_count": 0.0,
                "pass_through_ratio": 0.0,
                "connected_alert_count": 0.0,
            },
            "graph_freshness_seconds": -1.0,
            "missing_evidence": ["Account not yet synchronized into graph projection."],
        }

    in_rels = (
        db.execute(
            select(GraphRelationship).where(
                GraphRelationship.target_entity_id == acct_ent.id,
                GraphRelationship.rel_type == "TRANSFERRED_TO",
                GraphRelationship.first_seen_at <= cutoff_utc,
            )
        )
        .scalars()
        .all()
    )
    out_rels = (
        db.execute(
            select(GraphRelationship).where(
                GraphRelationship.source_entity_id == acct_ent.id,
                GraphRelationship.rel_type == "TRANSFERRED_TO",
                GraphRelationship.first_seen_at <= cutoff_utc,
            )
        )
        .scalars()
        .all()
    )
    in_sum = sum(r.total_amount_paise for r in in_rels)
    out_sum = sum(r.total_amount_paise for r in out_rels)
    pass_through = min(2.0, out_sum / float(in_sum)) if in_sum > 0 else 0.0

    # Shared device links
    cust_rels = (
        db.execute(
            select(GraphRelationship).where(
                GraphRelationship.target_entity_id == acct_ent.id,
                GraphRelationship.rel_type == "CUSTOMER_OWNS_ACCOUNT",
                GraphRelationship.first_seen_at <= cutoff_utc,
            )
        )
        .scalars()
        .all()
    )
    shared_dev_cnt = 0
    for cr in cust_rels:
        ers = (
            db.execute(
                select(EntityResolutionRecord).where(
                    (EntityResolutionRecord.entity_a_id == cr.source_entity_id)
                    | (EntityResolutionRecord.entity_b_id == cr.source_entity_id),
                    EntityResolutionRecord.created_at <= cutoff_utc,
                )
            )
            .scalars()
            .all()
        )
        shared_dev_cnt += len(ers)

    alert_cnt = (
        db.execute(
            select(GraphRelationship).where(
                GraphRelationship.source_entity_id == acct_ent.id,
                GraphRelationship.rel_type == "ASSOCIATED_WITH_ALERT",
                GraphRelationship.first_seen_at <= cutoff_utc,
            )
        )
        .scalars()
        .all()
    )

    comm_mem = db.execute(
        select(GraphCommunityMember, GraphCommunity)
        .join(GraphCommunity, GraphCommunity.id == GraphCommunityMember.community_id)
        .where(GraphCommunityMember.entity_id == acct_ent.id)
        .order_by(GraphCommunity.created_at.desc())
        .limit(1)
    ).first()
    pr_val = float(comm_mem[0].pagerank) if comm_mem else 0.0
    c_size = float(comm_mem[1].member_count) if comm_mem else 1.0
    c_dens = float(comm_mem[1].density) if comm_mem else 0.0

    freshness_s = max(0.0, (utc_now() - _ensure_utc(acct_ent.updated_at)).total_seconds())
    return {
        "available": True,
        "features": {
            "in_degree": float(len(in_rels)),
            "out_degree": float(len(out_rels)),
            "weighted_degree_log": round(math.log1p(in_sum + out_sum), 4),
            "counterparty_diversity": float(
                len({r.source_entity_id for r in in_rels} | {r.target_entity_id for r in out_rels})
            ),
            "pagerank": round(pr_val, 6),
            "community_size": c_size,
            "community_density": c_dens,
            "shared_device_count": float(shared_dev_cnt),
            "pass_through_ratio": round(pass_through, 4),
            "connected_alert_count": float(len(alert_cnt)),
        },
        "graph_freshness_seconds": round(freshness_s, 2),
        "missing_evidence": [],
    }


def compute_account_graph_risk_score(
    db: Session,
    *,
    account_id: str,
    cutoff_ts: datetime | None = None,
    actor_user_id: str | None = None,
    override_score: float | None = None,
    override_reason: str | None = None,
) -> GraphRiskScore:
    """Compute explainable 0-100 Graph Risk Score for an account and persist snapshot + evidence."""
    policy, pv = ensure_default_graph_rules_and_policy(db)
    weights = json.loads(pv.weights_json)
    thresholds = json.loads(pv.thresholds_json)
    cutoff_utc = _ensure_utc(cutoff_ts) if cutoff_ts else utc_now()

    feat_res = extract_account_graph_features(db, account_id=account_id, cutoff_ts=cutoff_utc)
    f = feat_res["features"]

    snap = GraphFeatureSnapshot(
        bank_account_id=account_id,
        point_in_time_utc=cutoff_utc,
        feature_schema_version=GRAPH_FEATURE_SCHEMA_VERSION,
        features_json=json.dumps(f, sort_keys=True),
        graph_freshness_seconds=feat_res["graph_freshness_seconds"],
    )
    db.add(snap)
    db.flush()

    dets = (
        db.execute(
            select(GraphDetectionResult).where(
                GraphDetectionResult.primary_account_id == account_id,
                GraphDetectionResult.detected_at <= cutoff_utc,
            )
        )
        .scalars()
        .all()
    )
    triggered_cats = sorted({d.category for d in dets})
    legit_alts = list({d.legitimate_alternatives for d in dets if d.legitimate_alternatives})

    # Latest Phase 4 RiskScore & SIEM alerts for contextual awareness (without feedback loops)
    latest_rs = (
        db.execute(
            select(RiskScore)
            .where(RiskScore.bank_account_id == account_id, RiskScore.created_at <= cutoff_utc)
            .order_by(RiskScore.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )

    net_anom = min(1.0, (len(dets) * 0.25) + (f["counterparty_diversity"] / 12.0))
    flow_vel = min(
        1.0, (f["pass_through_ratio"] * 0.6) + min(0.4, (f["in_degree"] + f["out_degree"]) / 15.0)
    )
    shared_inf = min(1.0, f["shared_device_count"] / 3.0)
    comm_risk = min(1.0, f["community_density"] * (1.0 if f["community_size"] >= 3 else 0.3))
    fraud_ctx = min(1.0, (latest_rs.composite_score / 100.0) if latest_rs else 0.0)
    siem_ctx = min(1.0, f["connected_alert_count"] / 3.0)

    raw_score = 100.0 * (
        weights.get("network_anomaly", 0.30) * net_anom
        + weights.get("flow_velocity", 0.20) * flow_vel
        + weights.get("shared_infrastructure", 0.15) * shared_inf
        + weights.get("community_risk", 0.15) * comm_risk
        + weights.get("fraud_ml_context", 0.10) * fraud_ctx
        + weights.get("siem_alert_context", 0.10) * siem_ctx
    )
    score = round(
        min(100.0, max(0.0, override_score if override_score is not None else raw_score)), 2
    )

    if score >= thresholds.get("critical_min", 80):
        level = "CRITICAL"
    elif score > thresholds.get("medium_max", 59):
        level = "HIGH"
    elif score > thresholds.get("low_max", 29):
        level = "MEDIUM"
    else:
        level = "LOW"

    confidence = 0.85 if feat_res["available"] else 0.35
    explanation = {
        "note": (
            "Graph network score is an analytical risk indicator, "
            "not proof of money laundering or calibrated probability."
        ),
        "shadow_mode": policy.shadow_mode,
        "triggered_detections": [
            {"rule_code": d.rule_code, "category": d.category, "severity": d.severity} for d in dets
        ],
        "graph_metrics": f,
    }
    rs_row = GraphRiskScore(
        bank_account_id=account_id,
        policy_version_id=pv.id,
        feature_snapshot_id=snap.id,
        graph_risk_score=score,
        risk_level=level,
        confidence=confidence,
        triggered_categories_json=json.dumps(triggered_cats),
        component_breakdown_json=json.dumps(
            {
                "network_anomaly": round(net_anom * 100, 1),
                "flow_velocity": round(flow_vel * 100, 1),
                "shared_infrastructure": round(shared_inf * 100, 1),
                "community_risk": round(comm_risk * 100, 1),
                "fraud_ml_context": round(fraud_ctx * 100, 1),
                "siem_alert_context": round(siem_ctx * 100, 1),
            }
        ),
        explanation_json=json.dumps(explanation),
        legit_alternatives_json=json.dumps(legit_alts),
        missing_evidence_json=json.dumps(feat_res["missing_evidence"]),
        overridden_by_user_id=actor_user_id if override_score is not None else None,
        override_reason=override_reason if override_score is not None else None,
        expires_at=utc_now() + timedelta(hours=24),
    )
    db.add(rs_row)
    if override_score is not None and actor_user_id:
        record_audit_log(
            db,
            actor_user_id=actor_user_id,
            actor_email="analyst",
            action="GRAPH_RISK_SCORE_OVERRIDDEN",
            resource_type="graph_risk_score",
            resource_id=account_id,
            outcome="SUCCESS",
            details={"override_score": score, "reason": override_reason},
        )
    db.commit()
    db.refresh(rs_row)
    return rs_row


def search_bounded_paths(
    db: Session,
    *,
    source_entity_id: str,
    target_entity_id: str,
    max_depth: int = 4,
    max_paths: int = 10,
) -> dict[str, Any]:
    """Bounded shortest/simple path search preventing resource-exhausting graph traversal."""
    if max_depth < 1 or max_depth > 5:
        raise ValueError("Graph traversal max_depth must be between 1 and 5.")
    if max_paths < 1 or max_paths > 20:
        raise ValueError("max_paths must be between 1 and 20.")

    _, full_g, ent_by_id, _ = build_networkx_graphs(db, max_nodes=10_000)
    if source_entity_id not in full_g or target_entity_id not in full_g:
        return {"paths": [], "count": 0}

    paths_out = []
    for p in nx.all_simple_paths(
        full_g, source=source_entity_id, target=target_entity_id, cutoff=max_depth
    ):
        paths_out.append(
            [
                {
                    "entity_id": nid,
                    "entity_type": ent_by_id[nid].entity_type,
                    "label": ent_by_id[nid].label,
                }
                for nid in p
            ]
        )
        if len(paths_out) >= max_paths:
            break
    return {"paths": paths_out, "count": len(paths_out), "max_depth_enforced": max_depth}


def get_bounded_entity_neighborhood(
    db: Session,
    *,
    entity_id: str,
    depth: int = 1,
    max_nodes: int = 80,
    max_edges: int = 150,
    rel_type_filter: str | None = None,
) -> dict[str, Any]:
    """Return bounded Cytoscape-ready subgraph neighborhood around an entity."""
    if depth < 1 or depth > 3:
        raise ValueError("Neighborhood exploration depth must be between 1 and 3.")
    if max_nodes > 150:
        raise ValueError("max_nodes cannot exceed 150 to safeguard client/API resources.")

    center = db.get(GraphEntity, entity_id)
    if center is None:
        raise ValueError("Graph entity not found.")

    visited_nodes: dict[str, GraphEntity] = {center.id: center}
    frontier: set[str] = {center.id}
    collected_edges: dict[str, GraphRelationship] = {}

    for _ in range(depth):
        if not frontier or len(visited_nodes) >= max_nodes:
            break
        q = select(GraphRelationship).where(
            (GraphRelationship.source_entity_id.in_(frontier))
            | (GraphRelationship.target_entity_id.in_(frontier))
        )
        if rel_type_filter:
            q = q.where(GraphRelationship.rel_type == rel_type_filter)
        rels = db.execute(q.limit(max_edges)).scalars().all()

        next_frontier: set[str] = set()
        for r in rels:
            if len(collected_edges) >= max_edges:
                break
            collected_edges[r.id] = r
            for nid in (r.source_entity_id, r.target_entity_id):
                if nid not in visited_nodes and len(visited_nodes) < max_nodes:
                    ent = db.get(GraphEntity, nid)
                    if ent:
                        visited_nodes[nid] = ent
                        next_frontier.add(nid)
        frontier = next_frontier

    return {
        "center_entity_id": center.id,
        "truncated": len(visited_nodes) >= max_nodes or len(collected_edges) >= max_edges,
        "nodes": [
            {
                "id": e.id,
                "entity_key": e.entity_key,
                "entity_type": e.entity_type,
                "external_id": e.external_id,
                "label": e.label,
                "risk_score": e.risk_score,
                "properties": json.loads(e.properties_json),
            }
            for e in visited_nodes.values()
        ],
        "edges": [
            {
                "id": r.id,
                "source": r.source_entity_id,
                "target": r.target_entity_id,
                "rel_type": r.rel_type,
                "txn_count": r.txn_count,
                "total_amount_paise": r.total_amount_paise,
                "confidence": r.confidence,
                "is_inferred": r.is_inferred,
                "first_seen_at": _ensure_utc(r.first_seen_at).isoformat(),
                "last_seen_at": _ensure_utc(r.last_seen_at).isoformat(),
            }
            for r in collected_edges.values()
            if r.source_entity_id in visited_nodes and r.target_entity_id in visited_nodes
        ],
    }
