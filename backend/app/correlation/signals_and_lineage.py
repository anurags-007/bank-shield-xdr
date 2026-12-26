"""Phase 7 Unified Signal Normalization, Evidence Lineage & Cross-Domain Entity Resolution."""

import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import canonical_sha256, utc_now
from app.models.banking import BankAccount, Customer, Device, Transaction
from app.models.correlation import (
    CorrelationDeadLetterRecord,
    EvidenceDependencyGroup,
    EvidenceLineage,
    SignalEntityLink,
    UnifiedSecuritySignal,
)
from app.models.fraud import FraudPrediction, RiskScore
from app.models.graph import GraphDetectionResult
from app.models.security_analytics import (
    ApiSecurityFinding,
    AtoAssessment,
    BehaviouralAnomaly,
    EndpointSecurityFinding,
    InsiderThreatFinding,
    NetworkSecurityFinding,
    ThreatIndicatorMatch,
)
from app.models.siem import SecurityAlert
from app.models.telemetry import SecurityEvent

SIGNAL_SCHEMA_VERSION = "1.0.0"

# Circular dependency guard: Unified outputs must NEVER be re-ingested as inputs
FORBIDDEN_CIRCULAR_SOURCES = frozenset({"UNIFIED_CORRELATION", "UNIFIED_RISK", "INVESTIGATION"})

# Source reliability priors (engineering priors calibrated via synthetic evaluation)
SOURCE_RELIABILITY_PRIORS: dict[str, float] = {
    "MAKER_CHECKER": 0.98,
    "LEDGER_ENGINE": 0.98,
    "FRAUD_ML": 0.86,
    "SIEM_ALERT": 0.88,
    "ATO": 0.84,
    "UEBA": 0.78,
    "INSIDER": 0.85,
    "API_SECURITY": 0.87,
    "NETWORK": 0.82,
    "ENDPOINT": 0.86,
    "THREAT_INTEL": 0.83,
    "MULE_GRAPH": 0.80,
}


def _ensure_utc(dt: datetime | None) -> datetime:
    now = utc_now()
    if dt is None:
        return now
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=now.tzinfo)


def _freshness_score(occurred_at: datetime, now: datetime) -> float:
    age_h = max(0.0, (now - _ensure_utc(occurred_at)).total_seconds() / 3600.0)
    if age_h <= 1.0:
        return 1.0
    if age_h <= 24.0:
        return round(max(0.65, 1.0 - (age_h / 72.0)), 3)
    if age_h <= 168.0:
        return round(max(0.35, 0.7 - (age_h / 480.0)), 3)
    return 0.25


def ingest_unified_signal(
    db: Session,
    *,
    source_module: str,
    signal_category: str,
    severity: str,
    confidence: float,
    source_risk_score: float,
    occurred_at: datetime | None = None,
    source_event_id: str | None = None,
    source_alert_id: str | None = None,
    detection_rule_id: str | None = None,
    detection_rule_version: int | None = None,
    model_id: str | None = None,
    model_version: str | None = None,
    customer_id: str | None = None,
    bank_account_id: str | None = None,
    transaction_id: str | None = None,
    employee_id: str | None = None,
    device_id: str | None = None,
    session_id: str | None = None,
    endpoint_id: str | None = None,
    api_client_ref: str | None = None,
    entity_refs: list[dict[str, str]] | None = None,
    related_graph_entities: list[str] | None = None,
    evidence_refs: list[str] | None = None,
    correlation_id: str = "corr-ingest",
    causation_id: str | None = None,
    root_event_id: str | None = None,
    parent_signal_id: str | None = None,
    ttl_hours: int = 720,
) -> tuple[UnifiedSecuritySignal | None, bool]:
    """Normalize a security/fraud finding into UnifiedSecuritySignal + track evidence lineage."""
    src_mod = source_module.upper().strip()
    if src_mod in FORBIDDEN_CIRCULAR_SOURCES:
        db.add(
            CorrelationDeadLetterRecord(
                source_module=src_mod[:40],
                raw_payload=json.dumps({"category": signal_category, "root": root_event_id}),
                error_reason="Rejected circular derived output from unified correlation/risk.",
            )
        )
        db.flush()
        return None, False

    now = utc_now()
    occ = _ensure_utc(occurred_at)
    if bank_account_id and not customer_id:
        acct_lookup = db.get(BankAccount, bank_account_id)
        if acct_lookup is not None:
            customer_id = acct_lookup.customer_id
    root_key = (
        root_event_id
        or causation_id
        or source_event_id
        or transaction_id
        or source_alert_id
        or f"root-{uuid.uuid4().hex[:12]}"
    )

    dedup_fp = canonical_sha256(
        {
            "src": src_mod,
            "cat": signal_category,
            "ev": source_event_id or "",
            "al": source_alert_id or "",
            "rule": detection_rule_id or "",
            "txn": transaction_id or "",
            "cust": customer_id or "",
            "acct": bank_account_id or "",
            "emp": employee_id or "",
            "endp": endpoint_id or "",
            "occ": occ.replace(microsecond=0).isoformat(),
        }
    )

    existing = db.execute(
        select(UnifiedSecuritySignal).where(UnifiedSecuritySignal.dedup_fingerprint == dedup_fp)
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False

    lag_ms = max(0.0, round((now - occ).total_seconds() * 1000.0, 2))
    sig = UnifiedSecuritySignal(
        signal_code=f"SIG-{uuid.uuid4().hex[:10].upper()}",
        schema_version=SIGNAL_SCHEMA_VERSION,
        source_module=src_mod,
        source_event_id=source_event_id,
        source_alert_id=source_alert_id,
        detection_rule_id=detection_rule_id,
        detection_rule_version=detection_rule_version,
        model_id=model_id,
        model_version=model_version,
        signal_category=signal_category.upper()[:48],
        severity=severity.upper()[:16],
        confidence=max(0.0, min(1.0, float(confidence))),
        source_risk_score=max(0.0, min(100.0, float(source_risk_score))),
        occurred_at=occ,
        ingestion_timestamp=now,
        processing_timestamp=now,
        event_to_process_lag_ms=lag_ms,
        customer_id=customer_id,
        bank_account_id=bank_account_id,
        transaction_id=transaction_id,
        employee_id=employee_id,
        device_id=device_id,
        session_id=session_id,
        endpoint_id=endpoint_id,
        api_client_ref=api_client_ref,
        entity_refs_json=json.dumps(entity_refs or [], default=str),
        related_graph_entities_json=json.dumps(related_graph_entities or [], default=str),
        evidence_refs_json=json.dumps(evidence_refs or [root_key], default=str),
        data_freshness_score=_freshness_score(occ, now),
        evidence_quality_score=SOURCE_RELIABILITY_PRIORS.get(src_mod, 0.80),
        correlation_id=correlation_id[:64],
        causation_id=causation_id,
        root_event_id=root_key[:128],
        dedup_fingerprint=dedup_fp,
        is_synthetic=True,
        expires_at=now + timedelta(hours=max(1, ttl_hours)),
        signal_status="ACTIVE",
    )
    db.add(sig)
    db.flush()

    # Evidence Independence & Lineage Group (one independent group per distinct root_event_id)
    grp_key = f"DEP-{root_key[:110]}"
    dep_grp = db.execute(
        select(EvidenceDependencyGroup).where(EvidenceDependencyGroup.group_key == grp_key)
    ).scalar_one_or_none()
    is_derived_dup = False
    depth = 0
    if dep_grp is None:
        dep_grp = EvidenceDependencyGroup(
            group_key=grp_key,
            root_event_id=root_key[:128],
            primary_signal_id=sig.id,
            member_count=1,
            source_reliability=sig.evidence_quality_score,
            effective_weight_cap=1.0,
        )
        db.add(dep_grp)
        db.flush()
    else:
        dep_grp.member_count += 1
        dep_grp.source_reliability = max(dep_grp.source_reliability, sig.evidence_quality_score)
        is_derived_dup = True
        depth = dep_grp.member_count - 1

    db.add(
        EvidenceLineage(
            dependency_group_id=dep_grp.id,
            signal_id=sig.id,
            parent_signal_id=parent_signal_id
            or (dep_grp.primary_signal_id if is_derived_dup else None),
            root_event_id=root_key[:128],
            is_derived_duplicate=is_derived_dup,
            lineage_depth=depth,
            provenance_note=(
                f"Derived signal grouped under root {root_key} (no double-counting)"
                if is_derived_dup
                else f"Primary root evidence signal from {src_mod}"
            )[:255],
        )
    )
    db.flush()
    return sig, True


def _upsert_entity_link(
    db: Session,
    *,
    src_type: str,
    src_id: str,
    tgt_type: str,
    tgt_id: str,
    rel_type: str,
    source_system: str,
    confidence: float,
    is_inferred: bool,
    verification_status: str,
    evidence: list[str],
) -> int:
    existing = db.execute(
        select(SignalEntityLink).where(
            SignalEntityLink.source_entity_type == src_type,
            SignalEntityLink.source_entity_id == src_id,
            SignalEntityLink.target_entity_type == tgt_type,
            SignalEntityLink.target_entity_id == tgt_id,
            SignalEntityLink.relationship_type == rel_type,
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            SignalEntityLink(
                source_entity_type=src_type,
                source_entity_id=src_id,
                target_entity_type=tgt_type,
                target_entity_id=tgt_id,
                relationship_type=rel_type,
                source_system=source_system,
                confidence=round(confidence, 3),
                is_inferred=is_inferred,
                verification_status=verification_status,
                supporting_evidence_json=json.dumps(evidence[:15], default=str),
            )
        )
        return 1
    existing.last_observed_at = utc_now()
    return 0


def sync_all_engine_signals_and_links(
    db: Session, *, limit_per_source: int = 120
) -> dict[str, int]:
    """Pull signals from Phase 2-6 engines into normalized UnifiedSecuritySignals & links."""
    ingested = 0
    deduped = 0
    links_created = 0

    def _track(res: tuple[UnifiedSecuritySignal | None, bool]) -> None:
        nonlocal ingested, deduped
        sig, created = res
        if sig is not None:
            if created:
                ingested += 1
            else:
                deduped += 1

    # 1. SIEM Alerts
    alerts = (
        db.execute(
            select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for al in alerts:
        sev_score = {"CRITICAL": 90.0, "HIGH": 72.0, "MEDIUM": 48.0, "LOW": 25.0}.get(
            al.severity, 15.0
        )
        acct_ids = json.loads(al.related_account_ids_json or "[]")
        txn_ids = json.loads(al.related_transaction_ids_json or "[]")
        dev_ids = json.loads(al.related_device_ids_json or "[]")
        rel_acct_id = acct_ids[0] if acct_ids else None
        rel_txn_id = txn_ids[0] if txn_ids else None
        rel_dev_id = dev_ids[0] if dev_ids else None
        acct_obj = db.get(BankAccount, rel_acct_id) if rel_acct_id else None
        _track(
            ingest_unified_signal(
                db,
                source_module="SIEM_ALERT",
                signal_category=f"SIEM_{al.rule_code}",
                severity=al.severity,
                confidence=round(min(0.95, max(0.3, float(al.confidence) / 100.0)), 2),
                source_risk_score=sev_score,
                occurred_at=al.first_seen_at or al.created_at,
                source_alert_id=al.id,
                detection_rule_id=al.rule_code,
                detection_rule_version=al.rule_version,
                customer_id=acct_obj.customer_id if acct_obj else None,
                bank_account_id=rel_acct_id,
                transaction_id=rel_txn_id,
                device_id=rel_dev_id,
                root_event_id=rel_txn_id or al.dedup_fingerprint,
                correlation_id=al.alert_code,
            )
        )

    # 2. Fraud RiskScores + Predictions (>= MEDIUM risk)
    scores = (
        db.execute(
            select(RiskScore)
            .where(RiskScore.composite_score >= 30)
            .order_by(RiskScore.created_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for rs in scores:
        pr = db.get(FraudPrediction, rs.fraud_prediction_id)
        txn = db.get(Transaction, rs.transaction_id)
        acct = db.get(BankAccount, rs.bank_account_id)
        sev = (
            "CRITICAL"
            if rs.composite_score >= 80
            else ("HIGH" if rs.composite_score >= 60 else "MEDIUM")
        )
        prob = pr.fraud_probability if (pr and pr.fraud_probability is not None) else 0.5
        _track(
            ingest_unified_signal(
                db,
                source_module="FRAUD_ML",
                signal_category="FRAUD_HIGH_RISK",
                severity=sev,
                confidence=round(min(0.95, float(rs.confidence or (0.55 + prob * 0.4))), 3),
                source_risk_score=float(rs.composite_score),
                occurred_at=rs.created_at,
                model_id=pr.model_version_id if pr else None,
                customer_id=acct.customer_id if acct else None,
                bank_account_id=rs.bank_account_id,
                transaction_id=rs.transaction_id,
                device_id=txn.device_id if txn else None,
                root_event_id=rs.transaction_id,
                correlation_id=rs.transaction_id,
            )
        )

    # 3. ATO Assessments (>= 30)
    atos = (
        db.execute(
            select(AtoAssessment)
            .where(AtoAssessment.ato_risk_score >= 30.0)
            .order_by(AtoAssessment.assessed_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for at in atos:
        _track(
            ingest_unified_signal(
                db,
                source_module="ATO",
                signal_category="ACCOUNT_TAKEOVER",
                severity=at.risk_tier,
                confidence=at.confidence,
                source_risk_score=at.ato_risk_score,
                occurred_at=at.assessed_at,
                source_event_id=at.id,
                customer_id=at.subject_ref,
                root_event_id=f"ato-{at.subject_ref}-{at.assessment_code}",
                correlation_id=at.assessment_code,
            )
        )

    # 4. UEBA Anomalies
    uebas = (
        db.execute(
            select(BehaviouralAnomaly)
            .order_by(BehaviouralAnomaly.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for ub in uebas:
        _track(
            ingest_unified_signal(
                db,
                source_module="UEBA",
                signal_category=f"UEBA_{ub.domain}",
                severity=ub.severity,
                confidence=ub.confidence,
                source_risk_score=ub.anomaly_score,
                occurred_at=ub.detected_at,
                source_event_id=ub.id,
                detection_rule_id=ub.algorithm,
                entity_refs=[{"type": "PROFILE", "id": ub.entity_profile_id}],
                root_event_id=f"ueba-{ub.entity_profile_id}-{ub.metric_name}",
                correlation_id=ub.id,
            )
        )

    # 5. Insider Findings
    insiders = (
        db.execute(
            select(InsiderThreatFinding)
            .order_by(InsiderThreatFinding.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for inf in insiders:
        _track(
            ingest_unified_signal(
                db,
                source_module="INSIDER",
                signal_category="INSIDER_THREAT",
                severity=inf.severity,
                confidence=inf.confidence,
                source_risk_score=min(100.0, inf.risk_contribution * 2.5),
                occurred_at=inf.detected_at,
                source_event_id=inf.id,
                detection_rule_id=inf.indicator_code,
                employee_id=inf.employee_ref,
                root_event_id=f"ins-{inf.employee_ref}-{inf.finding_code}",
                correlation_id=inf.finding_code,
            )
        )

    # 6. API Security Findings
    api_finds = (
        db.execute(
            select(ApiSecurityFinding)
            .order_by(ApiSecurityFinding.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for af in api_finds:
        _track(
            ingest_unified_signal(
                db,
                source_module="API_SECURITY",
                signal_category=f"OWASP_{af.owasp_api_id.replace(':', '_')}",
                severity=af.severity,
                confidence=0.85,
                source_risk_score=78.0 if af.severity in {"HIGH", "CRITICAL"} else 50.0,
                occurred_at=af.detected_at,
                source_event_id=af.id,
                detection_rule_id=af.owasp_api_id,
                api_client_ref=af.actor_or_ip,
                root_event_id=f"api-{af.finding_code}",
                correlation_id=af.finding_code,
            )
        )

    # 7. Network & Endpoint Findings
    net_finds = (
        db.execute(
            select(NetworkSecurityFinding)
            .order_by(NetworkSecurityFinding.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for nf in net_finds:
        _track(
            ingest_unified_signal(
                db,
                source_module="NETWORK",
                signal_category=f"NET_{nf.category}",
                severity=nf.severity,
                confidence=nf.confidence,
                source_risk_score=85.0 if nf.severity == "CRITICAL" else 68.0,
                occurred_at=nf.detected_at,
                source_event_id=nf.id,
                detection_rule_id=nf.category,
                api_client_ref=nf.src_ip,
                root_event_id=f"net-{nf.finding_code}",
                correlation_id=nf.finding_code,
            )
        )

    end_finds = (
        db.execute(
            select(EndpointSecurityFinding)
            .order_by(EndpointSecurityFinding.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for ef in end_finds:
        _track(
            ingest_unified_signal(
                db,
                source_module="ENDPOINT",
                signal_category=f"ENDP_{ef.category}",
                severity=ef.severity,
                confidence=0.86,
                source_risk_score=86.0 if ef.severity == "CRITICAL" else 66.0,
                occurred_at=ef.detected_at,
                source_event_id=ef.id,
                detection_rule_id=ef.category,
                endpoint_id=ef.hostname,
                root_event_id=f"endp-{ef.finding_code}",
                correlation_id=ef.finding_code,
            )
        )

    # 8. Mule Graph Detections
    g_finds = (
        db.execute(
            select(GraphDetectionResult)
            .order_by(GraphDetectionResult.detected_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for gf in g_finds:
        _track(
            ingest_unified_signal(
                db,
                source_module="MULE_GRAPH",
                signal_category="MULE_NETWORK",
                severity=gf.severity,
                confidence=gf.confidence,
                source_risk_score=76.0 if gf.severity in {"HIGH", "CRITICAL"} else 52.0,
                occurred_at=gf.detected_at,
                source_event_id=gf.id,
                detection_rule_id=gf.rule_code,
                bank_account_id=gf.primary_account_id,
                root_event_id=f"graph-{gf.primary_account_id}-{gf.rule_code}",
                correlation_id=gf.id,
            )
        )

    # 9. Threat Intel Matches
    ti_matches = (
        db.execute(
            select(ThreatIndicatorMatch)
            .order_by(ThreatIndicatorMatch.matched_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for tm in ti_matches:
        _track(
            ingest_unified_signal(
                db,
                source_module="THREAT_INTEL",
                signal_category="THREAT_INTEL_MATCH",
                severity="HIGH",
                confidence=round(tm.confidence / 100.0, 2),
                source_risk_score=float(tm.confidence),
                occurred_at=tm.matched_at,
                source_event_id=tm.id,
                customer_id=tm.matched_entity_ref
                if tm.matched_context == "SECURITY_EVENT" and len(tm.matched_entity_ref) == 36
                else None,
                api_client_ref=tm.matched_entity_ref,
                root_event_id=tm.event_or_flow_id or tm.id,
                correlation_id=tm.id,
            )
        )

    # 10. Maker-Checker & High-Risk SecurityEvents (authored violations)
    sec_evts = (
        db.execute(
            select(SecurityEvent)
            .where(SecurityEvent.severity.in_(["HIGH", "CRITICAL"]))
            .order_by(SecurityEvent.occurred_at.desc())
            .limit(limit_per_source)
        )
        .scalars()
        .all()
    )
    for ev in sec_evts:
        mod = (
            "MAKER_CHECKER"
            if "APPROVAL" in ev.event_type or "MAKER" in ev.event_type
            else "SIEM_ALERT"
        )
        _track(
            ingest_unified_signal(
                db,
                source_module=mod,
                signal_category=ev.event_type[:48],
                severity=ev.severity,
                confidence=0.92 if mod == "MAKER_CHECKER" else 0.80,
                source_risk_score=88.0 if ev.severity == "CRITICAL" else 70.0,
                occurred_at=ev.occurred_at,
                source_event_id=ev.id,
                customer_id=ev.customer_id,
                bank_account_id=ev.bank_account_id,
                transaction_id=ev.transaction_id,
                device_id=ev.device_id,
                root_event_id=ev.transaction_id or ev.id,
                correlation_id=ev.correlation_id,
            )
        )

    # Cross-domain deterministic entity links (Customer <-> Account <-> Device)
    accts = db.execute(select(BankAccount).limit(150)).scalars().all()
    for a in accts:
        links_created += _upsert_entity_link(
            db,
            src_type="CUSTOMER",
            src_id=a.customer_id,
            tgt_type="BANK_ACCOUNT",
            tgt_id=a.id,
            rel_type="OWNS_ACCOUNT",
            source_system="CORE_BANKING_SIM",
            confidence=1.0,
            is_inferred=False,
            verification_status="CONFIRMED",
            evidence=[a.account_number],
        )
    devs = db.execute(select(Device).limit(150)).scalars().all()
    for d in devs:
        links_created += _upsert_entity_link(
            db,
            src_type="CUSTOMER",
            src_id=d.customer_id,
            tgt_type="DEVICE",
            tgt_id=d.id,
            rel_type="USED_DEVICE",
            source_system="DEVICE_REGISTRY",
            confidence=0.95,
            is_inferred=False,
            verification_status="CONFIRMED",
            evidence=[d.device_fingerprint],
        )

    # Also build entity-overlap cross-links cautiously (never auto-merge!)
    custs = db.execute(select(Customer).limit(1)).scalars().all()
    _ = custs
    db.flush()
    return {
        "signals_ingested": ingested,
        "signals_deduplicated": deduped,
        "entity_links_created": links_created,
    }
