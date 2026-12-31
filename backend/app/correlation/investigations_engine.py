"""Phase 7 Consolidated Investigations, Evidence Graph, Exposure & Threat Hunting."""

import json
import re
import time
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import canonical_sha256, utc_now
from app.correlation.unified_risk_engine import compute_unified_risk_and_confidence
from app.models.banking import BankAccount, Customer, Employee, Transaction
from app.models.correlation import (
    CorrelationMatch,
    CorrelationMatchSignal,
    CyberFraudInvestigation,
    FinancialExposureAssessment,
    InvestigationEntity,
    InvestigationEvidence,
    InvestigationNote,
    InvestigationRelationship,
    InvestigationSignal,
    InvestigationStatusHistory,
    InvestigationTimeline,
    SavedHuntQuery,
    SignalEntityLink,
    UnifiedSecuritySignal,
)

VALID_INVESTIGATION_STATES = frozenset(
    {
        "NEW",
        "ASSIGNED",
        "INVESTIGATING",
        "PENDING_REVIEW",
        "ESCALATED",
        "RESOLVED",
        "CLOSED",
        "REOPENED",
    }
)
VALID_INVESTIGATION_CLASSIFICATIONS = frozenset(
    {
        "TRUE_POSITIVE",
        "FALSE_POSITIVE",
        "BENIGN_POSITIVE",
        "CONFIRMED_SYNTHETIC_FRAUD",
        "CONFIRMED_SYNTHETIC_SECURITY_INCIDENT",
        "INCONCLUSIVE",
        "INSUFFICIENT_TELEMETRY",
    }
)


def _compute_exact_exposure(
    db: Session,
    *,
    investigation_id: str,
    signals: list[UnifiedSecuritySignal],
) -> FinancialExposureAssessment:
    """Compute exact integer-paise financial exposure without double-counting transactions."""
    unique_txn_ids: set[str] = {s.transaction_id for s in signals if s.transaction_id}
    unique_acct_ids: set[str] = {s.bank_account_id for s in signals if s.bank_account_id}
    cust_ids: set[str] = {s.customer_id for s in signals if s.customer_id}

    if cust_ids:
        cust_accts = (
            db.execute(select(BankAccount).where(BankAccount.customer_id.in_(cust_ids)))
            .scalars()
            .all()
        )
        for a in cust_accts:
            unique_acct_ids.add(a.id)

    total_susp_paise = 0
    executed_paise = 0
    pending_paise = 0
    held_paise = 0
    reversed_paise = 0

    if unique_txn_ids:
        txns = (
            db.execute(select(Transaction).where(Transaction.id.in_(unique_txn_ids)))
            .scalars()
            .all()
        )
        for t in txns:
            amt = int(t.amount_paise)
            total_susp_paise += amt
            if t.status == "EXECUTED":
                executed_paise += amt
            elif t.status in {"CREATED", "PENDING_APPROVAL", "APPROVED", "RISK_REVIEW"}:
                pending_paise += amt
            elif t.status == "ON_HOLD":
                held_paise += amt
            if t.reversed_by_txn_id or t.is_reversal:
                reversed_paise += amt
            unique_acct_ids.add(t.source_account_id)

    rel_bal_paise = 0
    if unique_acct_ids:
        accts = (
            db.execute(select(BankAccount).where(BankAccount.id.in_(unique_acct_ids)))
            .scalars()
            .all()
        )
        rel_bal_paise = sum(int(a.balance_paise) for a in accts)

    existing = db.execute(
        select(FinancialExposureAssessment).where(
            FinancialExposureAssessment.investigation_id == investigation_id
        )
    ).scalar_one_or_none()
    if existing is None:
        existing = FinancialExposureAssessment(investigation_id=investigation_id)
        db.add(existing)

    existing.total_suspicious_paise = total_susp_paise
    existing.executed_paise = executed_paise
    existing.pending_paise = pending_paise
    existing.held_paise = held_paise
    existing.reversed_paise = reversed_paise
    existing.related_balance_paise = rel_bal_paise
    existing.graph_connected_paise = 0
    existing.unique_account_count = len(unique_acct_ids)
    existing.unique_txn_count = len(unique_txn_ids)
    existing.txn_ids_json = json.dumps(sorted(unique_txn_ids))
    existing.computed_at = utc_now()
    db.flush()
    return existing


def _populate_timeline_and_entities(
    db: Session,
    *,
    inv: CyberFraudInvestigation,
    signals: list[UnifiedSecuritySignal],
) -> None:
    """Populate chronological timeline (activity sequence reconstruction) & linked entities."""
    existing_sig_ids = {
        x.signal_id
        for x in db.execute(
            select(InvestigationSignal).where(InvestigationSignal.investigation_id == inv.id)
        )
        .scalars()
        .all()
    }
    existing_entities = {
        (e.entity_type, e.entity_id)
        for e in db.execute(
            select(InvestigationEntity).where(InvestigationEntity.investigation_id == inv.id)
        )
        .scalars()
        .all()
    }
    stage_map = {
        "ATO": ("IDENTITY_ANOMALY", "T1078"),
        "UEBA": ("BEHAVIOURAL_DEVIATION", "T1078"),
        "SIEM_ALERT": ("SECURITY_CONTROL_ALERT", "T1078"),
        "FRAUD_ML": ("FINANCIAL_TRANSFER_RISK", None),
        "MULE_GRAPH": ("NETWORK_FUNDS_FLOW", None),
        "INSIDER": ("PRIVILEGED_OPERATOR_ANOMALY", "T1078.003"),
        "MAKER_CHECKER": ("CONTROL_POLICY_VIOLATION", None),
        "API_SECURITY": ("API_EXPLOITATION_OR_ENUM", "T1190"),
        "ENDPOINT": ("HOST_EXECUTION_OR_FIM", "T1059"),
        "NETWORK": ("NETWORK_C2_OR_EXFIL", "T1071"),
        "THREAT_INTEL": ("THREAT_INTEL_CORROBORATION", "T1071"),
    }

    for s in sorted(
        signals,
        key=lambda x: (
            x.occurred_at if x.occurred_at.tzinfo is not None else x.occurred_at.replace(tzinfo=UTC)
        ),
    ):
        if s.id not in existing_sig_ids:
            db.add(InvestigationSignal(investigation_id=inv.id, signal_id=s.id))
            stage, mitre = stage_map.get(s.source_module, ("SECURITY_SIGNAL", None))
            ent_ref = (
                s.customer_id
                or s.bank_account_id
                or s.employee_id
                or s.endpoint_id
                or s.api_client_ref
                or "entity"
            )
            db.add(
                InvestigationTimeline(
                    investigation_id=inv.id,
                    occurred_at=s.occurred_at,
                    source_module=s.source_module,
                    entity_ref=ent_ref,
                    stage_label=stage,
                    is_inferred_stage=False,
                    observed_activity=(
                        f"[{s.source_module}] {s.signal_category} (score={s.source_risk_score})"
                    ),
                    confidence=s.confidence,
                    mitre_technique=mitre,
                    rule_ref=s.detection_rule_id or s.model_id,
                    evidence_ref=s.root_event_id,
                )
            )
            ev_sum = f"{s.source_module}: {s.signal_category} ({s.severity})"
            db.add(
                InvestigationEvidence(
                    investigation_id=inv.id,
                    evidence_type=s.source_module[:32],
                    reference_id=s.signal_code,
                    root_event_id=s.root_event_id,
                    summary=ev_sum[:255],
                    sha256_hash=canonical_sha256({"sig": s.signal_code, "root": s.root_event_id}),
                )
            )
            existing_sig_ids.add(s.id)

        # Entities
        ent_candidates: list[tuple[str, str, str]] = []
        if s.customer_id:
            c = db.get(Customer, s.customer_id)
            ent_candidates.append(("CUSTOMER", s.customer_id, c.full_name if c else s.customer_id))
        if s.bank_account_id:
            a = db.get(BankAccount, s.bank_account_id)
            ent_candidates.append(
                ("BANK_ACCOUNT", s.bank_account_id, a.account_number if a else s.bank_account_id)
            )
        if s.transaction_id:
            ent_candidates.append(("TRANSACTION", s.transaction_id, f"TXN:{s.transaction_id[:12]}"))
        if s.employee_id:
            e = db.get(Employee, s.employee_id)
            ent_candidates.append(("EMPLOYEE", s.employee_id, e.full_name if e else s.employee_id))
        if s.device_id:
            ent_candidates.append(("DEVICE", s.device_id, f"DEV:{s.device_id[:12]}"))
        if s.endpoint_id:
            ent_candidates.append(("ENDPOINT", s.endpoint_id, s.endpoint_id))

        for etype, eid, lbl in ent_candidates:
            if (etype, eid) not in existing_entities:
                existing_entities.add((etype, eid))
                db.add(
                    InvestigationEntity(
                        investigation_id=inv.id,
                        entity_type=etype,
                        entity_id=eid,
                        label=lbl[:160],
                        role_in_case="PRIMARY"
                        if (etype == inv.primary_entity_type and eid == inv.primary_entity_id)
                        else "RELATED",
                    )
                )
    db.flush()


def consolidate_matches_into_investigations(db: Session) -> dict[str, int]:
    """Group CorrelationMatches by primary entity into consolidated investigations."""
    open_matches = (
        db.execute(select(CorrelationMatch).order_by(CorrelationMatch.matched_at.desc()).limit(500))
        .scalars()
        .all()
    )
    by_entity: dict[tuple[str, str], list[CorrelationMatch]] = {}
    for m in open_matches:
        by_entity.setdefault((m.primary_entity_type, m.primary_entity_id), []).append(m)

    created = 0
    updated = 0
    consolidated_alerts = 0

    for (etype, eid), matches in by_entity.items():
        match_ids = [m.id for m in matches]
        sig_ids = [
            ms.signal_id
            for ms in db.execute(
                select(CorrelationMatchSignal).where(CorrelationMatchSignal.match_id.in_(match_ids))
            )
            .scalars()
            .all()
        ]
        sigs = (
            db.execute(select(UnifiedSecuritySignal).where(UnifiedSecuritySignal.id.in_(sig_ids)))
            .scalars()
            .all()
            if sig_ids
            else []
        )
        if not sigs:
            continue

        fp = canonical_sha256({"inv_etype": etype, "inv_eid": eid})
        inv = db.execute(
            select(CyberFraudInvestigation).where(
                CyberFraudInvestigation.correlation_fingerprint == fp
            )
        ).scalar_one_or_none()

        if inv is None:
            inv = CyberFraudInvestigation(
                investigation_code=f"INV7-{uuid.uuid4().hex[:8].upper()}",
                title=f"Correlated Cyber-Fraud Case: {etype} {eid[:16]}",
                category=matches[0].rule_code,
                severity=matches[0].severity,
                unified_risk_score=0.0,
                risk_confidence=0.0,
                confidence_tier="LOW",
                status="NEW",
                primary_entity_type=etype,
                primary_entity_id=eid,
                correlation_fingerprint=fp,
            )
            db.add(inv)
            db.flush()
            db.add(
                InvestigationStatusHistory(
                    investigation_id=inv.id,
                    from_status="NONE",
                    to_status="NEW",
                    actor_user_id="correlation-engine",
                    reason="Consolidated correlated cross-domain matches.",
                )
            )
            created += 1
        else:
            updated += 1

        _populate_timeline_and_entities(db, inv=inv, signals=sigs)
        risk_res = compute_unified_risk_and_confidence(
            db, entity_type=etype, entity_id=eid, signals=sigs, investigation_id=inv.id
        )
        exposure = _compute_exact_exposure(db, investigation_id=inv.id, signals=sigs)

        inv.unified_risk_score = risk_res["unified_risk_score"]
        inv.risk_confidence = risk_res["confidence_score"]
        inv.confidence_tier = risk_res["confidence_tier"]
        inv.severity = risk_res["risk_tier"]
        inv.independent_groups_count = risk_res["independent_evidence_groups"]
        inv.duplicate_alerts_consolidated = risk_res["duplicate_evidence_removed"]
        inv.estimated_exposure_paise = exposure.total_suspicious_paise
        inv.hard_control_decision = risk_res["hard_control_decision"]
        inv.soar_recommendations_json = json.dumps(risk_res["soar_recommendations"])
        inv.priority_score = round(
            (inv.unified_risk_score * 0.65)
            + (inv.risk_confidence * 20.0)
            + min(15.0, exposure.total_suspicious_paise / 1_000_000.0),
            2,
        )
        consolidated_alerts += inv.duplicate_alerts_consolidated

        for m in matches:
            m.investigation_id = inv.id

    db.flush()
    return {
        "investigations_created": created,
        "investigations_updated": updated,
        "duplicates_consolidated": consolidated_alerts,
    }


def build_investigation_evidence_graph(
    db: Session,
    *,
    investigation_id: str,
    max_nodes: int = 80,
) -> dict[str, Any]:
    """Build bounded Cytoscape evidence graph distinguishing observed vs inferred edges."""
    inv = db.get(CyberFraudInvestigation, investigation_id)
    if inv is None:
        raise ValueError("Investigation not found.")

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    inv_nid = f"INV:{inv.id}"
    nodes[inv_nid] = {
        "data": {
            "id": inv_nid,
            "label": inv.investigation_code,
            "node_type": "INVESTIGATION",
            "risk_score": inv.unified_risk_score,
        }
    }

    entities = (
        db.execute(
            select(InvestigationEntity)
            .where(InvestigationEntity.investigation_id == inv.id)
            .limit(max_nodes // 2)
        )
        .scalars()
        .all()
    )
    for e in entities:
        nid = f"{e.entity_type}:{e.entity_id}"
        if nid not in nodes:
            nodes[nid] = {
                "data": {
                    "id": nid,
                    "label": e.label,
                    "node_type": e.entity_type,
                    "role": e.role_in_case,
                }
            }
        edges.append(
            {
                "data": {
                    "id": f"e-{uuid.uuid4().hex[:8]}",
                    "source": nid,
                    "target": inv_nid,
                    "relationship": "BELONGS_TO_INVESTIGATION",
                    "observed": True,
                }
            }
        )

    sigs = (
        db.execute(
            select(UnifiedSecuritySignal)
            .join(InvestigationSignal, InvestigationSignal.signal_id == UnifiedSecuritySignal.id)
            .where(InvestigationSignal.investigation_id == inv.id)
            .limit(max_nodes // 2)
        )
        .scalars()
        .all()
    )
    for s in sigs:
        if len(nodes) >= max_nodes:
            break
        snid = f"SIG:{s.id}"
        nodes[snid] = {
            "data": {
                "id": snid,
                "label": f"{s.source_module}:{s.signal_category}",
                "node_type": s.source_module,
                "severity": s.severity,
            }
        }
        edges.append(
            {
                "data": {
                    "id": f"e-{uuid.uuid4().hex[:8]}",
                    "source": snid,
                    "target": inv_nid,
                    "relationship": "SUPPORTED_BY_EVIDENCE",
                    "observed": True,
                }
            }
        )

    # Add cross-domain SignalEntityLinks (observed vs inferred clearly tagged!)
    ent_ids = [e.entity_id for e in entities]
    if ent_ids:
        links = (
            db.execute(
                select(SignalEntityLink)
                .where(SignalEntityLink.source_entity_id.in_(ent_ids))
                .limit(40)
            )
            .scalars()
            .all()
        )
        for lk in links:
            s_nid = f"{lk.source_entity_type}:{lk.source_entity_id}"
            t_nid = f"{lk.target_entity_type}:{lk.target_entity_id}"
            if s_nid in nodes and t_nid in nodes:
                edges.append(
                    {
                        "data": {
                            "id": f"e-{uuid.uuid4().hex[:8]}",
                            "source": s_nid,
                            "target": t_nid,
                            "relationship": lk.relationship_type,
                            "observed": not lk.is_inferred,
                            "confidence": lk.confidence,
                        }
                    }
                )

    return {
        "investigation_id": inv.id,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "bounded_max_nodes": max_nodes,
        "elements": {"nodes": list(nodes.values()), "edges": edges},
        "disclaimer": (
            "Connected graph nodes do not imply causation without independent corroboration."
        ),
    }


def merge_investigations(
    db: Session,
    *,
    source_id: str,
    target_id: str,
    reason: str,
    actor_user_id: str,
    actor_email: str,
) -> CyberFraudInvestigation:
    if source_id == target_id:
        raise ValueError("Cannot merge an investigation into itself.")
    src = db.get(CyberFraudInvestigation, source_id)
    tgt = db.get(CyberFraudInvestigation, target_id)
    if src is None or tgt is None:
        raise ValueError("Source or target investigation not found.")

    # Preserve signals, evidence, entities, notes cleanly inside target
    src_sigs = (
        db.execute(
            select(InvestigationSignal).where(InvestigationSignal.investigation_id == src.id)
        )
        .scalars()
        .all()
    )
    tgt_sig_ids = {
        x.signal_id
        for x in db.execute(
            select(InvestigationSignal).where(InvestigationSignal.investigation_id == tgt.id)
        )
        .scalars()
        .all()
    }
    sigs_to_recompute: list[UnifiedSecuritySignal] = []
    for ss in src_sigs:
        if ss.signal_id not in tgt_sig_ids:
            db.add(InvestigationSignal(investigation_id=tgt.id, signal_id=ss.signal_id))
        sig_obj = db.get(UnifiedSecuritySignal, ss.signal_id)
        if sig_obj:
            sigs_to_recompute.append(sig_obj)

    for ev in (
        db.execute(
            select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == src.id)
        )
        .scalars()
        .all()
    ):
        db.add(
            InvestigationEvidence(
                investigation_id=tgt.id,
                evidence_type=ev.evidence_type,
                reference_id=ev.reference_id,
                root_event_id=ev.root_event_id,
                summary=f"[Merged from {src.investigation_code}] {ev.summary}"[:255],
                sha256_hash=ev.sha256_hash,
            )
        )
    for note in (
        db.execute(select(InvestigationNote).where(InvestigationNote.investigation_id == src.id))
        .scalars()
        .all()
    ):
        db.add(
            InvestigationNote(
                investigation_id=tgt.id,
                author_user_id=note.author_user_id,
                author_email=note.author_email,
                note=f"[Merged from {src.investigation_code}] {note.note}",
            )
        )

    db.add(
        InvestigationRelationship(
            source_investigation_id=src.id,
            target_investigation_id=tgt.id,
            relationship_type="MERGED_INTO",
            actor_user_id=actor_user_id,
            reason=reason[:255],
        )
    )
    prev_status = src.status
    src.status = "CLOSED"
    src.classification = "MERGED"
    db.add(
        InvestigationStatusHistory(
            investigation_id=src.id,
            from_status=prev_status,
            to_status="CLOSED",
            classification="MERGED",
            actor_user_id=actor_user_id,
            reason=f"Merged into {tgt.investigation_code}: {reason}"[:255],
        )
    )

    if sigs_to_recompute:
        all_tgt_sigs = (
            db.execute(
                select(UnifiedSecuritySignal)
                .join(
                    InvestigationSignal, InvestigationSignal.signal_id == UnifiedSecuritySignal.id
                )
                .where(InvestigationSignal.investigation_id == tgt.id)
            )
            .scalars()
            .all()
        )
        exposure = _compute_exact_exposure(db, investigation_id=tgt.id, signals=all_tgt_sigs)
        tgt.estimated_exposure_paise = exposure.total_suspicious_paise

    record_audit_log(
        db,
        action="INVESTIGATION_MERGED",
        resource_type="cyber_fraud_investigation",
        resource_id=tgt.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={
            "source": src.investigation_code,
            "target": tgt.investigation_code,
            "reason": reason,
        },
    )
    db.flush()
    return tgt


def split_investigation(
    db: Session,
    *,
    source_id: str,
    signal_ids: list[str],
    title: str,
    reason: str,
    actor_user_id: str,
    actor_email: str,
) -> CyberFraudInvestigation:
    src = db.get(CyberFraudInvestigation, source_id)
    if src is None:
        raise ValueError("Source investigation not found.")
    sigs = (
        db.execute(select(UnifiedSecuritySignal).where(UnifiedSecuritySignal.id.in_(signal_ids)))
        .scalars()
        .all()
    )
    if not sigs:
        raise ValueError("No valid signals supplied for split.")

    new_inv = CyberFraudInvestigation(
        investigation_code=f"INV7-{uuid.uuid4().hex[:8].upper()}",
        title=title[:200],
        category=src.category,
        severity=src.severity,
        unified_risk_score=src.unified_risk_score,
        risk_confidence=src.risk_confidence,
        confidence_tier=src.confidence_tier,
        status="NEW",
        primary_entity_type=src.primary_entity_type,
        primary_entity_id=src.primary_entity_id,
        correlation_fingerprint=canonical_sha256(
            {"split": src.id, "ts": utc_now().isoformat(), "sigs": signal_ids}
        ),
    )
    db.add(new_inv)
    db.flush()
    _populate_timeline_and_entities(db, inv=new_inv, signals=sigs)
    exposure = _compute_exact_exposure(db, investigation_id=new_inv.id, signals=sigs)
    new_inv.estimated_exposure_paise = exposure.total_suspicious_paise
    db.add(
        InvestigationRelationship(
            source_investigation_id=new_inv.id,
            target_investigation_id=src.id,
            relationship_type="SPLIT_FROM",
            actor_user_id=actor_user_id,
            reason=reason[:255],
        )
    )
    record_audit_log(
        db,
        action="INVESTIGATION_SPLIT",
        resource_type="cyber_fraud_investigation",
        resource_id=new_inv.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"parent": src.investigation_code, "child": new_inv.investigation_code},
    )
    db.flush()
    return new_inv


_ALLOWED_HUNT_FIELDS = frozenset(
    {
        "source",
        "source_module",
        "severity",
        "category",
        "entity",
        "customer_id",
        "account_id",
        "transaction_id",
        "employee_id",
        "endpoint_id",
        "rule",
        "risk",
        "risk_score",
        "signal_code",
    }
)
_CLAUSE_RE = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)\s*(!=|>=|<=|=|>|<)\s*"?([^"\s]+)"?$')


def _parse_restricted_hunt_query(raw_query: str) -> tuple[str, list[dict[str, Any]]]:
    """Parse restricted structured hunt grammar without SQL or arbitrary code execution."""
    q = raw_query.strip()
    if len(q) > 512:
        raise ValueError("Search expression exceeds maximum length of 512 characters.")
    if any(tok in q.lower() for tok in (";", "--", "/*", "*/", "eval(", "exec(", "union ")):
        raise ValueError("Disallowed syntax token detected in restricted hunt expression.")

    # Split top-level OR vs AND linearly (fixed-width lookarounds avoid quadratic backtracking)
    if re.search(r"(?<=\s)OR(?=\s)", q, re.IGNORECASE):
        mode = "OR"
        parts = re.split(r"(?<=\s)OR(?=\s)", q, flags=re.IGNORECASE)
    else:
        mode = "AND"
        parts = re.split(r"(?<=\s)AND(?=\s)", q, flags=re.IGNORECASE)

    tokens = [p.strip() for p in parts if p.strip()]
    if len(tokens) > 12:
        raise ValueError("Restricted hunt query exceeds maximum of 12 clauses.")

    clauses: list[dict[str, Any]] = []
    for tok in tokens:
        m = _CLAUSE_RE.match(tok)
        if m:
            field = m.group(1).lower()
            op = m.group(2)
            val = m.group(3)
            if field not in _ALLOWED_HUNT_FIELDS:
                raise ValueError(f"Unsupported hunt field '{field}'.")
            if field in {"risk", "risk_score"} or op in {">", "<", ">=", "<="}:
                try:
                    num = float(val)
                except ValueError as exc:
                    raise ValueError(f"Numeric value required for comparison '{tok}'.") from exc
                clauses.append({"kind": "num", "field": field, "op": op, "val": num})
            else:
                clauses.append({"kind": "str", "field": field, "op": op, "val": val.lower()})
        else:
            if any(ch in tok for ch in ("(", ")", "{", "}", "$", "|")):
                raise ValueError(f"Unsupported grammar token in '{tok}'.")
            clauses.append({"kind": "text", "val": tok.strip('"').lower()})
    return mode, clauses


def _signal_matches_clause(s: UnifiedSecuritySignal, clause: dict[str, Any]) -> bool:
    if clause["kind"] == "text":
        hay = " ".join(
            filter(
                None,
                [
                    s.signal_code,
                    s.source_module,
                    s.signal_category,
                    s.severity,
                    s.customer_id,
                    s.bank_account_id,
                    s.transaction_id,
                    s.employee_id,
                    s.device_id,
                    s.endpoint_id,
                    s.api_client_ref,
                    s.detection_rule_id,
                ],
            )
        ).lower()
        return clause["val"] in hay

    field = clause["field"]
    op = clause["op"]
    if clause["kind"] == "num":
        if field not in {"risk", "risk_score"}:
            return False
        lhs = float(s.source_risk_score or 0.0)
        rhs = float(clause["val"])
        if op == "=":
            return lhs == rhs
        if op == "!=":
            return lhs != rhs
        if op == ">=":
            return lhs >= rhs
        if op == "<=":
            return lhs <= rhs
        if op == ">":
            return lhs > rhs
        return lhs < rhs

    mapping = {
        "source": s.source_module,
        "source_module": s.source_module,
        "severity": s.severity,
        "category": s.signal_category,
        "customer_id": s.customer_id or "",
        "account_id": s.bank_account_id or "",
        "transaction_id": s.transaction_id or "",
        "employee_id": s.employee_id or "",
        "endpoint_id": s.endpoint_id or "",
        "rule": s.detection_rule_id or "",
        "signal_code": s.signal_code or "",
        "entity": " ".join(
            filter(
                None,
                [
                    s.customer_id,
                    s.bank_account_id,
                    s.transaction_id,
                    s.employee_id,
                    s.endpoint_id,
                ],
            )
        ),
    }
    lhs_str = str(mapping.get(field, "")).lower()
    rhs_str = str(clause["val"]).lower()
    if rhs_str.endswith("*"):
        matched = lhs_str.startswith(rhs_str[:-1])
    elif field == "entity":
        matched = rhs_str in lhs_str
    else:
        matched = lhs_str == rhs_str
    return (not matched) if op == "!=" else matched


def execute_threat_hunting_search(
    db: Session,
    *,
    entity_query: str | None = None,
    structured_query: str | None = None,
    source_module: str | None = None,
    severity: str | None = None,
    min_risk_score: float | None = None,
    from_iso: str | None = None,
    to_iso: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Bounded cross-domain threat hunting search (no raw SQL or unbounded queries)."""
    t0 = time.perf_counter()
    bounded_lim = max(1, min(100, limit))
    stmt = select(UnifiedSecuritySignal).order_by(UnifiedSecuritySignal.occurred_at.desc())
    if source_module:
        stmt = stmt.where(UnifiedSecuritySignal.source_module == source_module.upper())
    if severity:
        stmt = stmt.where(UnifiedSecuritySignal.severity == severity.upper())
    if min_risk_score is not None:
        stmt = stmt.where(UnifiedSecuritySignal.source_risk_score >= float(min_risk_score))
    if from_iso:
        try:
            dt_from = datetime.fromisoformat(from_iso.replace("Z", "+00:00"))
            stmt = stmt.where(UnifiedSecuritySignal.occurred_at >= dt_from)
        except ValueError as exc:
            raise ValueError("Invalid from_iso timestamp.") from exc
    if to_iso:
        try:
            dt_to = datetime.fromisoformat(to_iso.replace("Z", "+00:00"))
            stmt = stmt.where(UnifiedSecuritySignal.occurred_at <= dt_to)
        except ValueError as exc:
            raise ValueError("Invalid to_iso timestamp.") from exc

    parsed_mode = "AND"
    parsed_clauses: list[dict[str, Any]] = []
    if structured_query and structured_query.strip():
        parsed_mode, parsed_clauses = _parse_restricted_hunt_query(structured_query)

    rows = db.execute(stmt.limit(500)).scalars().all()
    if entity_query:
        q = entity_query.strip().lower()
        rows = [
            s
            for s in rows
            if q
            in " ".join(
                filter(
                    None,
                    [
                        s.signal_code,
                        s.customer_id,
                        s.bank_account_id,
                        s.transaction_id,
                        s.employee_id,
                        s.device_id,
                        s.endpoint_id,
                        s.api_client_ref,
                        s.detection_rule_id,
                        s.signal_category,
                    ],
                )
            ).lower()
        ]
    if parsed_clauses:
        if parsed_mode == "OR":
            rows = [s for s in rows if any(_signal_matches_clause(s, c) for c in parsed_clauses)]
        else:
            rows = [s for s in rows if all(_signal_matches_clause(s, c) for c in parsed_clauses)]

    total_matched = len(rows)
    hits = rows[:bounded_lim]

    sev_counts = Counter(s.severity for s in rows)
    mod_counts = Counter(s.source_module for s in rows)
    cat_counts = Counter(s.signal_category for s in rows)
    bucket_counts: Counter[str] = Counter()
    for s in rows:
        ts = s.occurred_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        bucket_counts[ts.strftime("%m-%d %H:00")] += 1
    histogram = [
        {"label": lbl, "count": cnt} for lbl, cnt in sorted(bucket_counts.items())[-16:]
    ]

    inv_rows = (
        db.execute(
            select(CyberFraudInvestigation)
            .order_by(CyberFraudInvestigation.priority_score.desc())
            .limit(25)
        )
        .scalars()
        .all()
    )
    inv_filter = (entity_query or structured_query or "").strip().lower()
    if inv_filter and "=" not in inv_filter:
        inv_rows = [
            i
            for i in inv_rows
            if inv_filter in i.primary_entity_id.lower() or inv_filter in i.title.lower()
        ]

    return {
        "signals_matched": [
            {
                "id": s.id,
                "signal_code": s.signal_code,
                "source_module": s.source_module,
                "category": s.signal_category,
                "severity": s.severity,
                "source_risk_score": s.source_risk_score,
                "customer_id": s.customer_id,
                "bank_account_id": s.bank_account_id,
                "transaction_id": s.transaction_id,
                "employee_id": s.employee_id,
                "endpoint_id": s.endpoint_id,
                "root_event_id": s.root_event_id,
                "occurred_at": s.occurred_at.isoformat(),
            }
            for s in hits
        ],
        "related_investigations": [
            {
                "id": i.id,
                "investigation_code": i.investigation_code,
                "title": i.title,
                "severity": i.severity,
                "unified_risk_score": i.unified_risk_score,
                "status": i.status,
            }
            for i in inv_rows[:20]
        ],
        "total_matched": total_matched,
        "query_time_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "grammar_notice": (
            "Restricted BANK-SHIELD hunt grammar (field=val, !=, >=, <=, AND/OR; not Splunk SPL)."
        ),
        "histogram_buckets": histogram,
        "field_stats": {
            "by_severity": [{"label": k, "value": v} for k, v in sev_counts.most_common(6)],
            "by_source_module": [{"label": k, "value": v} for k, v in mod_counts.most_common(6)],
            "by_category": [{"label": k, "value": v} for k, v in cat_counts.most_common(6)],
        },
        "saved_queries_count": int(
            db.execute(select(func.count()).select_from(SavedHuntQuery)).scalar_one()
        ),
    }
