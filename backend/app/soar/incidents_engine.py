"""Phase 8 Incident Response Lifecycle, SLA, Tasks, Financial Impact, RCA & PIR Engine."""

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import canonical_sha256, utc_now
from app.models.banking import BankAccount, Transaction
from app.models.correlation import (
    CyberFraudInvestigation,
    InvestigationSignal,
    UnifiedSecuritySignal,
)
from app.models.soar_forensics import (
    CorrectiveActionItem,
    Incident,
    IncidentAssignment,
    IncidentEscalation,
    IncidentImpactAssessment,
    IncidentRootCauseAnalysis,
    IncidentSlaEvent,
    IncidentSlaPolicy,
    IncidentStatusHistory,
    IncidentTask,
    IncidentTaskHistory,
    PostIncidentReview,
    ResponseNotification,
)

INCIDENT_CATEGORIES: dict[str, str] = {
    "ACCOUNT_TAKEOVER": "RS.MA",
    "TRANSACTION_FRAUD": "DE.AE",
    "MULE_ACCOUNT_ACTIVITY": "RS.AN",
    "FINANCIAL_CRIME": "RS.MI",
    "INSIDER_THREAT": "RS.AN",
    "UNAUTHORIZED_PRIVILEGED_ACCESS": "PR.AA",
    "MAKER_CHECKER_VIOLATION": "RS.MI",
    "API_SECURITY_INCIDENT": "DE.CM",
    "ENDPOINT_COMPROMISE": "RS.MI",
    "NETWORK_SECURITY_INCIDENT": "DE.AE",
    "POTENTIAL_RANSOMWARE": "RS.MI",
    "POTENTIAL_DATA_EXPOSURE": "RS.AN",
    "LEDGER_INTEGRITY_INCIDENT": "RS.MI",
    "THREAT_INTELLIGENCE_MATCH": "DE.AE",
    "SECURITY_MONITORING_DEGRADATION": "DE.CM",
    "SUPPLY_CHAIN_INCIDENT": "GV.SC",
    "MULTI_DOMAIN_CYBER_FRAUD": "RS.MA",
}

VALID_INCIDENT_STATES: frozenset[str] = frozenset(
    {
        "NEW",
        "TRIAGED",
        "DECLARED",
        "INVESTIGATING",
        "CONTAINMENT_PENDING",
        "CONTAINED",
        "ERADICATION_PENDING",
        "RECOVERY",
        "POST_INCIDENT_REVIEW",
        "RESOLVED",
        "CLOSED",
        "FALSE_POSITIVE",
        "INCONCLUSIVE",
        "ESCALATED",
        "REOPENED",
        "RESPONSE_FAILED",
        "AWAITING_EXTERNAL_TEAM",
    }
)

ALLOWED_STATE_TRANSITIONS: dict[str, set[str]] = {
    "NEW": {"TRIAGED", "DECLARED", "FALSE_POSITIVE", "ESCALATED"},
    "TRIAGED": {"DECLARED", "INVESTIGATING", "FALSE_POSITIVE", "INCONCLUSIVE", "ESCALATED"},
    "DECLARED": {
        "INVESTIGATING",
        "CONTAINMENT_PENDING",
        "ESCALATED",
        "AWAITING_EXTERNAL_TEAM",
        "FALSE_POSITIVE",
    },
    "INVESTIGATING": {
        "CONTAINMENT_PENDING",
        "CONTAINED",
        "POST_INCIDENT_REVIEW",
        "RESOLVED",
        "FALSE_POSITIVE",
        "INCONCLUSIVE",
        "ESCALATED",
        "AWAITING_EXTERNAL_TEAM",
    },
    "CONTAINMENT_PENDING": {"CONTAINED", "RESPONSE_FAILED", "ESCALATED", "INVESTIGATING"},
    "CONTAINED": {"ERADICATION_PENDING", "RECOVERY", "POST_INCIDENT_REVIEW", "ESCALATED"},
    "ERADICATION_PENDING": {"RECOVERY", "POST_INCIDENT_REVIEW", "RESPONSE_FAILED"},
    "RECOVERY": {"POST_INCIDENT_REVIEW", "RESOLVED", "RESPONSE_FAILED"},
    "POST_INCIDENT_REVIEW": {"RESOLVED", "CLOSED", "REOPENED"},
    "RESOLVED": {"POST_INCIDENT_REVIEW", "CLOSED", "REOPENED"},
    "CLOSED": {"REOPENED"},
    "FALSE_POSITIVE": {"CLOSED", "REOPENED"},
    "INCONCLUSIVE": {"CLOSED", "REOPENED", "INVESTIGATING"},
    "ESCALATED": {"INVESTIGATING", "CONTAINMENT_PENDING", "CONTAINED", "AWAITING_EXTERNAL_TEAM"},
    "REOPENED": {"INVESTIGATING", "CONTAINMENT_PENDING", "TRIAGED"},
    "RESPONSE_FAILED": {"CONTAINMENT_PENDING", "INVESTIGATING", "ESCALATED"},
    "AWAITING_EXTERNAL_TEAM": {"INVESTIGATING", "CONTAINMENT_PENDING", "RECOVERY"},
}

DEFAULT_SLA_TARGETS: list[tuple[str, int, int, int]] = [
    ("CRITICAL", 5, 15, 60),
    ("HIGH", 15, 30, 120),
    ("MEDIUM", 30, 120, 360),
    ("LOW", 120, 480, 720),
    ("INFORMATIONAL", 240, 960, 1440),
]


def _ensure_utc(dt: datetime | None) -> datetime:
    now = utc_now()
    if dt is None:
        return now
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def ensure_default_sla_policies(db: Session) -> int:
    created = 0
    for sev, ack_m, tri_m, con_m in DEFAULT_SLA_TARGETS:
        existing = db.execute(
            select(IncidentSlaPolicy).where(IncidentSlaPolicy.severity == sev)
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                IncidentSlaPolicy(
                    severity=sev,
                    ack_target_minutes=ack_m,
                    triage_target_minutes=tri_m,
                    contain_target_minutes=con_m,
                )
            )
            created += 1
    db.flush()
    return created


def emit_notification(
    db: Session,
    *,
    incident_id: str | None,
    event_type: str,
    recipient_role: str,
    title: str,
    message_redacted: str,
    dedup_scope: str,
) -> None:
    dedup_key = canonical_sha256({"inc": incident_id or "", "ev": event_type, "sc": dedup_scope})
    existing = db.execute(
        select(ResponseNotification).where(ResponseNotification.dedup_key == dedup_key)
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            ResponseNotification(
                incident_id=incident_id,
                event_type=event_type[:48],
                recipient_role=recipient_role[:48],
                title=title[:160],
                message_redacted=message_redacted[:255],
                dedup_key=dedup_key,
                sink_mode="IN_APP_LOCAL",
            )
        )


def _compute_priority(
    *,
    severity: str,
    risk_score: float,
    confidence: float,
    exposure_paise: int,
    deterministic_locked: bool,
) -> float:
    sev_base = {
        "CRITICAL": 35.0,
        "HIGH": 25.0,
        "MEDIUM": 15.0,
        "LOW": 6.0,
        "INFORMATIONAL": 2.0,
    }.get(severity.upper(), 10.0)
    exp_bonus = min(15.0, (exposure_paise / 100_000.0) * 1.5)
    lock_bonus = 12.0 if deterministic_locked else 0.0
    raw = sev_base + 0.35 * risk_score + 8.0 * confidence + exp_bonus + lock_bonus
    return round(min(100.0, max(1.0, raw)), 2)


def create_incident(
    db: Session,
    *,
    title: str,
    category: str,
    severity: str,
    primary_entity_type: str,
    primary_entity_id: str,
    summary: str,
    actor_user_id: str | None = None,
    actor_email: str = "system",
    investigation_id: str | None = None,
    unified_risk_score: float = 0.0,
    risk_confidence: float = 0.5,
    deterministic_control_locked: bool = False,
    disposition: str = "SUSPECTED",
) -> Incident:
    ensure_default_sla_policies(db)
    cat = (
        category.upper() if category.upper() in INCIDENT_CATEGORIES else "MULTI_DOMAIN_CYBER_FRAUD"
    )
    sev = severity.upper()
    if sev not in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        sev = "MEDIUM"

    # Reuse investigation metrics if promoted from Phase 7 investigation
    attempted = 0
    if investigation_id:
        inv = db.get(CyberFraudInvestigation, investigation_id)
        if inv is not None:
            unified_risk_score = max(unified_risk_score, float(inv.unified_risk_score))
            risk_confidence = max(risk_confidence, float(inv.risk_confidence))
            attempted = int(inv.estimated_exposure_paise)
            if inv.hard_control_decision == "BLOCK_BY_EXISTING_POLICY":
                deterministic_control_locked = True
                sev = "CRITICAL"

    if deterministic_control_locked and sev in {"INFORMATIONAL", "LOW", "MEDIUM"}:
        sev = "HIGH"

    sla = db.execute(
        select(IncidentSlaPolicy).where(IncidentSlaPolicy.severity == sev)
    ).scalar_one()
    now = utc_now()
    inc = Incident(
        incident_code=f"INC-{uuid.uuid4().hex[:8].upper()}",
        investigation_id=investigation_id,
        title=title[:200],
        category=cat,
        severity=sev,
        status="NEW",
        disposition=disposition[:32],
        priority_score=_compute_priority(
            severity=sev,
            risk_score=unified_risk_score,
            confidence=risk_confidence,
            exposure_paise=attempted,
            deterministic_locked=deterministic_control_locked,
        ),
        unified_risk_score=min(100.0, max(0.0, unified_risk_score)),
        risk_confidence=min(1.0, max(0.0, risk_confidence)),
        deterministic_control_locked=deterministic_control_locked,
        primary_entity_type=primary_entity_type[:32],
        primary_entity_id=primary_entity_id[:128],
        nist_csf_function=INCIDENT_CATEGORIES[cat],
        summary=summary,
        sla_ack_due_at=now + timedelta(minutes=sla.ack_target_minutes),
        sla_triage_due_at=now + timedelta(minutes=sla.triage_target_minutes),
        attempted_paise=attempted,
    )
    db.add(inc)
    db.flush()

    db.add(
        IncidentStatusHistory(
            incident_id=inc.id,
            from_status="NONE",
            to_status="NEW",
            from_severity=sev,
            to_severity=sev,
            actor_user_id=actor_user_id,
            reason="Incident created from validated detection/investigation context.",
        )
    )
    # Create baseline mandatory evidence preservation task
    db.add(
        IncidentTask(
            incident_id=inc.id,
            task_code=f"TASK-{uuid.uuid4().hex[:8].upper()}",
            category="EVIDENCE_COLLECTION",
            title="Preserve & verify forensic evidence before closure",
            priority=sev,
            is_mandatory=True,
            status="OPEN",
            required_evidence="Forensic evidence hash + timeline check",
            due_at=now + timedelta(hours=4),
        )
    )

    if sev == "CRITICAL":
        emit_notification(
            db,
            incident_id=inc.id,
            event_type="CRITICAL_INCIDENT_CREATED",
            recipient_role="soc_manager",
            title=f"Critical Incident {inc.incident_code}: {inc.title[:80]}",
            message_redacted=f"Severity CRITICAL; NIST={inc.nist_csf_function}; SLA ack 5m.",
            dedup_scope=inc.incident_code,
        )

    record_audit_log(
        db,
        action="INCIDENT_CREATED",
        resource_type="incident",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"incident_code": inc.incident_code, "severity": sev, "category": cat},
    )
    recompute_incident_financial_impact(db, incident_id=inc.id)
    db.flush()
    return inc


def recompute_incident_financial_impact(
    db: Session, *, incident_id: str
) -> IncidentImpactAssessment:
    """Compute exact integer-paise financial exposure without duplicating shared transactions."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")

    txn_ids: set[str] = set()
    acct_ids: set[str] = set()
    if inc.primary_entity_type == "BANK_ACCOUNT":
        acct_ids.add(inc.primary_entity_id)
    elif inc.primary_entity_type == "TRANSACTION":
        txn_ids.add(inc.primary_entity_id)

    if inc.investigation_id:
        sigs = (
            db.execute(
                select(UnifiedSecuritySignal)
                .join(
                    InvestigationSignal, InvestigationSignal.signal_id == UnifiedSecuritySignal.id
                )
                .where(InvestigationSignal.investigation_id == inc.investigation_id)
            )
            .scalars()
            .all()
        )
        for s in sigs:
            if s.transaction_id:
                txn_ids.add(s.transaction_id)
            if s.bank_account_id:
                acct_ids.add(s.bank_account_id)

    # Include customer transactions linked directly to primary account/entity if none via signal
    if inc.primary_entity_type == "CUSTOMER" and not txn_ids:
        cust_accts = (
            db.execute(select(BankAccount).where(BankAccount.customer_id == inc.primary_entity_id))
            .scalars()
            .all()
        )
        for a in cust_accts:
            acct_ids.add(a.id)

    txns: list[Transaction] = []
    if txn_ids:
        txns = db.execute(select(Transaction).where(Transaction.id.in_(txn_ids))).scalars().all()

    attempted = 0
    executed = 0
    pending = 0
    held = 0
    reversed_amt = 0
    for t in txns:
        amt = int(t.amount_paise)
        attempted += amt
        acct_ids.add(t.source_account_id)
        acct_ids.add(t.destination_account_id)
        if t.status == "EXECUTED":
            executed += amt
        elif t.status == "ON_HOLD":
            held += amt
        elif t.status == "REVERSED":
            reversed_amt += amt
        elif t.status in {"CREATED", "PENDING_APPROVAL", "APPROVED", "RISK_REVIEW"}:
            pending += amt

    confirmed_loss = executed if inc.disposition == "CONFIRMED_SYNTHETIC" else 0
    prevented_sim = held + pending
    recovered_sim = reversed_amt

    inc.attempted_paise = attempted
    inc.executed_paise = executed
    inc.pending_paise = pending
    inc.held_paise = held
    inc.reversed_paise = reversed_amt
    inc.confirmed_synthetic_loss_paise = confirmed_loss
    inc.simulated_prevented_loss_paise = prevented_sim
    inc.simulated_recovered_paise = recovered_sim

    existing = db.execute(
        select(IncidentImpactAssessment).where(IncidentImpactAssessment.incident_id == inc.id)
    ).scalar_one_or_none()
    rec_status = (
        "RECOVERED_SIMULATED"
        if (executed == 0 and reversed_amt > 0)
        else (
            "CONTAINED_ON_HOLD"
            if held > 0
            else ("EXPOSURE_OPEN" if executed > 0 else "NO_DIRECT_TXN")
        )
    )
    breakdown = {
        "disclaimer": (
            "Synthetic financial exposure in integer paise across distinct transaction IDs; "
            "simulated prevented loss does not represent real financial savings."
        ),
        "unique_txn_ids": sorted(txn_ids),
    }
    if existing is None:
        existing = IncidentImpactAssessment(
            incident_id=inc.id,
            unique_accounts_count=len(acct_ids),
            unique_transactions_count=len(txns),
            attempted_paise=attempted,
            executed_paise=executed,
            pending_paise=pending,
            held_paise=held,
            reversed_paise=reversed_amt,
            confirmed_synthetic_loss_paise=confirmed_loss,
            simulated_prevented_loss_paise=prevented_sim,
            simulated_recovered_paise=recovered_sim,
            network_related_exposure_paise=attempted,
            recovery_status=rec_status,
            breakdown_json=json.dumps(breakdown),
        )
        db.add(existing)
    else:
        existing.unique_accounts_count = len(acct_ids)
        existing.unique_transactions_count = len(txns)
        existing.attempted_paise = attempted
        existing.executed_paise = executed
        existing.pending_paise = pending
        existing.held_paise = held
        existing.reversed_paise = reversed_amt
        existing.confirmed_synthetic_loss_paise = confirmed_loss
        existing.simulated_prevented_loss_paise = prevented_sim
        existing.simulated_recovered_paise = recovered_sim
        existing.network_related_exposure_paise = attempted
        existing.recovery_status = rec_status
        existing.breakdown_json = json.dumps(breakdown)
        existing.computed_at = utc_now()
    db.flush()
    return existing


def transition_incident_state(
    db: Session,
    *,
    incident_id: str,
    target_status: str,
    actor_user_id: str,
    actor_email: str,
    reason: str,
    new_severity: str | None = None,
    evidence_ref: str | None = None,
    disposition: str | None = None,
    force_task_exception_reason: str | None = None,
) -> Incident:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")

    tgt = target_status.upper().strip()
    if tgt not in VALID_INCIDENT_STATES:
        raise ValueError(f"Unsupported incident status '{tgt}'.")
    if tgt != inc.status and tgt not in ALLOWED_STATE_TRANSITIONS.get(inc.status, set()):
        raise ValueError(f"Transition from '{inc.status}' to '{tgt}' is not permitted.")

    prev_status = inc.status
    prev_sev = inc.severity
    sev_to_set = prev_sev
    if new_severity:
        cand_sev = new_severity.upper().strip()
        if cand_sev not in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("Invalid severity value.")
        if inc.deterministic_control_locked and cand_sev in {"INFORMATIONAL", "LOW", "MEDIUM"}:
            raise PermissionError(
                "Cannot downgrade deterministic financial integrity incident below HIGH."
            )
        sev_to_set = cand_sev

    if tgt == "CLOSED":
        open_mandatory = (
            db.execute(
                select(IncidentTask).where(
                    IncidentTask.incident_id == inc.id,
                    IncidentTask.is_mandatory.is_(True),
                    IncidentTask.status.notin_(["COMPLETED", "VERIFIED"]),
                )
            )
            .scalars()
            .all()
        )
        if open_mandatory and not force_task_exception_reason:
            raise ValueError(
                f"Cannot close incident with {len(open_mandatory)} incomplete mandatory tasks."
            )
        inc.closed_at = utc_now()

    now = utc_now()
    if tgt == "TRIAGED" and inc.triaged_at is None:
        inc.triaged_at = now
        if inc.acknowledged_at is None:
            inc.acknowledged_at = now
    elif tgt == "DECLARED":
        if inc.declared_at is None:
            inc.declared_at = now
        inc.declared_by_user_id = inc.declared_by_user_id or actor_user_id
        if inc.acknowledged_at is None:
            inc.acknowledged_at = now
    elif tgt == "CONTAINED" and inc.contained_at is None:
        inc.contained_at = now
    elif tgt == "RECOVERY" and inc.recovered_at is None:
        inc.recovered_at = now
    elif tgt == "RESOLVED" and inc.resolved_at is None:
        inc.resolved_at = now
    elif tgt == "REOPENED":
        inc.closed_at = None

    inc.status = tgt
    inc.severity = sev_to_set
    if disposition:
        inc.disposition = disposition[:32]
    inc.priority_score = _compute_priority(
        severity=sev_to_set,
        risk_score=inc.unified_risk_score,
        confidence=inc.risk_confidence,
        exposure_paise=inc.attempted_paise,
        deterministic_locked=inc.deterministic_control_locked,
    )

    # Honest SLA evaluation (never fabricate durations when timestamps don't exist)
    sla = db.execute(
        select(IncidentSlaPolicy).where(IncidentSlaPolicy.severity == sev_to_set)
    ).scalar_one_or_none()
    if sla is not None and inc.acknowledged_at is not None:
        ack_mins = max(
            0.0,
            (_ensure_utc(inc.acknowledged_at) - _ensure_utc(inc.created_at)).total_seconds() / 60.0,
        )
        breached = ack_mins > sla.ack_target_minutes
        db.add(
            IncidentSlaEvent(
                incident_id=inc.id,
                metric_name="TIME_TO_ACKNOWLEDGE",
                target_minutes=sla.ack_target_minutes,
                actual_minutes=round(ack_mins, 2),
                is_breached=breached,
            )
        )
        if breached:
            emit_notification(
                db,
                incident_id=inc.id,
                event_type="SLA_BREACH",
                recipient_role="soc_manager",
                title=f"SLA Breach on {inc.incident_code}",
                message_redacted=(
                    f"Ack time {ack_mins:.1f}m exceeded {sla.ack_target_minutes}m target."
                ),
                dedup_scope=f"{inc.incident_code}-ack",
            )

    db.add(
        IncidentStatusHistory(
            incident_id=inc.id,
            from_status=prev_status,
            to_status=tgt,
            from_severity=prev_sev,
            to_severity=sev_to_set,
            actor_user_id=actor_user_id,
            reason=(force_task_exception_reason or reason)[:255],
            evidence_ref=evidence_ref,
        )
    )
    record_audit_log(
        db,
        action="INCIDENT_TRANSITIONED",
        resource_type="incident",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"from": prev_status, "to": tgt, "severity": sev_to_set},
    )
    db.flush()
    return inc


def assign_incident(
    db: Session,
    *,
    incident_id: str,
    assigned_to_user_id: str,
    assigned_by_user_id: str,
    assigned_by_email: str,
    reason: str,
) -> Incident:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    inc.assigned_to_user_id = assigned_to_user_id
    if inc.acknowledged_at is None:
        inc.acknowledged_at = utc_now()
    db.add(
        IncidentAssignment(
            incident_id=inc.id,
            assigned_to_user_id=assigned_to_user_id,
            assigned_by_user_id=assigned_by_user_id,
            reason=reason[:255],
        )
    )
    emit_notification(
        db,
        incident_id=inc.id,
        event_type="INCIDENT_ASSIGNED",
        recipient_role="soc_analyst_l3",
        title=f"Assigned Incident {inc.incident_code}",
        message_redacted=f"Incident {inc.incident_code} assigned ({inc.severity}).",
        dedup_scope=f"{inc.incident_code}-{assigned_to_user_id}",
    )
    record_audit_log(
        db,
        action="INCIDENT_ASSIGNED",
        resource_type="incident",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=assigned_by_user_id,
        actor_email=assigned_by_email,
        details={"assigned_to_user_id": assigned_to_user_id},
    )
    db.flush()
    return inc


def escalate_incident(
    db: Session,
    *,
    incident_id: str,
    escalated_to_role: str,
    actor_user_id: str,
    actor_email: str,
    reason: str,
) -> IncidentEscalation:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    esc = IncidentEscalation(
        incident_id=inc.id,
        escalated_to_role=escalated_to_role[:48],
        escalated_by_user_id=actor_user_id,
        reason=reason[:255],
    )
    db.add(esc)
    emit_notification(
        db,
        incident_id=inc.id,
        event_type="INCIDENT_ESCALATED",
        recipient_role=escalated_to_role[:48],
        title=f"Escalated {inc.incident_code} to {escalated_to_role}",
        message_redacted=reason[:255],
        dedup_scope=f"{inc.incident_code}-{escalated_to_role}-{uuid.uuid4().hex[:6]}",
    )
    record_audit_log(
        db,
        action="INCIDENT_ESCALATED",
        resource_type="incident",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"escalated_to_role": escalated_to_role},
    )
    db.flush()
    return esc


def create_incident_task(
    db: Session,
    *,
    incident_id: str,
    category: str,
    title: str,
    priority: str = "MEDIUM",
    is_mandatory: bool = True,
    required_evidence: str = "",
    due_hours: int = 8,
    actor_user_id: str,
) -> IncidentTask:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    task = IncidentTask(
        incident_id=inc.id,
        task_code=f"TASK-{uuid.uuid4().hex[:8].upper()}",
        category=category[:48],
        title=title[:180],
        priority=priority[:16],
        is_mandatory=is_mandatory,
        status="OPEN",
        required_evidence=required_evidence[:255],
        due_at=utc_now() + timedelta(hours=due_hours),
    )
    db.add(task)
    db.flush()
    db.add(
        IncidentTaskHistory(
            task_id=task.id,
            from_status="NONE",
            to_status="OPEN",
            actor_user_id=actor_user_id,
            note="Task created.",
        )
    )
    db.flush()
    return task


def update_incident_task(
    db: Session,
    *,
    task_id: str,
    status: str,
    actor_user_id: str,
    notes: str = "",
) -> IncidentTask:
    task = db.get(IncidentTask, task_id)
    if task is None:
        raise ValueError("Task not found.")
    tgt = status.upper().strip()
    if tgt not in {"OPEN", "IN_PROGRESS", "COMPLETED", "VERIFIED", "CANCELLED"}:
        raise ValueError("Invalid task status.")
    prev = task.status
    task.status = tgt
    if notes:
        task.notes = notes
    if tgt in {"COMPLETED", "VERIFIED"}:
        task.completed_at = utc_now()
    if tgt == "VERIFIED":
        task.verified_by_user_id = actor_user_id
    db.add(
        IncidentTaskHistory(
            task_id=task.id,
            from_status=prev,
            to_status=tgt,
            actor_user_id=actor_user_id,
            note=notes[:255] or f"Task moved to {tgt}",
        )
    )
    db.flush()
    return task


def upsert_root_cause_analysis(
    db: Session,
    *,
    incident_id: str,
    initial_detection_source: str,
    confirmed_root_cause: str,
    suspected_root_cause: str,
    contributing_factors: list[str],
    control_failures: list[str],
    five_whys: list[str],
    corrective_actions: list[str],
    actor_user_id: str,
) -> IncidentRootCauseAnalysis:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    existing = db.execute(
        select(IncidentRootCauseAnalysis).where(IncidentRootCauseAnalysis.incident_id == inc.id)
    ).scalar_one_or_none()
    if existing is None:
        existing = IncidentRootCauseAnalysis(
            incident_id=inc.id,
            initial_detection_source=initial_detection_source[:64],
            confirmed_root_cause=confirmed_root_cause,
            suspected_root_cause=suspected_root_cause,
            contributing_factors_json=json.dumps(contributing_factors),
            control_failures_json=json.dumps(control_failures),
            five_whys_json=json.dumps(five_whys),
            corrective_actions_json=json.dumps(corrective_actions),
            author_user_id=actor_user_id,
        )
        db.add(existing)
    else:
        existing.initial_detection_source = initial_detection_source[:64]
        existing.confirmed_root_cause = confirmed_root_cause
        existing.suspected_root_cause = suspected_root_cause
        existing.contributing_factors_json = json.dumps(contributing_factors)
        existing.control_failures_json = json.dumps(control_failures)
        existing.five_whys_json = json.dumps(five_whys)
        existing.corrective_actions_json = json.dumps(corrective_actions)
        existing.author_user_id = actor_user_id
    db.flush()
    return existing


def submit_post_incident_review(
    db: Session,
    *,
    incident_id: str,
    what_happened: str,
    what_worked: str,
    what_failed: str,
    lessons_learned: list[dict[str, str]],
    supervisor_reviewer_id: str,
    approved_for_tuning: bool = False,
) -> PostIncidentReview:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    existing = db.execute(
        select(PostIncidentReview).where(PostIncidentReview.incident_id == inc.id)
    ).scalar_one_or_none()
    if existing is None:
        existing = PostIncidentReview(
            incident_id=inc.id,
            what_happened=what_happened,
            what_worked=what_worked,
            what_failed=what_failed,
            lessons_learned_json=json.dumps(lessons_learned),
            supervisor_reviewer_id=supervisor_reviewer_id,
            approved_for_tuning=approved_for_tuning,
        )
        db.add(existing)
    else:
        existing.what_happened = what_happened
        existing.what_worked = what_worked
        existing.what_failed = what_failed
        existing.lessons_learned_json = json.dumps(lessons_learned)
        existing.supervisor_reviewer_id = supervisor_reviewer_id
        existing.approved_for_tuning = approved_for_tuning

    for item in lessons_learned:
        db.add(
            CorrectiveActionItem(
                incident_id=inc.id,
                target_domain=str(item.get("target_domain") or "SIEM")[:48],
                recommendation=str(item.get("recommendation") or "Review control threshold")[:255],
                status="OPEN",
            )
        )
    inc.supervisor_reviewer_id = supervisor_reviewer_id
    db.flush()
    return existing


def generate_banking_communication_draft(
    db: Session, *, incident_id: str, audience: str
) -> dict[str, Any]:
    """Generate a draft-only redacted banking stakeholder / compliance notification template."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")
    aud = audience.upper().strip()
    reg_note = (
        "DRAFT ONLY: Applicable RBI cyber-incident / CERT-In reporting obligations and timelines "
        "(e.g., CERT-In 2022 6-hour directions where applicable, or RBI Master Directions) "
        "must be independently verified by an authorized Compliance Officer before submission."
    )
    return {
        "draft_status": "DRAFT_REQUIRES_HUMAN_APPROVAL",
        "audience": aud,
        "incident_code": inc.incident_code,
        "severity": inc.severity,
        "disposition": inc.disposition,
        "subject": f"[SIMULATED LAB DRAFT] {inc.incident_code} — {inc.title}",
        "body": (
            f"Summary: {inc.summary or inc.title}\n"
            f"Affected Synthetic Entity: {inc.primary_entity_type}:{inc.primary_entity_id}\n"
            f"Unified Risk Score: {inc.unified_risk_score:.1f}/100 "
            f"(confidence {inc.risk_confidence:.2f})\n"
            f"Attempted Exposure (Simulated): {inc.attempted_paise} paise | "
            f"Held (Simulated): {inc.held_paise} paise\n"
            f"Status: {inc.status} (NIST CSF 2.0 {inc.nist_csf_function})\n"
            f"Disclaimer: Simulated laboratory incident; no real customers impacted.\n"
        ),
        "regulatory_note": reg_note,
        "auto_send_permitted": False,
    }
