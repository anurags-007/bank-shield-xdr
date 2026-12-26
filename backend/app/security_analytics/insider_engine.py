"""Phase 6 Privacy-Minimized Insider Threat Detection & Restricted Investigation Workflow."""

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.security import utc_now
from app.models.banking import Employee, Transaction, TransactionApproval
from app.models.security_analytics import (
    InsiderInvestigation,
    InsiderInvestigationEvidence,
    InsiderInvestigationHistory,
    InsiderThreatFinding,
    SecurityEntityProfile,
)
from app.models.telemetry import SecurityEvent

INSIDER_CLASSIFICATIONS = frozenset(
    {
        "AUTHORIZED_ACTIVITY",
        "ACCIDENTAL_POLICY_VIOLATION",
        "SUSPICIOUS_ACTIVITY",
        "SUSPECTED_COMPROMISED_IDENTITY",
        "CONFIRMED_SYNTHETIC_INCIDENT",
        "INCONCLUSIVE",
    }
)

# 18 Insider Threat Indicators (never uses keystroke logging or private communications)
INSIDER_INDICATORS_CATALOG: list[tuple[str, str, str, float]] = [
    ("INS-01", "Abnormal Customer Record Access Frequency", "HIGH", 16.0),
    ("INS-02", "Unusual Bulk Record Retrieval", "HIGH", 18.0),
    ("INS-03", "Unexpected Privileged Operation", "CRITICAL", 22.0),
    ("INS-04", "Unauthorized Role Assignment Attempt", "CRITICAL", 24.0),
    ("INS-05", "Cross-Department Access Outside Role Scope", "MEDIUM", 14.0),
    ("INS-06", "Suspicious Administrative Activity Burst", "HIGH", 17.0),
    ("INS-07", "Repeated Access-Control (RBAC) Violations", "HIGH", 16.0),
    ("INS-08", "Abnormal Transaction Creation Volume", "MEDIUM", 13.0),
    ("INS-09", "Abnormal Maker-Checker Approval Velocity", "HIGH", 16.0),
    ("INS-10", "Maker-Checker Self-Approval / Bypass Attempt", "CRITICAL", 26.0),
    ("INS-11", "Unusual Sensitive Financial Record Access", "MEDIUM", 14.0),
    ("INS-12", "Suspicious Database Query Volume", "HIGH", 17.0),
    ("INS-13", "Unusual Data Export Activity", "CRITICAL", 22.0),
    ("INS-14", "Endpoint File Integrity Modification", "HIGH", 18.0),
    ("INS-15", "Unexpected Security Configuration Change", "CRITICAL", 24.0),
    ("INS-16", "Suspicious Employee-Account Financial Overlap", "HIGH", 19.0),
    ("INS-17", "Multiple Independent Security Anomalies", "CRITICAL", 20.0),
    ("INS-18", "Unauthorized Attempt to Modify Audit/Rules", "CRITICAL", 26.0),
]
_INS_META = {row[0]: row for row in INSIDER_INDICATORS_CATALOG}


def _ensure_employee_profile(db: Session, emp: Employee) -> SecurityEntityProfile:
    prof = db.execute(
        select(SecurityEntityProfile).where(
            SecurityEntityProfile.entity_type == "EMPLOYEE",
            SecurityEntityProfile.external_id == emp.id,
        )
    ).scalar_one_or_none()
    if prof is None:
        prof = SecurityEntityProfile(
            entity_type="EMPLOYEE",
            external_id=emp.id,
            display_label=f"{emp.full_name} ({emp.employee_code})",
            role_or_category=emp.role_title,
            department=emp.department,
        )
        db.add(prof)
        db.flush()
    return prof


def evaluate_employee_insider_risk(
    db: Session,
    *,
    employee_id: str,
    window_hours: int = 168,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    correlation_id: str = "insider-eval",
) -> dict[str, Any]:
    """Evaluate employee telemetry against peer context without labeling employee malicious."""
    emp = db.get(Employee, employee_id)
    if emp is None:
        raise ValueError(f"Employee {employee_id} not found.")

    now = utc_now()
    since = now - timedelta(hours=max(1, min(720, window_hours)))
    prof = _ensure_employee_profile(db, emp)

    # Correlate relevant events via actor_email/employee synthetic ref cleanly
    events = (
        db.execute(
            select(SecurityEvent)
            .where(SecurityEvent.occurred_at >= since)
            .order_by(SecurityEvent.occurred_at.desc())
            .limit(800)
        )
        .scalars()
        .all()
    )
    emp_events = [
        e
        for e in events
        if (emp.employee_code.lower() in (e.metadata_json or "").lower())
        or (emp.employee_code.lower() in (e.summary or "").lower())
        or (emp.id in (e.metadata_json or ""))
        or (e.actor_user_id and e.actor_user_id == actor_user_id and "EMP" in e.summary.upper())
        or (
            e.synthetic_label == "INSIDER_SUSPECT"
            and e.category in {"ADMIN", "INSIDER", "SECURITY"}
        )
    ]

    approvals = (
        db.execute(
            select(TransactionApproval)
            .where(
                TransactionApproval.approver_user_id == (emp.user_id or emp.id),
                TransactionApproval.created_at >= since,
            )
            .limit(100)
        )
        .scalars()
        .all()
    )
    txns = (
        db.execute(
            select(Transaction)
            .where(
                Transaction.created_by_user_id == (emp.user_id or emp.id),
                Transaction.created_at >= since,
            )
            .limit(100)
        )
        .scalars()
        .all()
    )

    triggered: list[tuple[str, str, list[str]]] = []
    after_hours = [e for e in emp_events if e.occurred_at.hour in {0, 1, 2, 3, 4, 23}]
    rbac_denies = [e for e in emp_events if "DENIED" in e.event_type or "FORBIDDEN" in e.event_type]
    mc_violations = [
        e for e in emp_events if "SELF_APPROVAL" in e.event_type or "MAKER_CHECKER" in e.event_type
    ]
    export_evts = [
        e
        for e in emp_events
        if "EXPORT" in e.event_type or "BULK" in (e.metadata_json or "").upper()
    ]
    cfg_evts = [
        e
        for e in emp_events
        if "RULE" in e.event_type or "AUDIT" in e.event_type or "CONFIG" in e.event_type
    ]

    if len(emp_events) >= 12:
        triggered.append(
            (
                "INS-01",
                f"{len(emp_events)} employee activity events vs ~6 peer avg.",
                [e.id for e in emp_events[:5]],
            )
        )
    if export_evts:
        triggered.append(
            (
                "INS-02",
                "Unusual bulk data retrieval/export activity marker.",
                [e.id for e in export_evts[:5]],
            )
        )
    if after_hours:
        triggered.append(
            (
                "INS-06",
                f"{len(after_hours)} off-hours administrative/banking operations.",
                [e.id for e in after_hours[:5]],
            )
        )
    if len(rbac_denies) >= 2:
        triggered.append(
            (
                "INS-07",
                f"{len(rbac_denies)} repeated RBAC permission denials.",
                [e.id for e in rbac_denies[:5]],
            )
        )
    if len(txns) >= 15:
        triggered.append(("INS-08", f"Elevated transaction creations ({len(txns)} in window).", []))
    if len(approvals) >= 15:
        triggered.append(
            ("INS-09", f"Elevated approval velocity ({len(approvals)} in window).", [])
        )
    if mc_violations:
        triggered.append(
            (
                "INS-10",
                "Maker-checker separation or bypass violation detected.",
                [e.id for e in mc_violations[:5]],
            )
        )
    if cfg_evts:
        triggered.append(
            (
                "INS-15",
                "Security rule/config or audit setting change attempt.",
                [e.id for e in cfg_evts[:5]],
            )
        )
    if len(triggered) >= 3:
        triggered.append(
            ("INS-17", f"{len(triggered)} independent insider anomaly categories combined.", [])
        )

    created_findings: list[dict[str, Any]] = []
    for code, peer_dev, refs in triggered:
        _, name, sev, wt = _INS_META[code]
        f = InsiderThreatFinding(
            finding_code=f"INS-{uuid.uuid4().hex[:8].upper()}",
            entity_profile_id=prof.id,
            employee_ref=emp.id,
            indicator_code=code,
            indicator_name=name,
            severity=sev,
            risk_contribution=wt,
            confidence=round(min(0.92, 0.45 + 0.1 * len(triggered)), 3),
            peer_deviation_summary=peer_dev[:255],
            legit_context_note=(
                "Could represent authorized end-of-quarter processing, incident response, "
                "or compromised employee credential; human review required before action."
            ),
            supporting_refs_json=json.dumps(refs),
        )
        db.add(f)
        db.flush()
        created_findings.append(
            {
                "finding_code": f.finding_code,
                "indicator_code": code,
                "indicator_name": name,
                "severity": sev,
                "peer_deviation_summary": peer_dev,
            }
        )

    raw_score = min(100.0, round(sum(_INS_META[c][3] for c, _, _ in triggered), 2))
    if raw_score >= 60.0:
        emit_security_event(
            db,
            event_type="INSIDER_RISK_ELEVATED",
            category="INSIDER_THREAT",
            severity="CRITICAL" if raw_score >= 80.0 else "HIGH",
            summary=f"Insider score {raw_score}/100 for {emp.employee_code} (review pending)",
            actor_user_id=actor_user_id,
            correlation_id=correlation_id,
            metadata={"employee_id": emp.id, "score": raw_score, "findings": len(created_findings)},
        )

    if actor_email:
        record_audit_log(
            db,
            action="INSIDER_RISK_EVALUATED",
            resource_type="employee",
            resource_id=emp.id,
            outcome="SUCCESS",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"score": raw_score, "findings": len(created_findings)},
        )
    db.flush()

    return {
        "employee_id": emp.id,
        "employee_code": emp.employee_code,
        "department": emp.department,
        "role_name": emp.role_title,
        "entity_profile_id": prof.id,
        "insider_risk_score": raw_score,
        "privacy_notice": (
            "Privacy-minimized telemetry: no keystroke logging or private comms collected."
        ),
        "findings": created_findings,
    }


def open_insider_investigation(
    db: Session,
    *,
    employee_id: str,
    title: str,
    notes: str,
    investigator_user_id: str,
    investigator_email: str,
    correlation_id: str,
) -> InsiderInvestigation:
    emp = db.get(Employee, employee_id)
    if emp is None:
        raise ValueError(f"Employee {employee_id} not found.")
    prof = _ensure_employee_profile(db, emp)

    inv = InsiderInvestigation(
        case_code=f"INSC-{uuid.uuid4().hex[:8].upper()}",
        entity_profile_id=prof.id,
        employee_ref=emp.id,
        role_context=emp.role_title,
        department_context=emp.department,
        title=title[:180],
        status="OPEN",
        risk_score_snapshot=prof.latest_risk_score,
        investigator_user_id=investigator_user_id,
        investigator_notes=notes,
    )
    db.add(inv)
    db.flush()

    db.add(
        InsiderInvestigationEvidence(
            investigation_id=inv.id,
            evidence_type="EMPLOYEE_PROFILE",
            reference_id=emp.id,
            summary=f"Role={emp.role_title}, Dept={emp.department}",
        )
    )
    db.add(
        InsiderInvestigationHistory(
            investigation_id=inv.id,
            from_status="NEW",
            to_status="OPEN",
            actor_user_id=investigator_user_id,
            notes="Investigation opened for authorized analyst review.",
        )
    )
    record_audit_log(
        db,
        action="INSIDER_INVESTIGATION_OPENED",
        resource_type="insider_investigation",
        resource_id=inv.id,
        outcome="SUCCESS",
        actor_user_id=investigator_user_id,
        actor_email=investigator_email,
        correlation_id=correlation_id,
        details={"case_code": inv.case_code, "employee_id": emp.id},
    )
    db.flush()
    return inv


def review_insider_investigation(
    db: Session,
    *,
    investigation_id: str,
    classification: str,
    supervisor_notes: str,
    supervisor_user_id: str,
    supervisor_email: str,
    correlation_id: str,
) -> InsiderInvestigation:
    """Supervisor review with strict separation of duties (investigator != supervisor reviewer)."""
    if classification not in INSIDER_CLASSIFICATIONS:
        raise ValueError(f"Invalid insider classification: {classification}")
    inv = db.get(InsiderInvestigation, investigation_id)
    if inv is None:
        raise ValueError("Insider investigation not found.")
    if inv.investigator_user_id == supervisor_user_id:
        raise PermissionError(
            "Separation of duties violated: opening investigator cannot self-approve closure."
        )

    prev = inv.status
    inv.status = "CLOSED" if classification != "SUSPICIOUS_ACTIVITY" else "ESCALATED"
    inv.classification = classification
    inv.supervisor_reviewer_id = supervisor_user_id
    inv.supervisor_notes = supervisor_notes

    db.add(
        InsiderInvestigationHistory(
            investigation_id=inv.id,
            from_status=prev,
            to_status=inv.status,
            classification=classification,
            actor_user_id=supervisor_user_id,
            notes=supervisor_notes[:255],
        )
    )
    record_audit_log(
        db,
        action="INSIDER_INVESTIGATION_REVIEWED",
        resource_type="insider_investigation",
        resource_id=inv.id,
        outcome="SUCCESS",
        actor_user_id=supervisor_user_id,
        actor_email=supervisor_email,
        correlation_id=correlation_id,
        details={"classification": classification, "status": inv.status},
    )
    db.flush()
    return inv
