"""Phase 5 Mule Investigations, AML Case Workflow & Simulated SAR/STR Report Generator."""

import json
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.rbac import AuthenticatedPrincipal
from app.core.security import canonical_sha256, utc_now
from app.models.banking import BankAccount, Transaction
from app.models.graph import (
    AmlCase,
    AmlCaseEvidence,
    AmlCaseHistory,
    AmlCaseNote,
    GraphDetectionResult,
    GraphEntity,
    MuleInvestigation,
    MuleInvestigationEntity,
    SimulatedAmlReport,
)

REPORT_DISCLAIMER = "SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION"


def create_mule_investigation(
    db: Session,
    *,
    title: str,
    primary_account_id: str | None,
    summary: str,
    entity_ids: list[str],
    principal: AuthenticatedPrincipal,
    ip_address: str = "127.0.0.1",
) -> MuleInvestigation:
    code = f"MULE-INV-{uuid.uuid4().hex[:8].upper()}"
    inv = MuleInvestigation(
        investigation_code=code,
        title=title[:160],
        primary_account_id=primary_account_id,
        status="OPEN",
        priority="HIGH",
        assigned_to_user_id=principal.user.id,
        notes_json="[]",
        summary=summary,
        created_by_user_id=principal.user.id,
    )
    db.add(inv)
    db.flush()
    for eid in entity_ids[:50]:
        if db.get(GraphEntity, eid) is not None:
            db.add(MuleInvestigationEntity(investigation_id=inv.id, entity_id=eid))

    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="MULE_INVESTIGATION_CREATED",
        resource_type="mule_investigation",
        resource_id=inv.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        details={"code": code, "entity_count": len(entity_ids)},
    )
    db.commit()
    db.refresh(inv)
    return inv


def create_aml_case(
    db: Session,
    *,
    title: str,
    primary_account_id: str | None,
    priority: str,
    risk_score: float,
    findings_summary: str,
    alternative_explanations: str,
    principal: AuthenticatedPrincipal,
    ip_address: str = "127.0.0.1",
) -> AmlCase:
    acct = db.get(BankAccount, primary_account_id) if primary_account_id else None
    code = f"AML-{utc_now().strftime('%Y')}-{uuid.uuid4().hex[:6].upper()}"
    case = AmlCase(
        case_code=code,
        title=title[:180],
        primary_account_id=acct.id if acct else None,
        primary_customer_id=acct.customer_id if acct else None,
        status="NEW",
        priority=priority,
        risk_score=float(risk_score),
        findings_summary=findings_summary,
        alternative_explanations=alternative_explanations,
        created_by_user_id=principal.user.id,
    )
    db.add(case)
    db.flush()
    db.add(
        AmlCaseHistory(
            case_id=case.id,
            from_status="NONE",
            to_status="NEW",
            actor_user_id=principal.user.id,
            reason="AML investigation case opened",
        )
    )

    # Auto-attach related GraphDetectionResults as SHA-256 verified evidence snapshots
    if acct:
        dets = (
            db.execute(
                select(GraphDetectionResult).where(
                    GraphDetectionResult.primary_account_id == acct.id
                )
            )
            .scalars()
            .all()
        )
        for d in dets[:10]:
            payload = {
                "rule_code": d.rule_code,
                "category": d.category,
                "severity": d.severity,
                "confidence": d.confidence,
                "indicators": json.loads(d.risk_indicators_json),
            }
            db.add(
                AmlCaseEvidence(
                    case_id=case.id,
                    evidence_type="GRAPH_DETECTION",
                    reference_id=d.id,
                    sha256_hash=canonical_sha256(payload),
                    summary=f"{d.rule_code}: {d.category} ({d.severity})",
                    payload_json=json.dumps(payload, sort_keys=True),
                    added_by_user_id=principal.user.id,
                )
            )

    emit_security_event(
        db,
        event_type="AML_REVIEW_REQUIRED",
        category="AML_INTELLIGENCE",
        severity="HIGH" if priority in {"HIGH", "CRITICAL"} else "MEDIUM",
        summary=f"AML case {code} created for investigation",
        actor_user_id=principal.user.id,
        bank_account_id=acct.id if acct else None,
        metadata={"case_code": code, "risk_score": risk_score},
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="AML_CASE_CREATED",
        resource_type="aml_case",
        resource_id=case.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        details={"case_code": code},
    )
    db.commit()
    db.refresh(case)
    return case


def transition_aml_case(
    db: Session,
    *,
    case: AmlCase,
    action: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    assignee_user_id: str | None = None,
    ip_address: str = "127.0.0.1",
) -> AmlCase:
    prev = case.status
    if action == "assign":
        case.assigned_to_user_id = assignee_user_id or principal.user.id
        case.status = "INVESTIGATING" if prev == "NEW" else prev
    elif action == "escalate":
        case.status = "ESCALATED"
    elif action == "submit_review":
        case.status = "PENDING_REVIEW"
    elif action == "approve":
        if "aml:review" not in principal.permissions:
            raise PermissionError("aml:review permission required to approve AML case closure.")
        if case.created_by_user_id == principal.user.id and "soc_manager" not in principal.roles:
            raise PermissionError("Case creator cannot self-approve AML case closure.")
        case.status = "APPROVED"
        case.reviewed_by_user_id = principal.user.id
    elif action == "close":
        if "aml:review" not in principal.permissions:
            raise PermissionError("aml:review permission required to close AML case.")
        case.status = "CLOSED"
        case.reviewed_by_user_id = principal.user.id
    elif action == "reopen":
        if "aml:review" not in principal.permissions:
            raise PermissionError("aml:review permission required to reopen AML case.")
        case.status = "REOPENED"
    else:
        raise ValueError(f"Unsupported AML transition action: {action}")

    db.add(
        AmlCaseHistory(
            case_id=case.id,
            from_status=prev,
            to_status=case.status,
            actor_user_id=principal.user.id,
            reason=reason[:255],
        )
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action=f"AML_CASE_{action.upper()}",
        resource_type="aml_case",
        resource_id=case.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        details={"from": prev, "to": case.status, "reason": reason},
    )
    db.commit()
    db.refresh(case)
    return case


def generate_simulated_aml_report(
    db: Session,
    *,
    case: AmlCase,
    principal: AuthenticatedPrincipal,
    ip_address: str = "127.0.0.1",
) -> SimulatedAmlReport:
    """Generate a clearly watermarked simulated SAR/STR case report (not for filing)."""
    notes = (
        db.execute(
            select(AmlCaseNote)
            .where(AmlCaseNote.case_id == case.id)
            .order_by(AmlCaseNote.created_at)
        )
        .scalars()
        .all()
    )
    evidences = (
        db.execute(select(AmlCaseEvidence).where(AmlCaseEvidence.case_id == case.id))
        .scalars()
        .all()
    )
    hist = (
        db.execute(
            select(AmlCaseHistory)
            .where(AmlCaseHistory.case_id == case.id)
            .order_by(AmlCaseHistory.created_at)
        )
        .scalars()
        .all()
    )
    txns: list[dict[str, Any]] = []
    if case.primary_account_id:
        trows = (
            db.execute(
                select(Transaction)
                .where(
                    (Transaction.source_account_id == case.primary_account_id)
                    | (Transaction.destination_account_id == case.primary_account_id)
                )
                .order_by(Transaction.created_at.desc())
                .limit(20)
            )
            .scalars()
            .all()
        )
        txns = [
            {
                "txn_reference": t.txn_reference,
                "channel": t.channel,
                "amount_paise": t.amount_paise,
                "currency": t.currency,
                "status": t.status,
            }
            for t in trows
        ]

    payload = {
        "disclaimer": REPORT_DISCLAIMER,
        "regulatory_submission_allowed": False,
        "case_code": case.case_code,
        "title": case.title,
        "status": case.status,
        "priority": case.priority,
        "risk_score": case.risk_score,
        "primary_synthetic_account_id": case.primary_account_id,
        "findings_summary": case.findings_summary,
        "legitimate_alternative_explanations": case.alternative_explanations,
        "related_transactions": txns,
        "evidence_items": [
            {
                "type": e.evidence_type,
                "ref": e.reference_id,
                "sha256": e.sha256_hash,
                "summary": e.summary,
            }
            for e in evidences
        ],
        "analyst_notes": [
            {"author": n.author_email, "note": n.note, "at": n.created_at.isoformat()}
            for n in notes
        ],
        "audit_history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "reason": h.reason,
                "at": h.created_at.isoformat(),
            }
            for h in hist
        ],
        "generated_by": principal.user.email,
        "generated_at": utc_now().isoformat(),
    }

    report = SimulatedAmlReport(
        report_code=f"SIM-SAR-{uuid.uuid4().hex[:8].upper()}",
        case_id=case.id,
        disclaimer=REPORT_DISCLAIMER,
        report_json=json.dumps(payload, indent=2, sort_keys=True),
        report_sha256=canonical_sha256(payload),
        generated_by_user_id=principal.user.id,
    )
    db.add(report)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="SIMULATED_AML_REPORT_GENERATED",
        resource_type="simulated_aml_report",
        resource_id=report.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        details={"case_code": case.case_code, "disclaimer": REPORT_DISCLAIMER},
    )
    db.commit()
    db.refresh(report)
    return report
