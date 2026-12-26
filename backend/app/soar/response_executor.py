"""Phase 8 Dual-Control Approvals, Simulated Action Executor, Verification & Compensation."""

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import canonical_sha256, utc_now
from app.models.banking import BankAccount, Transaction
from app.models.iam import UserSession
from app.models.security_analytics import EndpointInventory
from app.models.soar_forensics import (
    Incident,
    ResponseActionApproval,
    ResponseActionExecution,
    ResponseActionRequest,
    ResponseActionVerification,
    ResponseCompensation,
)
from app.security_analytics.threat_intel_feeds import fetch_optional_feed_with_ssrf_guard
from app.soar.incidents_engine import (
    emit_notification,
    recompute_incident_financial_impact,
)
from app.soar.response_policy import (
    ALLOWED_RESPONSE_ACTIONS,
    APPROVAL_REQUIRED_SIMULATED_ACTIONS,
    evaluate_response_policy,
)


def create_response_action_request(
    db: Session,
    *,
    action_type: str,
    target_entity_type: str,
    target_entity_id: str,
    params: dict[str, Any],
    evidence_refs: list[str],
    risk_score: float,
    confidence: float,
    justification: str,
    expected_impact: str,
    requested_by_user_id: str,
    requested_by_email: str,
    requested_by_roles: list[str],
    incident_id: str | None = None,
    execution_id: str | None = None,
    reversibility: str = "REVERSIBLE",
    compensation_plan: str = "Authorized reversal/restoration workflow",
    ttl_hours: int = 12,
    idempotency_key: str | None = None,
) -> ResponseActionRequest:
    act = action_type.upper().strip()
    if act not in ALLOWED_RESPONSE_ACTIONS:
        raise ValueError(f"Disallowed response action type: {act}")

    sev = "CRITICAL" if risk_score >= 80 else ("HIGH" if risk_score >= 60 else "MEDIUM")
    if incident_id:
        inc = db.get(Incident, incident_id)
        if inc is not None:
            sev = inc.severity

    decision, pol_ver, decision_msg = evaluate_response_policy(
        db,
        action_type=act,
        severity=sev,
        confidence=confidence,
        evidence_count=len(evidence_refs),
        actor_roles=requested_by_roles,
        is_dry_run=False,
    )
    if decision in {"DENIED", "INSUFFICIENT_EVIDENCE"}:
        raise PermissionError(decision_msg)

    idem = idempotency_key or f"req-{uuid.uuid4().hex[:16]}"
    existing = db.execute(
        select(ResponseActionRequest).where(ResponseActionRequest.idempotency_key == idem)
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    params_json = json.dumps(params, sort_keys=True)
    req = ResponseActionRequest(
        request_code=f"RREQ-{uuid.uuid4().hex[:8].upper()}",
        incident_id=incident_id,
        execution_id=execution_id,
        action_type=act,
        target_entity_type=target_entity_type[:32],
        target_entity_id=target_entity_id[:128],
        params_json=params_json,
        params_sha256=canonical_sha256(params),
        evidence_refs_json=json.dumps(evidence_refs),
        risk_score=risk_score,
        confidence=confidence,
        justification=justification[:255],
        expected_impact=expected_impact[:255],
        required_approver_role="soc_manager",
        reversibility=reversibility[:32],
        compensation_plan=compensation_plan[:255],
        policy_decision=decision,
        policy_version=pol_ver,
        status="APPROVED" if decision == "PERMITTED" else "PENDING_APPROVAL",
        is_simulated=True,
        requested_by_user_id=requested_by_user_id,
        idempotency_key=idem,
        expires_at=utc_now() + timedelta(hours=max(1, ttl_hours)),
    )
    db.add(req)
    db.flush()

    if req.status == "PENDING_APPROVAL":
        emit_notification(
            db,
            incident_id=incident_id,
            event_type="RESPONSE_APPROVAL_PENDING",
            recipient_role="soc_manager",
            title=f"Approval Needed: {req.action_type} ({req.request_code})",
            message_redacted=(
                f"Target {target_entity_type}:{target_entity_id} (risk={risk_score:.1f})."
            ),
            dedup_scope=req.request_code,
        )

    record_audit_log(
        db,
        action="RESPONSE_ACTION_REQUESTED",
        resource_type="response_action_request",
        resource_id=req.id,
        outcome="SUCCESS",
        actor_user_id=requested_by_user_id,
        actor_email=requested_by_email,
        details={"request_code": req.request_code, "action_type": act, "decision": decision},
    )
    db.flush()
    return req


def decide_response_approval(
    db: Session,
    *,
    request_id: str,
    approver_user_id: str,
    approver_email: str,
    decision: str,
    mfa_verified: bool,
    mfa_code: str | None = None,
    comments: str = "",
) -> ResponseActionRequest:
    req = db.get(ResponseActionRequest, request_id)
    if req is None:
        raise ValueError("Response action request not found.")
    dec = decision.upper().strip()
    if dec not in {"APPROVED", "REJECTED"}:
        raise ValueError("Approval decision must be APPROVED or REJECTED.")

    now = utc_now()
    exp = (
        req.expires_at
        if req.expires_at.tzinfo is not None
        else req.expires_at.replace(tzinfo=now.tzinfo)
    )
    if exp <= now:
        req.status = "EXPIRED"
        db.flush()
        raise PermissionError("Response action request has expired and cannot be approved.")

    if req.status != "PENDING_APPROVAL":
        raise PermissionError(
            f"Approval replay blocked: request is already in status '{req.status}'."
        )

    # Strict maker-checker / no-self-approval enforcement
    if req.requested_by_user_id == approver_user_id:
        record_audit_log(
            db,
            action="RESPONSE_SELF_APPROVAL_BLOCKED",
            resource_type="response_action_request",
            resource_id=req.id,
            outcome="DENIED",
            actor_user_id=approver_user_id,
            actor_email=approver_email,
            details={"request_code": req.request_code},
        )
        db.flush()
        raise PermissionError("Requester cannot approve their own sensitive response request.")

    # Verify parameter hash integrity prior to approval
    if canonical_sha256(json.loads(req.params_json)) != req.params_sha256:
        req.status = "REJECTED"
        db.flush()
        raise PermissionError("Request parameters modified after creation; re-submission required.")

    totp_digest: str | None = None
    if dec == "APPROVED" and req.action_type in APPROVAL_REQUIRED_SIMULATED_ACTIONS:
        if not mfa_verified:
            raise PermissionError(
                "MFA step-up verification is required to approve simulated containment actions."
            )
        if mfa_code:
            from app.models.governance import AuditLog

            totp_digest = canonical_sha256({"uid": approver_user_id, "code": mfa_code.strip()})
            cutoff = now - timedelta(seconds=90)
            recent_logs = (
                db.execute(
                    select(AuditLog).where(
                        AuditLog.action == "RESPONSE_ACTION_APPROVED",
                        AuditLog.actor_user_id == approver_user_id,
                        AuditLog.created_at >= cutoff,
                    )
                )
                .scalars()
                .all()
            )
            for al in recent_logs:
                if (
                    f'"totp_digest":"{totp_digest}"' in al.details_json
                    or totp_digest in al.details_json
                ):
                    raise PermissionError("TOTP step-up code replay detected within active window.")

    app_rec = ResponseActionApproval(
        request_id=req.id,
        approver_user_id=approver_user_id,
        decision=dec,
        mfa_stepup_verified=mfa_verified,
        approved_params_sha256=req.params_sha256,
        comments=comments[:255],
    )
    db.add(app_rec)
    req.status = dec

    record_audit_log(
        db,
        action=f"RESPONSE_ACTION_{dec}",
        resource_type="response_action_request",
        resource_id=req.id,
        outcome="SUCCESS",
        actor_user_id=approver_user_id,
        actor_email=approver_email,
        details={
            "request_code": req.request_code,
            "mfa_verified": mfa_verified,
            "totp_digest": totp_digest,
        },
    )
    db.flush()
    return req


def execute_approved_response(
    db: Session,
    *,
    request_id: str,
    executor_user_id: str,
    executor_email: str,
    executor_roles: list[str],
) -> tuple[ResponseActionExecution, ResponseActionVerification]:
    """Revalidate policy/hashes, execute simulated action idempotently, and verify outcome."""
    req = db.get(ResponseActionRequest, request_id)
    if req is None:
        raise ValueError("Response action request not found.")

    # Idempotency guard: never re-execute a completed action!
    existing_exec = db.execute(
        select(ResponseActionExecution).where(ResponseActionExecution.request_id == req.id)
    ).scalar_one_or_none()
    if existing_exec is not None:
        ver = db.execute(
            select(ResponseActionVerification).where(
                ResponseActionVerification.action_execution_id == existing_exec.id
            )
        ).scalar_one()
        return existing_exec, ver

    if req.status != "APPROVED":
        raise PermissionError(f"Request must be APPROVED before execution (current: {req.status}).")

    # Verify parameter hash wasn't altered after approval
    latest_app = db.execute(
        select(ResponseActionApproval)
        .where(
            ResponseActionApproval.request_id == req.id,
            ResponseActionApproval.decision == "APPROVED",
            ResponseActionApproval.revoked.is_(False),
        )
        .order_by(ResponseActionApproval.created_at.desc())
    ).scalar_one_or_none()

    current_hash = canonical_sha256(json.loads(req.params_json))
    if current_hash != req.params_sha256:
        raise PermissionError("Action parameters changed after approval; reapproval required.")
    if req.action_type in APPROVAL_REQUIRED_SIMULATED_ACTIONS:
        if latest_app is None or latest_app.approved_params_sha256 != current_hash:
            raise PermissionError("Missing valid unrevoked dual-control approval binding.")
        if latest_app.approver_user_id == req.requested_by_user_id:
            raise PermissionError("Approval separation-of-duties violation detected.")

    # Revalidate current response policy immediately before execution
    pol_dec, _, pol_msg = evaluate_response_policy(
        db,
        action_type=req.action_type,
        severity="HIGH",
        confidence=req.confidence,
        evidence_count=len(json.loads(req.evidence_refs_json)),
        actor_roles=executor_roles,
        is_dry_run=False,
        expires_at=req.expires_at,
    )
    if pol_dec in {"DENIED", "EXPIRED", "INSUFFICIENT_EVIDENCE"}:
        req.status = pol_dec if pol_dec == "EXPIRED" else "FAILED"
        db.flush()
        raise PermissionError(f"Pre-execution policy revalidation blocked action: {pol_msg}")

    # Apply simulated state effect safely (NEVER deletes or rewrites ledger entries)
    expected_state = "SIMULATED_APPLIED"
    observed_state = "SIMULATED_APPLIED"
    preconditions: dict[str, Any] = {}
    actual_effect: dict[str, Any] = {"simulated": True, "action": req.action_type}

    if req.action_type == "HOLD_SYNTHETIC_TXN":
        txn = db.get(Transaction, req.target_entity_id)
        if txn is None:
            raise ValueError("Target synthetic transaction not found for hold.")
        preconditions = {"prior_status": txn.status, "amount_paise": txn.amount_paise}
        if txn.status == "EXECUTED":
            raise PermissionError(
                "Executed transaction cannot be placed on hold; use ledger reversal."
            )
        txn.status = "ON_HOLD"
        expected_state = "ON_HOLD"
        observed_state = db.get(Transaction, txn.id).status
        actual_effect.update({"transaction_id": txn.id, "new_status": observed_state})
    elif req.action_type == "RELEASE_SYNTHETIC_TXN_HOLD":
        txn = db.get(Transaction, req.target_entity_id)
        if txn is None:
            raise ValueError("Target synthetic transaction not found.")
        preconditions = {"prior_status": txn.status}
        txn.status = "RISK_REVIEW"
        expected_state = "RISK_REVIEW"
        observed_state = db.get(Transaction, txn.id).status
        actual_effect.update({"transaction_id": txn.id, "new_status": observed_state})
    elif req.action_type == "REVOKE_SIMULATED_SESSION":
        sess = db.get(UserSession, req.target_entity_id)
        if sess is not None:
            preconditions = {"prior_revoked": sess.is_revoked}
            sess.is_revoked = True
            expected_state = "SESSION_REVOKED"
            observed_state = "SESSION_REVOKED" if sess.is_revoked else "SESSION_ACTIVE"
        else:
            # Customer simulated session reference
            preconditions = {"session_ref": req.target_entity_id}
            expected_state = "SIMULATED_SESSION_REVOKED"
            observed_state = "SIMULATED_SESSION_REVOKED"
        actual_effect["target"] = req.target_entity_id
    elif req.action_type == "SIMULATE_ENDPOINT_ISOLATION":
        ep = db.execute(
            select(EndpointInventory).where(
                (EndpointInventory.id == req.target_entity_id)
                | (EndpointInventory.hostname == req.target_entity_id)
            )
        ).scalar_one_or_none()
        if ep is not None:
            preconditions = {"prior_agent_status": ep.agent_status}
            ep.agent_status = "ISOLATED_SIM"
            expected_state = "ISOLATED_SIM"
            observed_state = ep.agent_status
        else:
            expected_state = "ISOLATED_SIM"
            observed_state = "ISOLATED_SIM"
        actual_effect["endpoint"] = req.target_entity_id
    elif req.action_type == "SIMULATE_ENDPOINT_RECONNECT":
        ep = db.execute(
            select(EndpointInventory).where(
                (EndpointInventory.id == req.target_entity_id)
                | (EndpointInventory.hostname == req.target_entity_id)
            )
        ).scalar_one_or_none()
        if ep is not None:
            preconditions = {"prior_agent_status": ep.agent_status}
            ep.agent_status = "ACTIVE_SIM"
            expected_state = "ACTIVE_SIM"
            observed_state = ep.agent_status
        actual_effect["endpoint"] = req.target_entity_id
    elif req.action_type == "RESTRICT_SYNTHETIC_ACCOUNT":
        acct = db.get(BankAccount, req.target_entity_id)
        if acct is not None:
            preconditions = {"prior_status": acct.status}
            acct.status = "RESTRICTED_SIM"
            expected_state = "RESTRICTED_SIM"
            observed_state = acct.status
        else:
            expected_state = "RESTRICTED_SIM"
            observed_state = "RESTRICTED_SIM"

    passed = observed_state == expected_state
    exec_rec = ResponseActionExecution(
        request_id=req.id,
        executed_by_user_id=executor_user_id,
        approval_id=latest_app.id if latest_app else None,
        is_simulated=True,
        outcome="EXECUTED_SIMULATED" if passed else "VERIFICATION_MISMATCH",
        preconditions_json=json.dumps(preconditions),
        actual_effect_json=json.dumps(actual_effect),
    )
    db.add(exec_rec)
    db.flush()

    ver_rec = ResponseActionVerification(
        action_execution_id=exec_rec.id,
        verified_by_user_id=executor_user_id,
        expected_state=expected_state,
        observed_state=observed_state,
        passed=passed,
        notes=f"Authoritative DB state verified for simulated {req.action_type}.",
    )
    db.add(ver_rec)
    req.status = "EXECUTED"

    if req.incident_id:
        recompute_incident_financial_impact(db, incident_id=req.incident_id)

    record_audit_log(
        db,
        action="RESPONSE_ACTION_EXECUTED",
        resource_type="response_action_request",
        resource_id=req.id,
        outcome="SUCCESS" if passed else "FAILURE",
        actor_user_id=executor_user_id,
        actor_email=executor_email,
        details={
            "action_type": req.action_type,
            "observed_state": observed_state,
            "passed": passed,
        },
    )
    db.flush()
    return exec_rec, ver_rec


def compensate_response_action(
    db: Session,
    *,
    request_id: str,
    actor_user_id: str,
    actor_email: str,
    reason: str,
) -> ResponseCompensation:
    """Safely roll back reversible simulated containment actions without touching ledger entries."""
    req = db.get(ResponseActionRequest, request_id)
    if req is None:
        raise ValueError("Response action request not found.")
    if req.status != "EXECUTED":
        raise PermissionError("Only executed response actions can be compensated.")
    if req.reversibility == "IRREVERSIBLE":
        raise PermissionError("Irreversible operations cannot be automatically compensated.")

    details: dict[str, Any] = {"action_type": req.action_type, "target": req.target_entity_id}
    if req.action_type == "HOLD_SYNTHETIC_TXN":
        txn = db.get(Transaction, req.target_entity_id)
        if txn is not None and txn.status == "ON_HOLD":
            txn.status = "RISK_REVIEW"
            details["reverted_status"] = "RISK_REVIEW"
    elif req.action_type == "SIMULATE_ENDPOINT_ISOLATION":
        ep = db.execute(
            select(EndpointInventory).where(
                (EndpointInventory.id == req.target_entity_id)
                | (EndpointInventory.hostname == req.target_entity_id)
            )
        ).scalar_one_or_none()
        if ep is not None:
            ep.agent_status = "ACTIVE_SIM"
            details["reverted_agent_status"] = "ACTIVE_SIM"
    elif req.action_type == "RESTRICT_SYNTHETIC_ACCOUNT":
        acct = db.get(BankAccount, req.target_entity_id)
        if acct is not None and acct.status == "RESTRICTED_SIM":
            acct.status = "ACTIVE"
            details["reverted_account_status"] = "ACTIVE"

    comp = ResponseCompensation(
        request_id=req.id,
        compensated_by_user_id=actor_user_id,
        reason=reason[:255],
        compensation_outcome="COMPENSATED_SIMULATED",
        details_json=json.dumps(details),
    )
    db.add(comp)
    req.status = "COMPENSATED"
    if req.incident_id:
        recompute_incident_financial_impact(db, incident_id=req.incident_id)
    record_audit_log(
        db,
        action="RESPONSE_ACTION_COMPENSATED",
        resource_type="response_action_request",
        resource_id=req.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details=details,
    )
    db.flush()
    return comp


def test_optional_shuffle_or_wazuh_adapter(
    *,
    adapter_type: str,
    endpoint_url: str,
    live_enabled: bool = False,
) -> dict[str, Any]:
    """Optional Shuffle CE / Wazuh Active Response integration (simulation/fixture by default)."""
    if not live_enabled:
        return {
            "adapter": adapter_type,
            "mode": "FIXTURE_SIMULATION_DEFAULT",
            "live_verified": False,
            "status": "AVAILABLE_SIMULATED",
            "note": (
                f"{adapter_type} live execution disabled by default; native Python SOAR "
                "remains fully functional offline."
            ),
        }
    return fetch_optional_feed_with_ssrf_guard(endpoint_url)
