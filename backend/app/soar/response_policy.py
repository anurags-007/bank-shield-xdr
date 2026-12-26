"""Phase 8 Allowlisted Response Action Registry & Versioned Response Policy Engine."""

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.soar_forensics import ResponsePolicyVersion

AUTO_PERMITTED_LOW_RISK_ACTIONS: frozenset[str] = frozenset(
    {
        "RETRIEVE_SECURITY_ALERTS",
        "RETRIEVE_TXN_METADATA",
        "RETRIEVE_ACCOUNT_CONTEXT",
        "RETRIEVE_ENTITY_RISK_HISTORY",
        "RETRIEVE_FRAUD_EXPLANATIONS",
        "RETRIEVE_GRAPH_RELATIONSHIPS",
        "RETRIEVE_LOCAL_THREAT_INTEL",
        "COLLECT_SECURITY_LOGS",
        "CALCULATE_EVIDENCE_HASHES",
        "GENERATE_INVESTIGATION_SUMMARY",
        "CREATE_INCIDENT_TASK",
        "ASSIGN_INCIDENT",
        "GENERATE_INTERNAL_NOTIFICATION",
        "REQUEST_ADDITIONAL_EVIDENCE",
        "VERIFY_DETERMINISTIC_CONTROLS",
        "ESCALATE_AML_REVIEW",
    }
)

APPROVAL_REQUIRED_SIMULATED_ACTIONS: frozenset[str] = frozenset(
    {
        "HOLD_SYNTHETIC_TXN",
        "RELEASE_SYNTHETIC_TXN_HOLD",
        "REVOKE_SIMULATED_SESSION",
        "REQUIRE_SIMULATED_MFA",
        "REQUEST_SIMULATED_CREDENTIAL_RESET",
        "RESTRICT_SYNTHETIC_ACCOUNT",
        "SIMULATE_ENDPOINT_ISOLATION",
        "SIMULATE_ENDPOINT_RECONNECT",
        "SIMULATE_FIREWALL_BLOCK",
        "SIMULATE_FIREWALL_UNBLOCK",
        "SIMULATE_ENHANCED_MONITORING",
        "SIMULATE_SERVICE_RESTORATION",
    }
)

ALLOWED_RESPONSE_ACTIONS: frozenset[str] = (
    AUTO_PERMITTED_LOW_RISK_ACTIONS | APPROVAL_REQUIRED_SIMULATED_ACTIONS
)


def ensure_default_response_policy(db: Session) -> ResponsePolicyVersion:
    existing = db.execute(
        select(ResponsePolicyVersion)
        .where(ResponsePolicyVersion.status == "ACTIVE")
        .order_by(ResponsePolicyVersion.version.desc())
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    rules = {
        "require_simulation_mode": True,
        "min_confidence_for_containment": 0.50,
        "min_evidence_refs": 1,
        "allow_self_approval": False,
        "require_mfa_stepup_for_containment": True,
        "approval_ttl_hours": 12,
        "blocked_roles_for_financial_containment": ["auditor", "read_only_observer"],
    }
    pol = ResponsePolicyVersion(
        policy_code="RESP_POLICY_V1",
        version=1,
        status="ACTIVE",
        rules_json=json.dumps(rules),
    )
    db.add(pol)
    db.flush()
    return pol


def evaluate_response_policy(
    db: Session,
    *,
    action_type: str,
    severity: str,
    confidence: float,
    evidence_count: int,
    actor_roles: list[str],
    is_dry_run: bool = False,
    expires_at: Any = None,
    simulation_mode: bool = True,
) -> tuple[str, int, str]:
    """Evaluate active policy before queueing and again immediately prior to execution."""
    pol = ensure_default_response_policy(db)
    rules = json.loads(pol.rules_json)
    act = action_type.upper().strip()

    if act not in ALLOWED_RESPONSE_ACTIONS:
        return "DENIED", pol.version, f"Action '{act}' is not in the allowlisted SOAR registry."

    if any(
        r in set(rules.get("blocked_roles_for_financial_containment") or []) for r in actor_roles
    ):
        if act in APPROVAL_REQUIRED_SIMULATED_ACTIONS and not is_dry_run:
            return "DENIED", pol.version, "Actor role is restricted from response execution."

    now = utc_now()
    if expires_at is not None:
        exp_utc = (
            expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=now.tzinfo)
        )
        if exp_utc <= now:
            return "EXPIRED", pol.version, "Response request or approval has expired."

    if act in AUTO_PERMITTED_LOW_RISK_ACTIONS:
        return "PERMITTED", pol.version, "Low-risk enrichment/read action permitted."

    if not simulation_mode and bool(rules.get("require_simulation_mode", True)):
        return (
            "MANUAL_REVIEW_REQUIRED",
            pol.version,
            "Policy requires simulation mode for automated response execution.",
        )

    if evidence_count < int(rules.get("min_evidence_refs", 1)):
        return (
            "INSUFFICIENT_EVIDENCE",
            pol.version,
            "Simulated containment requires >= 1 supporting evidence reference.",
        )

    if confidence < float(rules.get("min_confidence_for_containment", 0.50)) and severity not in {
        "CRITICAL",
        "HIGH",
    }:
        return (
            "MANUAL_REVIEW_REQUIRED",
            pol.version,
            "Confidence below autonomous threshold; manual L3/Manager review required.",
        )

    if is_dry_run:
        return (
            "SIMULATION_ONLY",
            pol.version,
            "Dry-run mode: simulated action requires dual-control approval in live execution.",
        )

    return (
        "APPROVAL_REQUIRED",
        pol.version,
        "Simulated containment action requires independent dual-control approval + MFA step-up.",
    )
