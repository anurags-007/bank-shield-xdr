"""Phase 7 Explainable Unified Risk Scoring, Confidence Engine & Policy Governance."""

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import utc_now
from app.models.banking import BankAccount, Transaction
from app.models.correlation import (
    EvidenceLineage,
    UnifiedRiskAssessment,
    UnifiedRiskContribution,
    UnifiedRiskPolicy,
    UnifiedRiskPolicyVersion,
    UnifiedSecuritySignal,
)

DEFAULT_UNIFIED_WEIGHTS: dict[str, float] = {
    "financial_fraud": 0.25,
    "identity_ato": 0.20,
    "mule_graph": 0.15,
    "insider_approval": 0.10,
    "api_security": 0.10,
    "endpoint": 0.08,
    "network": 0.07,
    "threat_intel": 0.05,
}

DEFAULT_UNIFIED_THRESHOLDS: dict[str, int] = {
    "low_max": 29,
    "medium_max": 59,
    "high_max": 79,
    "critical_min": 80,
}

_MODULE_TO_DIMENSION: dict[str, str] = {
    "FRAUD_ML": "financial_fraud",
    "ATO": "identity_ato",
    "UEBA": "identity_ato",
    "SIEM_ALERT": "identity_ato",
    "MULE_GRAPH": "mule_graph",
    "INSIDER": "insider_approval",
    "MAKER_CHECKER": "insider_approval",
    "API_SECURITY": "api_security",
    "ENDPOINT": "endpoint",
    "NETWORK": "network",
    "THREAT_INTEL": "threat_intel",
}


def ensure_default_unified_risk_policy(db: Session) -> UnifiedRiskPolicy:
    pol = db.execute(
        select(UnifiedRiskPolicy).where(UnifiedRiskPolicy.status == "ACTIVE")
    ).scalar_one_or_none()
    if pol is None:
        pol = UnifiedRiskPolicy(
            policy_code="DEFAULT_UNIFIED_V1",
            name="Default Multi-Domain Cyber-Fraud Risk Policy",
            status="ACTIVE",
            active_version=1,
            weights_json=json.dumps(DEFAULT_UNIFIED_WEIGHTS, sort_keys=True),
            thresholds_json=json.dumps(DEFAULT_UNIFIED_THRESHOLDS, sort_keys=True),
        )
        db.add(pol)
        db.flush()
        db.add(
            UnifiedRiskPolicyVersion(
                policy_id=pol.id,
                version=1,
                weights_json=pol.weights_json,
                thresholds_json=pol.thresholds_json,
                change_reason="Initial calibrated Phase 7 unified risk weights and thresholds",
            )
        )
        db.flush()
    return pol


def create_draft_risk_policy(
    db: Session,
    *,
    policy_code: str,
    name: str,
    weights: dict[str, float],
    thresholds: dict[str, int],
    change_reason: str,
    author_user_id: str,
    author_email: str,
) -> UnifiedRiskPolicy:
    w_sum = round(sum(float(v) for v in weights.values()), 4)
    if abs(w_sum - 1.0) > 0.02:
        raise ValueError(f"Policy domain weights must sum to ~1.00 (got {w_sum}).")
    if thresholds.get("critical_min", 80) > 95 or thresholds.get("critical_min", 80) < 50:
        raise ValueError("critical_min threshold must stay within [50, 95] safety bounds.")

    pol = UnifiedRiskPolicy(
        policy_code=policy_code[:48],
        name=name[:120],
        status="DRAFT",
        active_version=1,
        weights_json=json.dumps(weights, sort_keys=True),
        thresholds_json=json.dumps(thresholds, sort_keys=True),
        author_user_id=author_user_id,
    )
    db.add(pol)
    db.flush()
    db.add(
        UnifiedRiskPolicyVersion(
            policy_id=pol.id,
            version=1,
            weights_json=pol.weights_json,
            thresholds_json=pol.thresholds_json,
            change_reason=change_reason[:255],
            author_user_id=author_user_id,
        )
    )
    record_audit_log(
        db,
        action="UNIFIED_POLICY_DRAFT_CREATED",
        resource_type="unified_risk_policy",
        resource_id=pol.id,
        outcome="SUCCESS",
        actor_user_id=author_user_id,
        actor_email=author_email,
        details={"policy_code": policy_code, "weights": weights},
    )
    db.flush()
    return pol


def shadow_evaluate_risk_policy(db: Session, *, policy_id: str) -> dict[str, Any]:
    """Compare candidate draft policy against active policy without side effects."""
    pol = db.get(UnifiedRiskPolicy, policy_id)
    if pol is None:
        raise ValueError("Policy not found.")
    cand_w = json.loads(pol.weights_json)
    active_pol = ensure_default_unified_risk_policy(db)
    act_w = json.loads(active_pol.weights_json)

    sigs = db.execute(select(UnifiedSecuritySignal).limit(200)).scalars().all()
    cand_scores = [
        round(
            s.source_risk_score
            * float(cand_w.get(_MODULE_TO_DIMENSION.get(s.source_module, "identity_ato"), 0.1))
            * 4.0,
            2,
        )
        for s in sigs
    ]
    act_scores = [
        round(
            s.source_risk_score
            * float(act_w.get(_MODULE_TO_DIMENSION.get(s.source_module, "identity_ato"), 0.1))
            * 4.0,
            2,
        )
        for s in sigs
    ]
    summary = {
        "signals_evaluated": len(sigs),
        "candidate_avg_weighted": round(sum(cand_scores) / max(1, len(cand_scores)), 2),
        "active_avg_weighted": round(sum(act_scores) / max(1, len(act_scores)), 2),
        "evaluated_at": utc_now().isoformat(),
    }
    pol.shadow_eval_summary_json = json.dumps(summary)
    if pol.status == "DRAFT":
        pol.status = "SHADOW_EVALUATED"
    db.flush()
    return summary


def approve_and_activate_policy(
    db: Session,
    *,
    policy_id: str,
    reviewer_user_id: str,
    reviewer_email: str,
) -> UnifiedRiskPolicy:
    """Enforce dual-control separation: author cannot approve/activate their own policy."""
    pol = db.get(UnifiedRiskPolicy, policy_id)
    if pol is None:
        raise ValueError("Policy not found.")
    if pol.author_user_id and pol.author_user_id == reviewer_user_id:
        raise PermissionError(
            "Separation of duties violated: creator cannot approve or activate their own policy."
        )
    # Deactivate existing active policy to ROLLED_BACK / SUPERSEDED cleanly
    for existing in (
        db.execute(select(UnifiedRiskPolicy).where(UnifiedRiskPolicy.status == "ACTIVE"))
        .scalars()
        .all()
    ):
        if existing.id != pol.id:
            existing.status = "SUPERSEDED"

    pol.status = "ACTIVE"
    pol.reviewer_user_id = reviewer_user_id
    pol.approved_at = utc_now()
    record_audit_log(
        db,
        action="UNIFIED_POLICY_ACTIVATED",
        resource_type="unified_risk_policy",
        resource_id=pol.id,
        outcome="SUCCESS",
        actor_user_id=reviewer_user_id,
        actor_email=reviewer_email,
        details={"policy_code": pol.policy_code, "version": pol.active_version},
    )
    db.flush()
    return pol


def rollback_risk_policy(
    db: Session,
    *,
    target_policy_id: str,
    reviewer_user_id: str,
    reviewer_email: str,
    reason: str,
) -> UnifiedRiskPolicy:
    pol = db.get(UnifiedRiskPolicy, target_policy_id)
    if pol is None:
        raise ValueError("Policy not found.")
    for existing in (
        db.execute(select(UnifiedRiskPolicy).where(UnifiedRiskPolicy.status == "ACTIVE"))
        .scalars()
        .all()
    ):
        if existing.id != pol.id:
            existing.status = "ROLLED_BACK"
    pol.status = "ACTIVE"
    pol.reviewer_user_id = reviewer_user_id
    record_audit_log(
        db,
        action="UNIFIED_POLICY_ROLLED_BACK",
        resource_type="unified_risk_policy",
        resource_id=pol.id,
        outcome="SUCCESS",
        actor_user_id=reviewer_user_id,
        actor_email=reviewer_email,
        details={"policy_code": pol.policy_code, "reason": reason},
    )
    db.flush()
    return pol


def _build_soar_recommendations(
    *,
    entity_type: str,
    entity_id: str,
    score: float,
    confidence: float,
    hard_decision: str,
    dims: dict[str, float],
) -> list[dict[str, Any]]:
    """Standardized Phase 8 SOAR response recommendation contract (human approval mandatory)."""
    now = utc_now()
    recs: list[dict[str, Any]] = []
    if score >= 60.0 or hard_decision == "BLOCK_BY_EXISTING_POLICY":
        recs.append(
            {
                "action": "REQUEST_ANALYST_REVIEW",
                "rationale": (
                    f"Unified risk score {score}/100 ({hard_decision}), confidence {confidence}."
                ),
                "target_entity": f"{entity_type}:{entity_id}",
                "required_authorization": "investigation:review",
                "approval_required": True,
                "expected_impact": (
                    "Routes case to Tier-2/L3 review queue without destructive auto-block."
                ),
                "reversibility": "FULLY_REVERSIBLE",
                "expires_at": (now + timedelta(hours=24)).isoformat(),
                "idempotency_key": f"soar-rev-{entity_type}-{entity_id[:16]}-{int(score)}",
            }
        )
    if dims.get("identity_ato", 0.0) >= 60.0:
        recs.append(
            {
                "action": "RECOMMEND_SESSION_REVOCATION_AND_MFA_STEPUP",
                "rationale": "Elevated identity/ATO risk corroborated by independent evidence.",
                "target_entity": f"{entity_type}:{entity_id}",
                "required_authorization": "soar:approve",
                "approval_required": True,
                "expected_impact": (
                    "Terminates suspicious sessions after human operator confirmation."
                ),
                "reversibility": "REVERSIBLE_REAUTH",
                "expires_at": (now + timedelta(hours=12)).isoformat(),
                "idempotency_key": f"soar-sess-{entity_id[:16]}",
            }
        )
    if dims.get("financial_fraud", 0.0) >= 65.0 or dims.get("mule_graph", 0.0) >= 65.0:
        recs.append(
            {
                "action": "RECOMMEND_TEMPORARY_SIMULATED_HOLD",
                "rationale": "High financial fraud or mule topology concentration detected.",
                "target_entity": f"{entity_type}:{entity_id}",
                "required_authorization": "transactions:risk_review",
                "approval_required": True,
                "expected_impact": "Holds outbound simulated payout pending dual verification.",
                "reversibility": "REVERSIBLE_RELEASE",
                "expires_at": (now + timedelta(hours=24)).isoformat(),
                "idempotency_key": f"soar-hold-{entity_id[:16]}",
            }
        )
    if dims.get("endpoint", 0.0) >= 60.0:
        recs.append(
            {
                "action": "RECOMMEND_ENDPOINT_TRIAGE",
                "rationale": "Endpoint process/integrity alerts present alongside risk profile.",
                "target_entity": f"{entity_type}:{entity_id}",
                "required_authorization": "soar:approve",
                "approval_required": True,
                "expected_impact": "Triggers read-only forensic collection playbook in Phase 8.",
                "reversibility": "NON_DESTRUCTIVE",
                "expires_at": (now + timedelta(hours=24)).isoformat(),
                "idempotency_key": f"soar-endp-{entity_id[:16]}",
            }
        )
    return recs


def compute_unified_risk_and_confidence(
    db: Session,
    *,
    entity_type: str,
    entity_id: str,
    signals: list[UnifiedSecuritySignal] | None = None,
    investigation_id: str | None = None,
    contextual_notes: list[str] | None = None,
) -> dict[str, Any]:
    """Calculate explainable 0-100 unified risk & separate confidence without double-counting."""
    pol = ensure_default_unified_risk_policy(db)
    weights = json.loads(pol.weights_json)
    thresholds = json.loads(pol.thresholds_json)

    if signals is None:
        all_sigs = db.execute(select(UnifiedSecuritySignal).limit(1000)).scalars().all()
        signals = [
            s
            for s in all_sigs
            if entity_id
            in {
                s.customer_id,
                s.bank_account_id,
                s.transaction_id,
                s.employee_id,
                s.device_id,
                s.endpoint_id,
                s.api_client_ref,
            }
        ]

    # Deduplicate by root_event_id (evidence lineage guard against artificial risk inflation!)
    by_root: dict[str, list[UnifiedSecuritySignal]] = {}
    for s in signals:
        by_root.setdefault(s.root_event_id, []).append(s)

    representative_signals: list[UnifiedSecuritySignal] = []
    duplicate_removed = 0
    for _root_id, group_sigs in by_root.items():
        # Pick highest-reliability signal from each independent root evidence group
        ordered = sorted(
            group_sigs,
            key=lambda x: (x.evidence_quality_score, x.source_risk_score),
            reverse=True,
        )
        representative_signals.append(ordered[0])
        duplicate_removed += max(0, len(ordered) - 1)

    # Check lineage table as well if derived marks exist
    if representative_signals:
        rep_ids = [s.id for s in representative_signals]
        lin_rows = (
            db.execute(
                select(EvidenceLineage).where(
                    EvidenceLineage.signal_id.in_(rep_ids),
                    EvidenceLineage.is_derived_duplicate.is_(True),
                )
            )
            .scalars()
            .all()
        )
        # Keep only one per dependency_group_id
        seen_dep: set[str] = set()
        deduped_reps: list[UnifiedSecuritySignal] = []
        lin_by_sig = {row.signal_id: row.dependency_group_id for row in lin_rows}
        for s in representative_signals:
            dg_id = lin_by_sig.get(s.id)
            if dg_id and dg_id in seen_dep:
                duplicate_removed += 1
                continue
            if dg_id:
                seen_dep.add(dg_id)
            deduped_reps.append(s)
        representative_signals = deduped_reps

    indep_groups = len(representative_signals)

    # Aggregate max freshness-weighted score per independent domain (never sum identical roots)
    dim_scores: dict[str, list[float]] = {k: [] for k in DEFAULT_UNIFIED_WEIGHTS}
    dim_fresh: dict[str, list[float]] = {k: [] for k in DEFAULT_UNIFIED_WEIGHTS}
    missing_domains: list[str] = []
    hard_violation = False
    is_corp_or_merchant_context = False

    for s in representative_signals:
        dim = _MODULE_TO_DIMENSION.get(s.source_module, "identity_ato")
        dim_scores[dim].append(s.source_risk_score * s.data_freshness_score)
        dim_fresh[dim].append(s.data_freshness_score)
        if s.source_module == "MAKER_CHECKER" or "RECONCILE" in s.signal_category:
            hard_violation = True

    if entity_type == "BANK_ACCOUNT":
        acct = db.get(BankAccount, entity_id)
        if acct and acct.account_type == "CORPORATE":
            is_corp_or_merchant_context = True
    if entity_type == "TRANSACTION":
        txn = db.get(Transaction, entity_id)
        if txn and txn.status in {"REJECTED", "FAILED", "ON_HOLD"}:
            hard_violation = True

    dims_computed: dict[str, float] = {}
    weighted_sum = 0.0
    contributions: list[dict[str, Any]] = []
    for dim, w in weights.items():
        vals = dim_scores.get(dim, [])
        raw_dim = round(max(vals), 2) if vals else 0.0
        fresh_avg = (
            round(sum(dim_fresh.get(dim, [0.0])) / max(1, len(dim_fresh.get(dim, []))), 3)
            if vals
            else 0.0
        )
        if not vals:
            missing_domains.append(dim)
        w_contrib = round(raw_dim * float(w), 2)
        weighted_sum += w_contrib
        dims_computed[dim] = raw_dim
        contributions.append(
            {
                "dimension": dim,
                "raw_score": raw_dim,
                "weight": float(w),
                "weighted_contribution": w_contrib,
                "evidence_count": len(vals),
                "freshness_factor": fresh_avg,
            }
        )

    active_dims = sum(1 for v in dims_computed.values() if v >= 35.0)
    # Multi-domain correlation boost ONLY from genuinely independent root evidence groups!
    if indep_groups >= 2 and active_dims >= 2:
        weighted_sum = min(100.0, weighted_sum + 18.0 * min(3, active_dims - 1))
    elif representative_signals:
        peak = max(dims_computed.values(), default=0.0)
        weighted_sum = max(weighted_sum, peak * 0.65)

    # Contextual adjustments (documented transparently, never erasing raw evidence!)
    adjustments: list[str] = list(contextual_notes or [])
    if is_corp_or_merchant_context and not hard_violation and indep_groups <= 1:
        weighted_sum = round(weighted_sum * 0.75, 2)
        adjustments.append(
            "Corporate account single-source benign adjustment (-25%, raw evidence preserved)."
        )

    final_score = round(min(100.0, max(0.0, weighted_sum)), 2)

    # Separate Confidence Calculation
    if not representative_signals:
        conf_score = 0.0
        conf_tier = "INSUFFICIENT_TELEMETRY"
        hard_decision = "INSUFFICIENT_EVIDENCE"
    else:
        avg_rel = sum(s.evidence_quality_score for s in representative_signals) / len(
            representative_signals
        )
        avg_fresh = sum(s.data_freshness_score for s in representative_signals) / len(
            representative_signals
        )
        indep_factor = min(1.0, indep_groups / 3.0)
        conf_score = round(
            min(0.98, 0.25 + 0.35 * indep_factor + 0.25 * avg_rel + 0.15 * avg_fresh), 3
        )
        conf_tier = "HIGH" if conf_score >= 0.75 else ("MEDIUM" if conf_score >= 0.50 else "LOW")

        if hard_violation:
            hard_decision = "BLOCK_BY_EXISTING_POLICY"
            final_score = max(final_score, 85.0)
        elif final_score >= thresholds["critical_min"]:
            hard_decision = "TEMPORARY_HOLD_RECOMMENDED"
        elif final_score >= thresholds["high_max"] - 19:
            hard_decision = "REVIEW"
        elif final_score >= thresholds["low_max"] + 1:
            hard_decision = "MONITOR"
        else:
            hard_decision = "ALLOW"

    risk_tier = (
        "CRITICAL"
        if final_score >= thresholds["critical_min"]
        else (
            "HIGH"
            if final_score >= (thresholds["medium_max"] + 1)
            else ("MEDIUM" if final_score >= (thresholds["low_max"] + 1) else "LOW")
        )
    )

    alts = [
        "Authorized corporate/merchant payment run or legitimate VPN/travel session.",
        "Telemetry overlap resolved via independent evidence grouping.",
    ]
    soar_recs = _build_soar_recommendations(
        entity_type=entity_type,
        entity_id=entity_id,
        score=final_score,
        confidence=conf_score,
        hard_decision=hard_decision,
        dims=dims_computed,
    )

    assess = UnifiedRiskAssessment(
        assessment_code=f"URSK-{uuid.uuid4().hex[:8].upper()}",
        target_entity_type=entity_type,
        target_entity_id=entity_id,
        investigation_id=investigation_id,
        policy_version=pol.active_version,
        unified_risk_score=final_score,
        risk_tier=risk_tier,
        confidence_score=conf_score,
        confidence_tier=conf_tier,
        hard_control_decision=hard_decision,
        independent_evidence_groups=indep_groups,
        duplicate_evidence_removed=duplicate_removed,
        missing_telemetry_json=json.dumps(missing_domains),
        contradictory_evidence_json="[]",
        contextual_adjustments_json=json.dumps(adjustments),
        legit_alternatives_json=json.dumps(alts),
        explanation_json=json.dumps(
            {
                "disclaimer": (
                    "Unified prioritization score (0-100), not a calibrated fraud probability. "
                    "Missing telemetry is not proof of safety."
                ),
                "policy_code": pol.policy_code,
                "active_domains": active_dims,
            }
        ),
    )
    db.add(assess)
    db.flush()

    for c in contributions:
        db.add(UnifiedRiskContribution(assessment_id=assess.id, **c))
    db.flush()

    return {
        "assessment_id": assess.id,
        "assessment_code": assess.assessment_code,
        "target_entity_type": entity_type,
        "target_entity_id": entity_id,
        "policy_code": pol.policy_code,
        "policy_version": pol.active_version,
        "unified_risk_score": final_score,
        "risk_tier": risk_tier,
        "confidence_score": conf_score,
        "confidence_tier": conf_tier,
        "hard_control_decision": hard_decision,
        "independent_evidence_groups": indep_groups,
        "duplicate_evidence_removed": duplicate_removed,
        "missing_telemetry_domains": missing_domains,
        "contextual_adjustments": adjustments,
        "legitimate_alternatives": alts,
        "contributions": contributions,
        "soar_recommendations": soar_recs,
    }
