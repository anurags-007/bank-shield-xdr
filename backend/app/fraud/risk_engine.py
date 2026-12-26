"""Hybrid Fraud Risk Scoring Engine, Policy Management, XAI & Controlled Review Workflow."""

import json
import math
import time
from datetime import timedelta
from typing import Any

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.rbac import AuthenticatedPrincipal
from app.core.security import utc_now
from app.fraud.explainability import compute_local_shap_explanation
from app.fraud.features import FEATURE_NAMES, extract_features_for_transaction
from app.fraud.model_lifecycle import get_active_model_bundle
from app.models.banking import BankAccount, Transaction, TransactionHold
from app.models.fraud import (
    AnalystFeedback,
    FraudDetectionRule,
    FraudExplanation,
    FraudFeatureSnapshot,
    FraudPrediction,
    FraudReview,
    FraudReviewHistory,
    FraudRuleMatch,
    ModelVersion,
    RiskPolicy,
    RiskPolicyVersion,
    RiskScore,
)
from app.models.siem import SecurityAlert
from app.siem.rule_engine import run_detection_pipeline

DEFAULT_POLICY_WEIGHTS = {
    "ml_probability": 0.35,
    "anomaly_score": 0.15,
    "deterministic_rules": 0.20,
    "auth_device_risk": 0.10,
    "beneficiary_account_risk": 0.10,
    "siem_approval_risk": 0.10,
}

DEFAULT_POLICY_THRESHOLDS = {
    "low_max": 29,
    "medium_max": 59,
    "high_max": 79,
    "critical_min": 80,
}

DEFAULT_FRAUD_RULES: list[tuple[str, str, str, str, int, dict[str, Any]]] = [
    (
        "FRD-001",
        "Unrecognized Device + High Amount Ratio",
        "Transfer from unrecognized device exceeding 2.5x historical average.",
        "HIGH",
        30,
        {
            "all_of": [
                {"field": "device_recognized", "op": "equals", "value": 0},
                {"field": "amount_to_avg_ratio", "op": "gte", "value": 2.5},
            ]
        },
    ),
    (
        "FRD-002",
        "Newly Registered Beneficiary High-Value Transfer",
        "First-time or <6h beneficiary receiving > INR 50,000 equivalent.",
        "HIGH",
        25,
        {
            "all_of": [
                {"field": "beneficiary_age_hours", "op": "lt", "value": 6.0},
                {"field": "amount_paise_log", "op": "gte", "value": 15.4},
            ]
        },
    ),
    (
        "FRD-003",
        "Abnormal 1-Hour Transaction Velocity",
        "Five or more transfers initiated within the past 60 minutes.",
        "HIGH",
        25,
        {"field": "txn_count_1h", "op": "gte", "value": 5},
    ),
    (
        "FRD-004",
        "Authentication Failures Preceding Transfer",
        "Two or more failed logins or MFA failures in the past hour.",
        "CRITICAL",
        35,
        {
            "any_of": [
                {"field": "recent_failed_logins_1h", "op": "gte", "value": 2},
                {"field": "recent_mfa_failures_1h", "op": "gte", "value": 1},
            ]
        },
    ),
    (
        "FRD-005",
        "Rapid Balance Depletion",
        "Single transaction attempting >= 80% of available account balance.",
        "HIGH",
        25,
        {"field": "amount_to_balance_ratio", "op": "gte", "value": 0.8},
    ),
    (
        "FRD-006",
        "Dormant Account Sudden Reactivation",
        "Account inactive for >= 60 days suddenly initiating transfer.",
        "MEDIUM",
        20,
        {"field": "dormancy_days", "op": "gte", "value": 60.0},
    ),
    (
        "FRD-007",
        "Preliminary Multi-Sender Fan-In Destination",
        "Destination receiving transfers from >= 4 distinct senders in 7 days.",
        "HIGH",
        25,
        {"field": "ben_distinct_senders_count", "op": "gte", "value": 4},
    ),
    (
        "FRD-008",
        "Correlated High/Critical SIEM Alerts",
        "Active High or Critical SIEM alerts linked to source account or user.",
        "CRITICAL",
        35,
        {"field": "siem_high_crit_alerts_24h", "op": "gte", "value": 1},
    ),
]


def ensure_default_fraud_policy_and_rules(db: Session) -> RiskPolicyVersion:
    policy = db.execute(
        select(RiskPolicy).where(RiskPolicy.policy_code == "DEFAULT_HYBRID_V1")
    ).scalar_one_or_none()
    if policy is None:
        policy = RiskPolicy(
            policy_code="DEFAULT_HYBRID_V1",
            name="Hybrid ML + Rules + SIEM Risk Policy",
            description=(
                "Illustrative calibrated weights and 0-100 risk decision bands "
                "(not a banking standard)."
            ),
            current_version=1,
            is_active=True,
        )
        db.add(policy)
        db.flush()
        pv = RiskPolicyVersion(
            policy_id=policy.id,
            version=1,
            weights_json=json.dumps(DEFAULT_POLICY_WEIGHTS),
            thresholds_json=json.dumps(DEFAULT_POLICY_THRESHOLDS),
            change_reason="Phase 4 initial default policy",
        )
        db.add(pv)
        db.flush()
    else:
        pv = db.execute(
            select(RiskPolicyVersion).where(
                RiskPolicyVersion.policy_id == policy.id,
                RiskPolicyVersion.version == policy.current_version,
            )
        ).scalar_one()

    for code, name, desc, sev, pts, cond in DEFAULT_FRAUD_RULES:
        if (
            db.execute(
                select(FraudDetectionRule).where(FraudDetectionRule.rule_code == code)
            ).scalar_one_or_none()
            is None
        ):
            db.add(
                FraudDetectionRule(
                    rule_code=code,
                    name=name,
                    description=desc,
                    severity=sev,
                    weight_points=pts,
                    conditions_json=json.dumps(cond),
                    is_enabled=True,
                )
            )
    db.flush()
    return pv


def _eval_fraud_rule(features: dict[str, float], cond: dict[str, Any]) -> bool:
    if "all_of" in cond:
        return all(_eval_fraud_rule(features, c) for c in cond["all_of"])
    if "any_of" in cond:
        return any(_eval_fraud_rule(features, c) for c in cond["any_of"])
    val = features.get(str(cond.get("field", "")))
    if val is None:
        return False
    op = cond.get("op")
    exp = float(cond.get("value", 0.0))
    if op == "equals":
        return val == exp
    if op == "gte":
        return val >= exp
    if op == "lt":
        return val < exp
    return False


def _classify_risk_level(score: int, thresholds: dict[str, int]) -> str:
    if score >= int(thresholds.get("critical_min", 80)):
        return "CRITICAL"
    if score > int(thresholds.get("medium_max", 59)):
        return "HIGH"
    if score > int(thresholds.get("low_max", 29)):
        return "MEDIUM"
    return "LOW"


def score_transaction_realtime(
    db: Session,
    *,
    txn: Transaction,
    actor_user_id: str | None = None,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "fraud-score",
    simulate_model_failure: bool = False,
) -> dict[str, Any]:
    """Extract point-in-time features, run ML + rules + SIEM fusion, persist RiskScore & XAI."""
    t0 = time.perf_counter()
    policy_ver = ensure_default_fraud_policy_and_rules(db)
    weights = json.loads(policy_ver.weights_json)
    thresholds = json.loads(policy_ver.thresholds_json)

    # Check if valid non-stale assessment already exists for this exact payload_hash
    now = utc_now()
    existing_rs = db.execute(
        select(RiskScore).where(
            RiskScore.transaction_id == txn.id,
            RiskScore.payload_hash_bound == txn.payload_hash,
            RiskScore.is_stale.is_(False),
            RiskScore.expires_at > now,
        )
    ).scalar_one_or_none()
    if existing_rs is not None:
        pred = db.get(FraudPrediction, existing_rs.fraud_prediction_id)
        expl = db.execute(
            select(FraudExplanation).where(FraudExplanation.risk_score_id == existing_rs.id)
        ).scalar_one_or_none()
        return {
            "reused_existing": True,
            "risk_score": existing_rs,
            "prediction": pred,
            "explanation": expl,
        }

    # Mark any previous assessments for this transaction stale
    prev_scores = (
        db.execute(select(RiskScore).where(RiskScore.transaction_id == txn.id)).scalars().all()
    )
    for ps in prev_scores:
        ps.is_stale = True

    feat_res = extract_features_for_transaction(db, txn=txn)
    features = feat_res["features"]
    missing_features = feat_res["missing_features"]

    snapshot = FraudFeatureSnapshot(
        transaction_id=txn.id,
        feature_schema_version=feat_res["feature_schema_version"],
        point_in_time_utc=feat_res["point_in_time_utc"],
        features_json=json.dumps(features, sort_keys=True),
        missing_features_json=json.dumps(missing_features),
    )
    db.add(snapshot)
    db.flush()

    # Deterministic fraud rules
    rules = list(
        db.execute(select(FraudDetectionRule).where(FraudDetectionRule.is_enabled.is_(True)))
        .scalars()
        .all()
    )
    matched_rules: list[tuple[FraudDetectionRule, int]] = []
    rule_points = 0
    for rule in rules:
        cond = json.loads(rule.conditions_json)
        if _eval_fraud_rule(features, cond):
            matched_rules.append((rule, rule.weight_points))
            rule_points += rule.weight_points
    rule_norm = min(1.0, rule_points / 100.0)

    # Load active ML model (or fail-safe MODEL_UNAVAILABLE)
    mv: ModelVersion | None = None
    bundle: dict[str, Any] | None = None
    model_status = "SCORED"
    model_prob: float | None = None
    anomaly_score = 0.0

    if simulate_model_failure:
        model_status = "MODEL_UNAVAILABLE"
    else:
        try:
            mv, bundle = get_active_model_bundle(db)
            if mv is None or bundle is None:
                model_status = "MODEL_UNAVAILABLE"
        except Exception:
            model_status = "MODEL_UNAVAILABLE"
            mv, bundle = None, None

    inf_t0 = time.perf_counter()
    if model_status == "SCORED" and bundle is not None:
        x_row = np.array([[float(features.get(name, 0.0)) for name in FEATURE_NAMES]], dtype=float)
        imputer = bundle.get("imputer")
        scaler = bundle.get("scaler")
        est = bundle["estimator"]
        x_proc = imputer.transform(x_row) if imputer is not None else x_row
        if scaler is not None:
            x_proc = scaler.transform(x_proc)
        if bundle["model_name"] == "isolation_forest":
            raw = float(-est.decision_function(x_proc)[0])
            anomaly_score = round(1.0 / (1.0 + math.exp(-3.0 * raw)), 4)
            model_prob = anomaly_score
        else:
            raw_prob = float(est.predict_proba(x_proc)[0, 1])
            if "platt_coef" in bundle and "platt_intercept" in bundle:
                clipped = min(1.0 - 1e-6, max(1e-6, raw_prob))
                logit = math.log(clipped / (1.0 - clipped))
                raw_prob = 1.0 / (
                    1.0 + math.exp(-(bundle["platt_coef"] * logit + bundle["platt_intercept"]))
                )
            model_prob = round(raw_prob, 5)
            # Also compute anomaly proxy from standardized feature magnitude
            z_norm = float(
                np.linalg.norm(np.clip(x_proc[0], -5.0, 5.0)) / math.sqrt(len(FEATURE_NAMES))
            )
            anomaly_score = round(min(1.0, z_norm / 2.5), 4)
    else:
        # Operational alert for model unavailability (never silently bypass!)
        anomaly_score = min(1.0, rule_norm)
        evt = emit_security_event(
            db,
            event_type="FRAUD_MODEL_UNAVAILABLE",
            category="FRAUD_MODEL",
            severity="HIGH",
            summary=(
                f"Active fraud ML model unavailable when scoring {txn.txn_reference}; "
                "safe review enforced"
            ),
            correlation_id=correlation_id,
            actor_user_id=actor_user_id,
            bank_account_id=txn.source_account_id,
            transaction_id=txn.id,
            ip_address=ip_address,
        )
        run_detection_pipeline(db, events=[evt], mode="LIVE", executed_by=actor_user_id)

    inference_ms = round((time.perf_counter() - inf_t0) * 1000.0, 3)

    # Sub-component risk ratios [0, 1] avoiding double-counting
    auth_dev_risk = min(
        1.0,
        (0.5 if features["device_recognized"] == 0 else 0.0)
        + min(
            0.5,
            features["recent_failed_logins_1h"] * 0.15 + features["recent_mfa_failures_1h"] * 0.25,
        ),
    )
    ben_acct_risk = min(
        1.0,
        (0.35 if features["beneficiary_age_hours"] < 6.0 else 0.0)
        + (0.25 if features["is_first_time_beneficiary"] == 1 else 0.0)
        + (0.25 if features["dormancy_days"] >= 60.0 else 0.0)
        + min(0.35, max(0.0, features["amount_to_avg_ratio"] - 2.0) * 0.1),
    )
    siem_appr_risk = min(
        1.0,
        features["siem_high_crit_alerts_24h"] * 0.45
        + features["auth_anomaly_alerts_24h"] * 0.30
        + features["approval_risk_signal"] * 0.35,
    )

    ml_component = float(model_prob) if model_prob is not None else rule_norm
    raw_composite = 100.0 * (
        weights.get("ml_probability", 0.35) * ml_component
        + weights.get("anomaly_score", 0.15) * anomaly_score
        + weights.get("deterministic_rules", 0.20) * rule_norm
        + weights.get("auth_device_risk", 0.10) * auth_dev_risk
        + weights.get("beneficiary_account_risk", 0.10) * ben_acct_risk
        + weights.get("siem_approval_risk", 0.10) * siem_appr_risk
    )
    # Deterministic severity floor when multiple critical rules or unavailable model
    if any(r.severity == "CRITICAL" for r, _ in matched_rules) and raw_composite < 65.0:
        raw_composite = 65.0
    if model_status == "MODEL_UNAVAILABLE" and raw_composite < 45.0:
        raw_composite = 45.0

    composite_score = max(0, min(100, int(round(raw_composite))))
    risk_level = _classify_risk_level(composite_score, thresholds)
    confidence = round(max(0.45, 1.0 - 0.1 * len(missing_features)), 2)

    pred = FraudPrediction(
        transaction_id=txn.id,
        model_version_id=mv.id if mv else None,
        feature_snapshot_id=snapshot.id,
        payload_hash_bound=txn.payload_hash,
        fraud_probability=model_prob,
        anomaly_score=anomaly_score,
        rule_score=round(rule_norm * 100.0, 2),
        model_status=model_status,
        inference_ms=inference_ms,
    )
    db.add(pred)
    db.flush()

    for r_obj, pts in matched_rules:
        db.add(
            FraudRuleMatch(
                fraud_prediction_id=pred.id,
                fraud_rule_id=r_obj.id,
                rule_code=r_obj.rule_code,
                points_awarded=pts,
                details_json=json.dumps({"name": r_obj.name, "severity": r_obj.severity}),
            )
        )

    # Optional Phase 5 Graph Shadow Integration (non-blocking, preserves Phase 4 decisions)
    graph_shadow: dict[str, Any] = {"shadow_mode": True, "status": "UNAVAILABLE"}
    try:
        from app.graph.analytics import extract_account_graph_features
        from app.models.graph import GraphRiskPolicy

        gf = extract_account_graph_features(
            db, account_id=txn.source_account_id, cutoff_ts=txn.created_at
        )
        gpol = db.execute(
            select(GraphRiskPolicy).where(GraphRiskPolicy.is_active.is_(True))
        ).scalar_one_or_none()
        if gf["available"]:
            gfeats = gf["features"]
            shadow_pts = min(
                100.0,
                round(
                    (gfeats["pass_through_ratio"] * 30.0)
                    + (min(1.0, gfeats["shared_device_count"] / 3.0) * 25.0)
                    + (min(1.0, gfeats["in_degree"] / 5.0) * 25.0)
                    + (min(1.0, gfeats["connected_alert_count"] / 2.0) * 20.0),
                    1,
                ),
            )
            graph_shadow = {
                "shadow_mode": gpol.shadow_mode if gpol else True,
                "approved_for_decisioning": gpol.approved_for_decisioning if gpol else False,
                "status": "SCORED_SHADOW",
                "graph_shadow_score": shadow_pts,
                "delta_vs_txn_only": round(shadow_pts - composite_score, 1),
                "graph_freshness_seconds": gf["graph_freshness_seconds"],
                "features": gfeats,
            }
    except Exception:
        graph_shadow = {"shadow_mode": True, "status": "DEGRADED_FALLBACK"}

    breakdown = {
        "ml_probability": round(ml_component, 4),
        "anomaly_score": round(anomaly_score, 4),
        "deterministic_rules": round(rule_norm, 4),
        "auth_device_risk": round(auth_dev_risk, 4),
        "beneficiary_account_risk": round(ben_acct_risk, 4),
        "siem_approval_risk": round(siem_appr_risk, 4),
        "weights_applied": weights,
        "graph_shadow": graph_shadow,
    }
    rs = RiskScore(
        transaction_id=txn.id,
        bank_account_id=txn.source_account_id,
        fraud_prediction_id=pred.id,
        policy_version_id=policy_ver.id,
        payload_hash_bound=txn.payload_hash,
        composite_score=composite_score,
        risk_level=risk_level,
        confidence=confidence,
        component_breakdown_json=json.dumps(breakdown),
        siem_alert_count=int(features["siem_alerts_24h"]),
        expires_at=now + timedelta(hours=24),
        is_stale=False,
    )
    db.add(rs)
    db.flush()

    # Local SHAP Explanation grounded in actual model + rules + SIEM references
    shap_res = compute_local_shap_explanation(model_bundle=bundle, feature_dict=features)
    rule_expls = [f"{r.rule_code}: {r.name} (+{pts} pts)" for r, pts in matched_rules]

    siem_refs = [
        {"alert_code": a.alert_code, "title": a.title, "severity": a.severity}
        for a in db.execute(
            select(SecurityAlert)
            .where(
                SecurityAlert.related_account_ids_json.contains(txn.source_account_id)
                | SecurityAlert.related_user_ids_json.contains(txn.created_by_user_id or "__none__")
            )
            .order_by(SecurityAlert.created_at.desc())
            .limit(5)
        )
        .scalars()
        .all()
    ]

    rec_actions = [
        "Mandatory banking controls (limits, maker-checker, ledger parity) remain enforced."
    ]
    if risk_level == "CRITICAL" or model_status == "MODEL_UNAVAILABLE":
        rec_actions.append(
            "Hold transaction and escalate to authorized Fraud Analyst / SOC Manager review."
        )
    elif risk_level in {"HIGH", "MEDIUM"}:
        rec_actions.append(
            "Require authorized Fraud Analyst review and verify customer device/beneficiary."
        )
    else:
        rec_actions.append("Eligible for normal authorized processing.")

    expl = FraudExplanation(
        fraud_prediction_id=pred.id,
        risk_score_id=rs.id,
        transaction_id=txn.id,
        model_name=mv.model_name if mv else "unavailable_fallback",
        model_version=mv.version if mv else "none",
        baseline_value=shap_res["baseline_value"],
        top_factors_json=json.dumps(shap_res["top_factors"]),
        shap_values_json=json.dumps(shap_res["shap_contributions"]),
        rule_explanations_json=json.dumps(rule_expls),
        siem_references_json=json.dumps(siem_refs),
        missing_info_json=json.dumps(missing_features),
        recommended_actions_json=json.dumps(rec_actions),
    )
    db.add(expl)
    db.flush()

    # Create FraudReview workflow item if risk requires review or model failed
    if risk_level in {"MEDIUM", "HIGH", "CRITICAL"} or model_status == "MODEL_UNAVAILABLE":
        existing_rev = db.execute(
            select(FraudReview).where(
                FraudReview.transaction_id == txn.id, FraudReview.status == "PENDING"
            )
        ).scalar_one_or_none()
        if existing_rev is None:
            rev = FraudReview(
                transaction_id=txn.id,
                risk_score_id=rs.id,
                status="PENDING",
                expires_at=now + timedelta(hours=24),
            )
            db.add(rev)
            db.flush()
            db.add(
                FraudReviewHistory(
                    fraud_review_id=rev.id,
                    from_status="NONE",
                    to_status="PENDING",
                    reason=(
                        f"Triggered by {risk_level} risk "
                        f"({composite_score}/100, model={model_status})"
                    ),
                )
            )

    # Hold critical risk transactions automatically in controlled review state
    if risk_level == "CRITICAL" and txn.status == "RISK_REVIEW":
        txn.status = "ON_HOLD"
        db.add(
            TransactionHold(
                transaction_id=txn.id,
                reason=(
                    f"CRITICAL_FRAUD_RISK ({composite_score}/100): "
                    "Held for authorized fraud review."
                ),
            )
        )

    # Emit structured SIEM telemetry
    src_acct = db.get(BankAccount, txn.source_account_id)
    evt_type = (
        "CRITICAL_FRAUD_RISK"
        if risk_level == "CRITICAL"
        else ("HIGH_RISK_TRANSACTION" if risk_level == "HIGH" else "FRAUD_RISK_ASSESSED")
    )
    sev = "CRITICAL" if risk_level == "CRITICAL" else ("HIGH" if risk_level == "HIGH" else "INFO")
    evt = emit_security_event(
        db,
        event_type=evt_type,
        category="FRAUD_INDICATOR",
        severity=sev,
        summary=(
            f"Fraud risk assessed on {txn.txn_reference}: {composite_score}/100 ({risk_level}, "
            f"prob={model_prob}, model={mv.version if mv else 'unavailable'})"
        ),
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        customer_id=src_acct.customer_id if src_acct else None,
        bank_account_id=txn.source_account_id,
        transaction_id=txn.id,
        device_id=txn.device_id,
        ip_address=ip_address,
        metadata={
            "risk_score": composite_score,
            "risk_level": risk_level,
            "fraud_probability": model_prob,
            "model_version": mv.version if mv else None,
            "policy_version": policy_ver.version,
            "matched_rules": [r.rule_code for r, _ in matched_rules],
        },
    )
    if risk_level in {"HIGH", "CRITICAL"}:
        run_detection_pipeline(db, events=[evt], mode="LIVE", executed_by=actor_user_id)

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    db.commit()
    return {
        "reused_existing": False,
        "risk_score": rs,
        "prediction": pred,
        "explanation": expl,
        "end_to_end_ms": total_ms,
    }


def resolve_fraud_review(
    db: Session,
    *,
    review: FraudReview,
    decision: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "fraud-review",
) -> FraudReview:
    """Authorized analyst decision on a pending FraudReview."""
    if review.status != "PENDING":
        raise ValueError(f"FraudReview is already resolved ({review.status}).")
    txn = db.get(Transaction, review.transaction_id)
    if txn is None:
        raise ValueError("Associated transaction not found.")
    if txn.created_by_user_id == principal.user.id:
        raise PermissionError(
            "Maker cannot review or approve fraud clearance on their own transaction."
        )

    old_status = review.status
    now = utc_now()
    review.decision_by_user_id = principal.user.id
    review.decision_reason = reason[:255]
    review.decided_at = now

    if decision == "APPROVE":
        review.status = "APPROVED"
        # Release hold back to RISK_REVIEW so ledger execution can proceed
        if txn.status == "ON_HOLD":
            holds = (
                db.execute(
                    select(TransactionHold).where(
                        TransactionHold.transaction_id == txn.id,
                        TransactionHold.status == "ACTIVE",
                    )
                )
                .scalars()
                .all()
            )
            for h in holds:
                h.status = "RELEASED"
                h.released_by_user_id = principal.user.id
                h.released_at = now
            txn.status = "RISK_REVIEW"
        evt_type = "FRAUD_REVIEW_APPROVED"
    elif decision == "REJECT":
        review.status = "REJECTED"
        txn.status = "REJECTED"
        txn.failure_reason = f"FRAUD_REVIEW_REJECTED: {reason[:180]}"
        evt_type = "FRAUD_REVIEW_REJECTED"
    else:
        raise ValueError("Decision must be APPROVE or REJECT.")

    db.add(
        FraudReviewHistory(
            fraud_review_id=review.id,
            from_status=old_status,
            to_status=review.status,
            actor_user_id=principal.user.id,
            reason=reason[:255],
        )
    )
    emit_security_event(
        db,
        event_type=evt_type,
        category="FRAUD_INDICATOR",
        severity="MEDIUM" if decision == "REJECT" else "INFO",
        summary=f"Fraud review {review.status} on {txn.txn_reference} by {principal.user.email}",
        correlation_id=correlation_id,
        actor_user_id=principal.user.id,
        transaction_id=txn.id,
        ip_address=ip_address,
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action=evt_type,
        resource_type="fraud_review",
        resource_id=review.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"transaction_id": txn.id, "reason": reason},
    )
    db.commit()
    db.refresh(review)
    return review


def submit_analyst_feedback(
    db: Session,
    *,
    transaction_id: str,
    fraud_review_id: str | None,
    classification: str,
    comments: str,
    approved_for_retraining: bool,
    principal: AuthenticatedPrincipal,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "feedback",
) -> AnalystFeedback:
    """Persist analyst classification separately from immutable synthetic ground truth."""
    latest_pred = (
        db.execute(
            select(FraudPrediction)
            .where(FraudPrediction.transaction_id == transaction_id)
            .order_by(FraudPrediction.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    fb = AnalystFeedback(
        transaction_id=transaction_id,
        fraud_review_id=fraud_review_id,
        analyst_user_id=principal.user.id,
        classification=classification,
        model_probability_at_review=latest_pred.fraud_probability if latest_pred else None,
        comments=comments.strip(),
        approved_for_retraining=approved_for_retraining,
    )
    db.add(fb)
    db.flush()
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="FRAUD_FEEDBACK_RECORDED",
        resource_type="analyst_feedback",
        resource_id=fb.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={
            "classification": classification,
            "approved_for_retraining": approved_for_retraining,
        },
    )
    db.commit()
    db.refresh(fb)
    return fb
