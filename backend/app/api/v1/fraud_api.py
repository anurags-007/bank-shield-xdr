"""Phase 4 Fraud Detection, Risk Policies, XAI, Reviews, Model Lifecycle & Drift APIs."""

import json
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.schemas import StrictSchema
from app.banking import service as banking_service
from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rbac import AuthenticatedPrincipal, require_permissions
from app.fraud.dataset_engine import (
    chronological_and_account_split,
    generate_fraud_dataframe,
    register_dataset_version,
)
from app.fraud.drift import compute_drift_report
from app.fraud.explainability import compute_global_feature_importance
from app.fraud.model_lifecycle import (
    ModelSecurityError,
    get_active_model_bundle,
    promote_model_version,
    train_and_evaluate_suite,
)
from app.fraud.risk_engine import (
    ensure_default_fraud_policy_and_rules,
    resolve_fraud_review,
    score_transaction_realtime,
    submit_analyst_feedback,
)
from app.models.banking import Transaction
from app.models.fraud import (
    AnalystFeedback,
    DatasetVersion,
    FraudExplanation,
    FraudFeatureSnapshot,
    FraudPrediction,
    FraudReview,
    FraudRuleMatch,
    ModelArtifact,
    ModelDriftAlert,
    ModelDriftMetric,
    ModelMetric,
    ModelTrainingRun,
    ModelVersion,
    RiskPolicy,
    RiskPolicyVersion,
    RiskScore,
)

router = APIRouter(tags=["Fraud Intelligence, XAI & Models"])


class PredictRequest(StrictSchema):
    transaction_id: str
    simulate_model_failure: bool = False


class TrainModelsRequest(StrictSchema):
    profile: Literal["micro", "small", "standard"] = "small"
    seed: int = Field(default=20261226, ge=1, le=2_147_483_647)
    fraud_prevalence: float = Field(default=0.02, ge=0.001, le=0.25)
    auto_promote_if_none_active: bool = False


class GenerateFraudDatasetRequest(StrictSchema):
    profile: Literal["micro", "small", "standard"] = "small"
    seed: int = Field(default=20261226, ge=1, le=2_147_483_647)
    fraud_prevalence: float = Field(default=0.02, ge=0.001, le=0.25)


class ReviewDecisionRequest(StrictSchema):
    reason: str = Field(min_length=3, max_length=255)


class FeedbackRequest(StrictSchema):
    classification: Literal[
        "CONFIRMED_SYNTHETIC_FRAUD",
        "LEGITIMATE",
        "SUSPICIOUS_UNCONFIRMED",
        "FALSE_POSITIVE",
        "INCONCLUSIVE",
    ]
    comments: str = Field(default="", max_length=2000)
    approved_for_retraining: bool = False


class CreatePolicyRequest(StrictSchema):
    policy_code: str = Field(min_length=3, max_length=64)
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=500)
    weights: dict[str, float]
    thresholds: dict[str, int]


class UpdatePolicyRequest(StrictSchema):
    weights: dict[str, float] | None = None
    thresholds: dict[str, int] | None = None
    change_reason: str = Field(default="Policy tuned by authorized admin", max_length=255)


class DriftCheckRequest(StrictSchema):
    shift_amount_multiplier: float = Field(default=1.0, ge=0.1, le=20.0)
    window_label: str = Field(default="live_window", max_length=64)


def _req_meta(request: Request) -> tuple[str, str]:
    return (
        request.client.host if request.client else "127.0.0.1",
        getattr(request.state, "correlation_id", "unknown"),
    )


def _pred_out(p: FraudPrediction, rs: RiskScore | None = None) -> dict:
    return {
        "id": p.id,
        "transaction_id": p.transaction_id,
        "model_version_id": p.model_version_id,
        "fraud_probability": p.fraud_probability,
        "anomaly_score": p.anomaly_score,
        "rule_score": p.rule_score,
        "model_status": p.model_status,
        "inference_ms": p.inference_ms,
        "composite_score": rs.composite_score if rs else None,
        "risk_level": rs.risk_level if rs else None,
        "is_stale": rs.is_stale if rs else False,
        "created_at": p.created_at.isoformat(),
    }


@router.get("/fraud/overview")
def fraud_overview(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    assessed = db.execute(
        select(func.count(RiskScore.id)).where(RiskScore.is_stale.is_(False))
    ).scalar_one()
    suspicious = db.execute(
        select(func.count(RiskScore.id)).where(
            RiskScore.is_stale.is_(False),
            RiskScore.risk_level.in_(["MEDIUM", "HIGH", "CRITICAL"]),
        )
    ).scalar_one()
    high_risk = db.execute(
        select(func.count(RiskScore.id)).where(
            RiskScore.is_stale.is_(False), RiskScore.risk_level == "HIGH"
        )
    ).scalar_one()
    crit_risk = db.execute(
        select(func.count(RiskScore.id)).where(
            RiskScore.is_stale.is_(False), RiskScore.risk_level == "CRITICAL"
        )
    ).scalar_one()
    pending_rev = db.execute(
        select(func.count(FraudReview.id)).where(FraudReview.status == "PENDING")
    ).scalar_one()
    confirmed_fraud = db.execute(
        select(func.count(AnalystFeedback.id)).where(
            AnalystFeedback.classification == "CONFIRMED_SYNTHETIC_FRAUD"
        )
    ).scalar_one()

    amount_at_risk_paise = (
        db.execute(
            select(func.coalesce(func.sum(Transaction.amount_paise), 0))
            .join(RiskScore, RiskScore.transaction_id == Transaction.id)
            .where(
                RiskScore.is_stale.is_(False),
                RiskScore.risk_level.in_(["HIGH", "CRITICAL"]),
            )
        ).scalar_one()
        or 0
    )
    prevented_paise = (
        db.execute(
            select(func.coalesce(func.sum(Transaction.amount_paise), 0))
            .join(FraudReview, FraudReview.transaction_id == Transaction.id)
            .where(FraudReview.status == "REJECTED")
        ).scalar_one()
        or 0
    )

    active_mv = db.execute(
        select(ModelVersion).where(ModelVersion.status == "ACTIVE")
    ).scalar_one_or_none()
    active_test_metric = None
    if active_mv:
        active_test_metric = db.execute(
            select(ModelMetric).where(
                ModelMetric.model_version_id == active_mv.id, ModelMetric.split_name == "test"
            )
        ).scalar_one_or_none()

    latest_drift = (
        db.execute(select(ModelDriftMetric).order_by(ModelDriftMetric.created_at.desc()).limit(1))
        .scalars()
        .first()
    )
    avg_inf_ms = db.execute(select(func.avg(FraudPrediction.inference_ms))).scalar_one()

    return {
        "total_assessed_transactions": assessed,
        "suspicious_transactions": suspicious,
        "high_risk_transactions": high_risk,
        "critical_risk_transactions": crit_risk,
        "pending_fraud_reviews": pending_rev,
        "confirmed_synthetic_fraud": confirmed_fraud,
        "estimated_amount_at_risk_paise": int(amount_at_risk_paise),
        "simulated_prevented_losses_paise": int(prevented_paise),
        "avg_inference_ms": round(float(avg_inf_ms), 2) if avg_inf_ms is not None else None,
        "active_model": (
            {
                "id": active_mv.id,
                "model_name": active_mv.model_name,
                "version": active_mv.version,
                "recall": active_test_metric.recall if active_test_metric else None,
                "precision": active_test_metric.precision if active_test_metric else None,
                "fpr": active_test_metric.fpr if active_test_metric else None,
                "pr_auc": active_test_metric.pr_auc if active_test_metric else None,
            }
            if active_mv
            else None
        ),
        "drift_status": (
            "DRIFT_DETECTED"
            if (latest_drift and latest_drift.drift_detected)
            else ("STABLE" if latest_drift else "NO_DRIFT_CHECK_YET")
        ),
    }


@router.post("/fraud/predict")
def predict_transaction_fraud(
    payload: PredictRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    txn = db.get(Transaction, payload.transaction_id)
    if txn is None:
        raise HTTPException(status_code=404, detail="Transaction not found.")
    if payload.simulate_model_failure:
        settings = get_settings()
        if not settings.simulation_mode or settings.app_env.lower() == "production":
            raise HTTPException(
                status_code=403,
                detail="Operational failure simulation is permitted only in laboratory mode.",
            )
        if "models:admin" not in principal.permissions:
            raise HTTPException(
                status_code=403,
                detail="models:admin permission required to trigger model failure simulation.",
            )
    ip_addr, corr_id = _req_meta(request)
    res = score_transaction_realtime(
        db,
        txn=txn,
        actor_user_id=principal.user.id,
        ip_address=ip_addr,
        correlation_id=corr_id,
        simulate_model_failure=payload.simulate_model_failure,
    )
    rs: RiskScore = res["risk_score"]
    pred: FraudPrediction = res["prediction"]
    expl: FraudExplanation = res["explanation"]
    return {
        "reused_existing": res["reused_existing"],
        "prediction": _pred_out(pred, rs),
        "risk_score": {
            "id": rs.id,
            "composite_score": rs.composite_score,
            "risk_level": rs.risk_level,
            "confidence": rs.confidence,
            "component_breakdown": json.loads(rs.component_breakdown_json),
        },
        "explanation": {
            "id": expl.id,
            "model_name": expl.model_name,
            "model_version": expl.model_version,
            "top_factors": json.loads(expl.top_factors_json),
            "shap_values": json.loads(expl.shap_values_json),
            "rule_explanations": json.loads(expl.rule_explanations_json),
            "siem_references": json.loads(expl.siem_references_json),
            "recommended_actions": json.loads(expl.recommended_actions_json),
            "causation_disclaimer": expl.causation_disclaimer,
        },
    }


@router.get("/fraud/predictions")
def list_fraud_predictions(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
    risk_level: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict:
    stmt = select(FraudPrediction, RiskScore).join(
        RiskScore, RiskScore.fraud_prediction_id == FraudPrediction.id
    )
    count_stmt = select(func.count(FraudPrediction.id)).join(
        RiskScore, RiskScore.fraud_prediction_id == FraudPrediction.id
    )
    if risk_level:
        stmt = stmt.where(RiskScore.risk_level == risk_level)
        count_stmt = count_stmt.where(RiskScore.risk_level == risk_level)

    total = db.execute(count_stmt).scalar_one()
    rows = db.execute(
        stmt.order_by(FraudPrediction.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return {
        "items": [_pred_out(p, rs) for p, rs in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/fraud/transactions/{txn_id}")
@router.get("/fraud/explanations/{txn_id}")
@router.get("/risk/transactions/{txn_id}")
def get_transaction_fraud_detail(
    txn_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rs = (
        db.execute(
            select(RiskScore)
            .where(RiskScore.transaction_id == txn_id)
            .order_by(RiskScore.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if rs is None:
        raise HTTPException(
            status_code=404, detail="No fraud risk assessment found for transaction."
        )
    pred = db.get(FraudPrediction, rs.fraud_prediction_id)
    snap = db.get(FraudFeatureSnapshot, pred.feature_snapshot_id) if pred else None
    expl = db.execute(
        select(FraudExplanation).where(FraudExplanation.risk_score_id == rs.id)
    ).scalar_one_or_none()
    rule_matches = (
        db.execute(select(FraudRuleMatch).where(FraudRuleMatch.fraud_prediction_id == pred.id))
        .scalars()
        .all()
        if pred
        else []
    )
    feedback = (
        db.execute(
            select(AnalystFeedback)
            .where(AnalystFeedback.transaction_id == txn_id)
            .order_by(AnalystFeedback.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {
        "risk_score": {
            "id": rs.id,
            "transaction_id": rs.transaction_id,
            "composite_score": rs.composite_score,
            "risk_level": rs.risk_level,
            "confidence": rs.confidence,
            "is_stale": rs.is_stale,
            "payload_hash_bound": rs.payload_hash_bound,
            "component_breakdown": json.loads(rs.component_breakdown_json),
            "expires_at": rs.expires_at.isoformat(),
            "created_at": rs.created_at.isoformat(),
        },
        "prediction": _pred_out(pred, rs) if pred else None,
        "features": json.loads(snap.features_json) if snap else {},
        "missing_features": json.loads(snap.missing_features_json) if snap else [],
        "rule_matches": [
            {
                "rule_code": m.rule_code,
                "points_awarded": m.points_awarded,
                "details": json.loads(m.details_json),
            }
            for m in rule_matches
        ],
        "explanation": (
            {
                "id": expl.id,
                "model_name": expl.model_name,
                "model_version": expl.model_version,
                "baseline_value": expl.baseline_value,
                "top_factors": json.loads(expl.top_factors_json),
                "shap_values": json.loads(expl.shap_values_json),
                "rule_explanations": json.loads(expl.rule_explanations_json),
                "siem_references": json.loads(expl.siem_references_json),
                "missing_info": json.loads(expl.missing_info_json),
                "recommended_actions": json.loads(expl.recommended_actions_json),
                "causation_disclaimer": expl.causation_disclaimer,
            }
            if expl
            else None
        ),
        "analyst_feedback": [
            {
                "id": f.id,
                "classification": f.classification,
                "comments": f.comments,
                "approved_for_retraining": f.approved_for_retraining,
                "created_at": f.created_at.isoformat(),
            }
            for f in feedback
        ],
    }


@router.get("/risk/accounts/{account_id}")
def get_account_risk_profile(
    account_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    ip_addr, corr_id = _req_meta(request)
    try:
        acct = banking_service.assert_account_access(
            db, principal, account_id, ip_address=ip_addr, correlation_id=corr_id
        )
    except banking_service.BankingError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    scores = (
        db.execute(
            select(RiskScore)
            .where(RiskScore.bank_account_id == acct.id)
            .order_by(RiskScore.created_at.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    avg_score = round(sum(s.composite_score for s in scores) / len(scores), 1) if scores else None
    max_score = max((s.composite_score for s in scores), default=None)
    return {
        "account_id": acct.id,
        "account_number": acct.account_number,
        "assessed_count": len(scores),
        "average_risk_score": avg_score,
        "max_risk_score": max_score,
        "history": [
            {
                "id": s.id,
                "transaction_id": s.transaction_id,
                "composite_score": s.composite_score,
                "risk_level": s.risk_level,
                "created_at": s.created_at.isoformat(),
            }
            for s in scores
        ],
    }


@router.get("/risk/policies")
def list_risk_policies(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    ensure_default_fraud_policy_and_rules(db)
    policies = db.execute(select(RiskPolicy)).scalars().all()
    out = []
    for p in policies:
        pv = db.execute(
            select(RiskPolicyVersion).where(
                RiskPolicyVersion.policy_id == p.id, RiskPolicyVersion.version == p.current_version
            )
        ).scalar_one_or_none()
        out.append(
            {
                "id": p.id,
                "policy_code": p.policy_code,
                "name": p.name,
                "description": p.description,
                "current_version": p.current_version,
                "is_active": p.is_active,
                "weights": json.loads(pv.weights_json) if pv else {},
                "thresholds": json.loads(pv.thresholds_json) if pv else {},
            }
        )
    return out


@router.patch("/risk/policies/{policy_id}")
def update_risk_policy(
    policy_id: str,
    payload: UpdatePolicyRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    pol = db.get(RiskPolicy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail="Risk policy not found.")
    curr_pv = db.execute(
        select(RiskPolicyVersion).where(
            RiskPolicyVersion.policy_id == pol.id, RiskPolicyVersion.version == pol.current_version
        )
    ).scalar_one()
    weights = payload.weights or json.loads(curr_pv.weights_json)
    thresholds = payload.thresholds or json.loads(curr_pv.thresholds_json)
    if abs(sum(weights.values()) - 1.0) > 0.05:
        raise HTTPException(status_code=422, detail="Policy weights must sum approximately to 1.0.")

    pol.current_version += 1
    db.add(
        RiskPolicyVersion(
            policy_id=pol.id,
            version=pol.current_version,
            weights_json=json.dumps(weights),
            thresholds_json=json.dumps(thresholds),
            changed_by_user_id=principal.user.id,
            change_reason=payload.change_reason,
        )
    )
    ip_addr, corr_id = _req_meta(request)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="RISK_POLICY_UPDATED",
        resource_type="risk_policy",
        resource_id=pol.id,
        outcome="SUCCESS",
        ip_address=ip_addr,
        correlation_id=corr_id,
        details={"version": pol.current_version, "weights": weights, "thresholds": thresholds},
    )
    db.commit()
    return {
        "id": pol.id,
        "current_version": pol.current_version,
        "weights": weights,
        "thresholds": thresholds,
    }


@router.get("/fraud/reviews/pending")
def list_pending_fraud_reviews(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = db.execute(
        select(FraudReview, RiskScore, Transaction)
        .join(RiskScore, RiskScore.id == FraudReview.risk_score_id)
        .join(Transaction, Transaction.id == FraudReview.transaction_id)
        .where(FraudReview.status == "PENDING")
        .order_by(RiskScore.composite_score.desc())
        .limit(50)
    ).all()
    return [
        {
            "review_id": rev.id,
            "transaction_id": txn.id,
            "txn_reference": txn.txn_reference,
            "channel": txn.channel,
            "amount_paise": txn.amount_paise,
            "txn_status": txn.status,
            "composite_score": rs.composite_score,
            "risk_level": rs.risk_level,
            "review_status": rev.status,
            "created_at": rev.created_at.isoformat(),
        }
        for rev, rs, txn in rows
    ]


@router.post("/fraud/reviews/{review_id}/approve")
def approve_fraud_review(
    review_id: str,
    payload: ReviewDecisionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rev = db.get(FraudReview, review_id)
    if rev is None:
        raise HTTPException(status_code=404, detail="Fraud review not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = resolve_fraud_review(
            db,
            review=rev,
            decision="APPROVE",
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"review_id": updated.id, "status": updated.status}


@router.post("/fraud/reviews/{review_id}/reject")
def reject_fraud_review(
    review_id: str,
    payload: ReviewDecisionRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rev = db.get(FraudReview, review_id)
    if rev is None:
        raise HTTPException(status_code=404, detail="Fraud review not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        updated = resolve_fraud_review(
            db,
            review=rev,
            decision="REJECT",
            reason=payload.reason,
            principal=principal,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"review_id": updated.id, "status": updated.status}


@router.post("/fraud/reviews/{review_id}/feedback", status_code=status.HTTP_201_CREATED)
def post_review_feedback(
    review_id: str,
    payload: FeedbackRequest,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("fraud:review"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rev = db.get(FraudReview, review_id)
    if rev is None:
        raise HTTPException(status_code=404, detail="Fraud review not found.")
    ip_addr, corr_id = _req_meta(request)
    fb = submit_analyst_feedback(
        db,
        transaction_id=rev.transaction_id,
        fraud_review_id=rev.id,
        classification=payload.classification,
        comments=payload.comments,
        approved_for_retraining=payload.approved_for_retraining,
        principal=principal,
        ip_address=ip_addr,
        correlation_id=corr_id,
    )
    return {"feedback_id": fb.id, "classification": fb.classification}


@router.get("/models")
def list_models(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    mvs = db.execute(select(ModelVersion).order_by(ModelVersion.created_at.desc())).scalars().all()
    out = []
    for mv in mvs:
        test_m = db.execute(
            select(ModelMetric).where(
                ModelMetric.model_version_id == mv.id, ModelMetric.split_name == "test"
            )
        ).scalar_one_or_none()
        out.append(
            {
                "id": mv.id,
                "model_name": mv.model_name,
                "version": mv.version,
                "status": mv.status,
                "is_default": mv.is_default,
                "selected_threshold": mv.selected_threshold,
                "calibration_method": mv.calibration_method,
                "test_metrics": (
                    {
                        "precision": test_m.precision,
                        "recall": test_m.recall,
                        "f1_score": test_m.f1_score,
                        "fpr": test_m.fpr,
                        "roc_auc": test_m.roc_auc,
                        "pr_auc": test_m.pr_auc,
                        "brier_score": test_m.brier_score,
                        "inference_p95_ms": test_m.inference_p95_ms,
                        "artifact_size_kb": test_m.artifact_size_kb,
                        "confusion_matrix": json.loads(test_m.confusion_matrix_json),
                    }
                    if test_m
                    else None
                ),
                "created_at": mv.created_at.isoformat(),
            }
        )
    return out


@router.post("/models/train")
def train_models_endpoint(
    payload: TrainModelsRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:train"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return train_and_evaluate_suite(
        db,
        profile=payload.profile,
        seed=payload.seed,
        fraud_prevalence=payload.fraud_prevalence,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        auto_promote_if_none_active=payload.auto_promote_if_none_active,
    )


@router.get("/models/training-runs")
def list_training_runs(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    runs = (
        db.execute(select(ModelTrainingRun).order_by(ModelTrainingRun.created_at.desc()).limit(30))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "run_code": r.run_code,
            "status": r.status,
            "mlflow_run_id": r.mlflow_run_id,
            "duration_seconds": r.duration_seconds,
            "peak_memory_mb": r.peak_memory_mb,
            "hyperparams": json.loads(r.hyperparams_json),
            "created_at": r.created_at.isoformat(),
        }
        for r in runs
    ]


@router.get("/models/drift")
def get_drift_history(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    metrics = (
        db.execute(select(ModelDriftMetric).order_by(ModelDriftMetric.created_at.desc()).limit(20))
        .scalars()
        .all()
    )
    alerts = (
        db.execute(select(ModelDriftAlert).order_by(ModelDriftAlert.created_at.desc()).limit(20))
        .scalars()
        .all()
    )
    return {
        "metrics": [
            {
                "id": m.id,
                "model_version_id": m.model_version_id,
                "window_label": m.window_label,
                "feature_psi": json.loads(m.feature_psi_json),
                "js_divergence_score": m.js_divergence_score,
                "ks_pvalue_min": m.ks_pvalue_min,
                "mean_pred_prob": m.mean_pred_prob,
                "mean_risk_score": m.mean_risk_score,
                "sample_count": m.sample_count,
                "drift_detected": m.drift_detected,
                "created_at": m.created_at.isoformat(),
            }
            for m in metrics
        ],
        "alerts": [
            {
                "id": a.id,
                "severity": a.severity,
                "summary": a.summary,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
    }


@router.post("/models/drift/evaluate")
def run_drift_check(
    payload: DriftCheckRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    mv, _ = get_active_model_bundle(db)
    if mv is None:
        raise HTTPException(status_code=400, detail="No ACTIVE model to evaluate drift against.")
    ref_df, _ = generate_fraud_dataframe(profile="micro", seed=20261226, fraud_prevalence=0.02)
    cur_df, _ = generate_fraud_dataframe(profile="micro", seed=20269999, fraud_prevalence=0.02)
    ref_vals = {
        f: ref_df[f].to_numpy(dtype=float)
        for f in ["amount_paise_log", "txn_count_24h", "device_recognized", "beneficiary_age_hours"]
    }
    cur_vals = {
        f: cur_df[f].to_numpy(dtype=float)
        for f in ["amount_paise_log", "txn_count_24h", "device_recognized", "beneficiary_age_hours"]
    }
    if payload.shift_amount_multiplier != 1.0:
        cur_vals["amount_paise_log"] = cur_vals["amount_paise_log"] + float(
            __import__("math").log(payload.shift_amount_multiplier)
        )
        cur_vals["txn_count_24h"] = cur_vals["txn_count_24h"] + 4.0

    m = compute_drift_report(
        db,
        model_version=mv,
        reference_df_values=ref_vals,
        current_df_values=cur_vals,
        window_label=payload.window_label,
        actor_user_id=principal.user.id,
    )
    return {
        "drift_metric_id": m.id,
        "drift_detected": m.drift_detected,
        "js_divergence_score": m.js_divergence_score,
        "ks_pvalue_min": m.ks_pvalue_min,
        "feature_psi": json.loads(m.feature_psi_json),
    }


@router.get("/models/{model_id}/metrics")
def get_model_detailed_metrics(
    model_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    mv = db.get(ModelVersion, model_id)
    if mv is None:
        raise HTTPException(status_code=404, detail="Model version not found.")
    metrics = (
        db.execute(select(ModelMetric).where(ModelMetric.model_version_id == mv.id)).scalars().all()
    )
    importance = []
    art = db.execute(
        select(ModelArtifact).where(ModelArtifact.model_version_id == mv.id)
    ).scalar_one_or_none()
    if art:
        try:
            from app.fraud.model_lifecycle import load_verified_artifact

            bundle = load_verified_artifact(art)
            importance = compute_global_feature_importance(bundle)[:12]
        except Exception:
            importance = []
    return {
        "model_version_id": mv.id,
        "model_name": mv.model_name,
        "version": mv.version,
        "feature_importance": importance,
        "splits": [
            {
                "split_name": m.split_name,
                "accuracy": m.accuracy,
                "precision": m.precision,
                "recall": m.recall,
                "f1_score": m.f1_score,
                "fpr": m.fpr,
                "roc_auc": m.roc_auc,
                "pr_auc": m.pr_auc,
                "brier_score": m.brier_score,
                "confusion_matrix": json.loads(m.confusion_matrix_json),
                "curves": json.loads(m.extra_curves_json),
            }
            for m in metrics
        ],
    }


@router.post("/models/{model_id}/promote")
def promote_model(
    model_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    mv = db.get(ModelVersion, model_id)
    if mv is None:
        raise HTTPException(status_code=404, detail="Model version not found.")
    ip_addr, corr_id = _req_meta(request)
    try:
        promoted = promote_model_version(
            db,
            model_version=mv,
            actor_user_id=principal.user.id,
            actor_email=principal.user.email,
            ip_address=ip_addr,
            correlation_id=corr_id,
        )
    except (ValueError, ModelSecurityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"id": promoted.id, "model_name": promoted.model_name, "status": promoted.status}


@router.post("/models/{model_id}/rollback")
def rollback_model(
    model_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return promote_model(model_id, request, principal, db)


@router.get("/datasets")
def list_datasets(
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    rows = (
        db.execute(select(DatasetVersion).order_by(DatasetVersion.created_at.desc()).limit(30))
        .scalars()
        .all()
    )
    return [
        {
            "id": d.id,
            "dataset_tag": d.dataset_tag,
            "profile": d.profile,
            "seed": d.seed,
            "fraud_prevalence": d.fraud_prevalence,
            "total_rows": d.total_rows,
            "train_rows": d.train_rows,
            "val_rows": d.val_rows,
            "test_rows": d.test_rows,
            "positive_count": d.positive_count,
            "fingerprint_sha256": d.fingerprint_sha256,
            "created_at": d.created_at.isoformat(),
        }
        for d in rows
    ]


@router.post("/datasets/generate", status_code=status.HTTP_201_CREATED)
def generate_fraud_dataset_endpoint(
    payload: GenerateFraudDatasetRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:train"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    df, meta = generate_fraud_dataframe(
        profile=payload.profile, seed=payload.seed, fraud_prevalence=payload.fraud_prevalence
    )
    tr, va, te, _ = chronological_and_account_split(df)
    dv = register_dataset_version(
        db,
        meta=meta,
        train_rows=len(tr),
        val_rows=len(va),
        test_rows=len(te),
        actor_user_id=principal.user.id,
    )
    return {
        "id": dv.id,
        "dataset_tag": dv.dataset_tag,
        "meta": meta,
    }


@router.get("/datasets/{dataset_id}/summary")
def get_dataset_summary(
    dataset_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_permissions("models:read"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    dv = db.get(DatasetVersion, dataset_id)
    if dv is None:
        raise HTTPException(status_code=404, detail="Dataset version not found.")
    return {
        "id": dv.id,
        "dataset_tag": dv.dataset_tag,
        "metadata": json.loads(dv.metadata_json),
    }
