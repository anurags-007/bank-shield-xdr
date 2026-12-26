"""ML Training, Evaluation, Calibration, MLflow Tracking, Safe Serialization & Lifecycle."""

import hashlib
import json
import time
import tracemalloc
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import mlflow
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from sqlalchemy.orm import Session
from xgboost import XGBClassifier

from app.core.audit import record_audit_log
from app.core.events import emit_security_event
from app.core.security import utc_now
from app.fraud.dataset_engine import (
    chronological_and_account_split,
    generate_fraud_dataframe,
    register_dataset_version,
)
from app.fraud.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, assert_no_leakage_columns
from app.models.fraud import (
    FeatureSchemaVersion,
    ModelArtifact,
    ModelMetric,
    ModelTrainingRun,
    ModelVersion,
)

MODEL_STORAGE_ROOT = (Path(__file__).resolve().parents[2] / "data" / "model_registry").resolve()
MLFLOW_TRACKING_DIR = (Path(__file__).resolve().parents[2] / "data" / "mlruns").resolve()

# In-process cache of verified active model bundle
_ACTIVE_MODEL_CACHE: dict[str, Any] = {"version_id": None, "bundle": None}


class ModelSecurityError(Exception):
    """Raised when an untrusted path or SHA-256 hash mismatch is detected."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_feature_schema_version(db: Session) -> None:
    row = db.execute(
        select(FeatureSchemaVersion).where(FeatureSchemaVersion.version == FEATURE_SCHEMA_VERSION)
    ).scalar_one_or_none()
    if row is None:
        from app.fraud.features import FORBIDDEN_LEAKAGE_COLUMNS

        db.add(
            FeatureSchemaVersion(
                version=FEATURE_SCHEMA_VERSION,
                feature_names_json=json.dumps(FEATURE_NAMES),
                forbidden_leakage_columns_json=json.dumps(sorted(FORBIDDEN_LEAKAGE_COLUMNS)),
                description=(
                    "Point-in-time Phase 4 banking fraud feature schema (zero future leakage)."
                ),
            )
        )
        db.commit()


def deterministic_rule_baseline_scores(df: pd.DataFrame) -> np.ndarray:
    """Model E: Pure deterministic rule baseline returning heuristic [0, 1] scores."""
    score = np.zeros(len(df), dtype=float)
    score += np.where(df["amount_to_avg_ratio"] >= 3.0, 0.25, 0.0)
    score += np.where(df["device_recognized"] == 0, 0.20, 0.0)
    score += np.where(df["recent_failed_logins_1h"] >= 2, 0.25, 0.0)
    score += np.where(df["beneficiary_age_hours"] < 6.0, 0.20, 0.0)
    score += np.where(df["siem_high_crit_alerts_24h"] >= 1, 0.25, 0.0)
    score += np.where(df["txn_count_1h"] >= 5, 0.20, 0.0)
    score += np.where(df["dormancy_days"] >= 60.0, 0.20, 0.0)
    return np.clip(score, 0.0, 1.0)


def _select_validation_threshold(y_val: np.ndarray, probs_val: np.ndarray) -> float:
    """Choose threshold on validation set targeting FPR <= 5% while maximizing recall/F1."""
    best_thresh = 0.5
    best_score = -1.0
    for thresh in np.linspace(0.10, 0.90, 33):
        preds = (probs_val >= thresh).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, preds, labels=[0, 1]).ravel()
        fpr = fp / max(1, fp + tn)
        f1 = f1_score(y_val, preds, zero_division=0)
        rec = recall_score(y_val, preds, zero_division=0)
        # Prefer thresholds that respect FPR <= 0.05
        objective = (rec + f1) if fpr <= 0.05 else (f1 - fpr)
        if objective > best_score:
            best_score = objective
            best_thresh = float(thresh)
    return round(best_thresh, 3)


def _compute_metrics_dict(
    y_true: np.ndarray,
    probs: np.ndarray,
    threshold: float,
    *,
    is_probabilistic: bool = True,
    train_s: float = 0.0,
    p50_ms: float = 0.0,
    p95_ms: float = 0.0,
    artifact_kb: float = 0.0,
) -> dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    specificity = tn / max(1, tn + fp)
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)

    has_both_classes = len(np.unique(y_true)) == 2
    roc_auc = float(roc_auc_score(y_true, probs)) if has_both_classes else None
    pr_auc = float(average_precision_score(y_true, probs)) if has_both_classes else None
    brier = float(brier_score_loss(y_true, np.clip(probs, 0.0, 1.0))) if is_probabilistic else None

    # Precision at top 5% review capacity
    top_k = max(1, int(len(y_true) * 0.05))
    top_idx = np.argsort(probs)[::-1][:top_k]
    prec_at_cap = float(y_true[top_idx].mean()) if len(top_idx) > 0 else 0.0

    curves: dict[str, Any] = {}
    if has_both_classes:
        fpr_c, tpr_c, _ = roc_curve(y_true, probs)
        prec_c, rec_c, _ = precision_recall_curve(y_true, probs)
        step_r = max(1, len(fpr_c) // 25)
        step_p = max(1, len(prec_c) // 25)
        curves = {
            "roc": [
                {"fpr": round(float(a), 4), "tpr": round(float(b), 4)}
                for a, b in zip(fpr_c[::step_r], tpr_c[::step_r], strict=False)
            ],
            "pr": [
                {"recall": round(float(r), 4), "precision": round(float(p), 4)}
                for r, p in zip(rec_c[::step_p], prec_c[::step_p], strict=False)
            ],
        }

    return {
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "specificity": round(float(specificity), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, preds)), 4),
        "brier_score": round(brier, 5) if brier is not None else None,
        "precision_at_capacity": round(prec_at_cap, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "extra_curves": curves,
        "training_duration_s": round(train_s, 3),
        "inference_p50_ms": round(p50_ms, 3),
        "inference_p95_ms": round(p95_ms, 3),
        "artifact_size_kb": round(artifact_kb, 2),
    }


def _save_trusted_artifact(
    model_name: str, version: str, bundle: dict[str, Any]
) -> tuple[Path, str, int]:
    MODEL_STORAGE_ROOT.mkdir(parents=True, exist_ok=True)
    target = (MODEL_STORAGE_ROOT / f"{model_name}_{version}.joblib").resolve()
    if not str(target).startswith(str(MODEL_STORAGE_ROOT)):
        raise ModelSecurityError("Refusing to write artifact outside trusted MODEL_STORAGE_ROOT.")
    joblib.dump(bundle, target, compress=3)
    digest = _sha256_file(target)
    return target, digest, target.stat().st_size


def load_verified_artifact(artifact: ModelArtifact) -> dict[str, Any]:
    """Load a Joblib model artifact ONLY after verifying path containment and SHA-256 hash."""
    path = Path(artifact.artifact_path).resolve()
    if not str(path).startswith(str(MODEL_STORAGE_ROOT)):
        raise ModelSecurityError("Blocked attempt to load model artifact outside trusted registry.")
    if not path.exists():
        raise ModelSecurityError(f"Model artifact file missing: {path.name}")
    actual_hash = _sha256_file(path)
    if actual_hash != artifact.sha256_hash:
        raise ModelSecurityError(
            "Model artifact SHA-256 integrity mismatch! Refusing deserialization."
        )
    return joblib.load(path)


def _score_bundle_batch(bundle: dict[str, Any], x_df: pd.DataFrame) -> np.ndarray:
    x_feats = x_df[FEATURE_NAMES]
    assert_no_leakage_columns(list(x_feats.columns))
    x_mat = x_feats.to_numpy(dtype=float)
    imputer = bundle.get("imputer")
    scaler = bundle.get("scaler")
    est = bundle["estimator"]
    x_proc = imputer.transform(x_mat) if imputer is not None else x_mat
    if scaler is not None:
        x_proc = scaler.transform(x_proc)
    if bundle["model_name"] == "isolation_forest":
        # decision_function > 0 is normal, < 0 is anomaly; map to [0, 1] risk probability proxy
        raw = -est.decision_function(x_proc)
        return 1.0 / (1.0 + np.exp(-3.0 * raw))
    probs = np.asarray(est.predict_proba(x_proc)[:, 1], dtype=float)
    if "platt_coef" in bundle and "platt_intercept" in bundle:
        clipped = np.clip(probs, 1e-6, 1.0 - 1e-6)
        logits = np.log(clipped / (1.0 - clipped))
        probs = 1.0 / (1.0 + np.exp(-(bundle["platt_coef"] * logits + bundle["platt_intercept"])))
    return probs


def _benchmark_single_row_latency(
    bundle: dict[str, Any], sample_df: pd.DataFrame
) -> tuple[float, float]:
    n_samples = min(30, len(sample_df))
    latencies: list[float] = []
    for i in range(n_samples):
        row = sample_df.iloc[i : i + 1]
        t0 = time.perf_counter()
        _score_bundle_batch(bundle, row)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    if not latencies:
        return 0.0, 0.0
    return float(np.percentile(latencies, 50)), float(np.percentile(latencies, 95))


def _record_metric_row(
    db: Session, model_version_id: str, split_name: str, m: dict[str, Any]
) -> None:
    db.add(
        ModelMetric(
            model_version_id=model_version_id,
            split_name=split_name,
            accuracy=m["accuracy"],
            precision=m["precision"],
            recall=m["recall"],
            f1_score=m["f1_score"],
            specificity=m["specificity"],
            fpr=m["fpr"],
            fnr=m["fnr"],
            roc_auc=m["roc_auc"],
            pr_auc=m["pr_auc"],
            balanced_accuracy=m["balanced_accuracy"],
            brier_score=m["brier_score"],
            precision_at_capacity=m["precision_at_capacity"],
            confusion_matrix_json=json.dumps(m["confusion_matrix"]),
            extra_curves_json=json.dumps(m["extra_curves"]),
            training_duration_s=m["training_duration_s"],
            inference_p50_ms=m["inference_p50_ms"],
            inference_p95_ms=m["inference_p95_ms"],
            artifact_size_kb=m["artifact_size_kb"],
        )
    )


def train_and_evaluate_suite(
    db: Session,
    *,
    profile: str = "small",
    seed: int = 20261226,
    fraud_prevalence: float = 0.02,
    actor_user_id: str | None = None,
    actor_email: str = "ml-pipeline",
    auto_promote_if_none_active: bool = False,
) -> dict[str, Any]:
    """Train & compare all 5 models on strict chronological splits without leakage."""
    ensure_feature_schema_version(db)
    tracemalloc.start()
    run_t0 = time.perf_counter()

    df, ds_meta = generate_fraud_dataframe(
        profile=profile, seed=seed, fraud_prevalence=fraud_prevalence
    )
    train_df, val_df, test_df, unseen_test_df = chronological_and_account_split(df)

    # Enforce strict chronological ordering (zero future timestamps in train)
    if int(train_df["timestamp_epoch"].max()) > int(val_df["timestamp_epoch"].min()):
        raise ValueError("Chronological split violation: train overlaps validation timestamps.")
    if int(val_df["timestamp_epoch"].max()) > int(test_df["timestamp_epoch"].min()):
        raise ValueError("Chronological split violation: validation overlaps test timestamps.")

    ds_ver = register_dataset_version(
        db,
        meta=ds_meta,
        train_rows=len(train_df),
        val_rows=len(val_df),
        test_rows=len(test_df),
        actor_user_id=actor_user_id,
    )

    run_code = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    training_run = ModelTrainingRun(
        run_code=run_code,
        dataset_version_id=ds_ver.id,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        status="RUNNING",
        hyperparams_json=json.dumps(
            {"profile": profile, "seed": seed, "prevalence": fraud_prevalence}
        ),
        started_by_user_id=actor_user_id,
    )
    db.add(training_run)
    db.flush()

    MLFLOW_TRACKING_DIR.mkdir(parents=True, exist_ok=True)
    mlflow.set_tracking_uri(MLFLOW_TRACKING_DIR.as_uri())
    mlflow.set_experiment("bankshield-fraud-detection")

    x_train = train_df[FEATURE_NAMES].to_numpy(dtype=float)
    y_train = train_df["is_fraud"].to_numpy(dtype=int)
    y_val = val_df["is_fraud"].to_numpy(dtype=int)
    y_test = test_df["is_fraud"].to_numpy(dtype=int)

    # Training-only imputation & scaling (never fit on validation or test!)
    imputer = SimpleImputer(strategy="median")
    x_train_imp = imputer.fit_transform(x_train)
    scaler = StandardScaler()
    x_train_scaled = scaler.fit_transform(x_train_imp)

    pos_cnt = max(1, int(y_train.sum()))
    neg_cnt = max(1, int((y_train == 0).sum()))
    scale_pos = neg_cnt / pos_cnt

    ver_tag = f"v{datetime.now(UTC).strftime('%Y%m%d.%H%M%S')}.{uuid.uuid4().hex[:4]}"
    results_summary: list[dict[str, Any]] = []

    with mlflow.start_run(run_name=run_code) as mlf_run:
        training_run.mlflow_run_id = mlf_run.info.run_id
        mlflow.log_params(
            {
                "dataset_profile": profile,
                "seed": seed,
                "fraud_prevalence": fraud_prevalence,
                "train_rows": len(train_df),
                "val_rows": len(val_df),
                "test_rows": len(test_df),
            }
        )

        specs: list[tuple[str, Any, Any, str]] = [
            (
                "logistic_regression",
                CalibratedClassifierCV(
                    LogisticRegression(max_iter=500, class_weight="balanced", random_state=seed),
                    method="sigmoid",
                    cv=3,
                ),
                scaler,
                "sigmoid",
            ),
            (
                "random_forest",
                CalibratedClassifierCV(
                    RandomForestClassifier(
                        n_estimators=100,
                        max_depth=10,
                        min_samples_leaf=3,
                        class_weight="balanced_subsample",
                        random_state=seed,
                        n_jobs=2,
                    ),
                    method="sigmoid",
                    cv=3,
                ),
                None,
                "sigmoid",
            ),
            (
                "xgboost",
                XGBClassifier(
                    n_estimators=120,
                    max_depth=5,
                    learning_rate=0.08,
                    subsample=0.85,
                    colsample_bytree=0.85,
                    scale_pos_weight=min(scale_pos, 15.0),
                    eval_metric="logloss",
                    random_state=seed,
                    n_jobs=2,
                ),
                None,
                "platt_sigmoid_20pct",
            ),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=100,
                    contamination=min(0.2, max(0.005, fraud_prevalence)),
                    random_state=seed,
                    n_jobs=2,
                ),
                scaler,
                "unsupervised_sigmoid",
            ),
        ]

        created_model_versions: list[tuple[ModelVersion, dict[str, Any]]] = []

        for model_name, est, use_scaler, cal_method in specs:
            mt0 = time.perf_counter()
            x_fit = x_train_scaled if use_scaler is not None else x_train_imp
            platt_params: dict[str, float] = {}
            if model_name == "isolation_forest":
                est.fit(x_fit)
            elif model_name == "xgboost" and len(y_train) >= 100 and int(y_train.sum()) >= 5:
                cal_cut = int(len(x_fit) * 0.80)
                est.fit(x_fit[:cal_cut], y_train[:cal_cut])
                y_cal = y_train[cal_cut:]
                if int(y_cal.sum()) >= 2 and int((y_cal == 0).sum()) >= 2:
                    raw_p = np.clip(est.predict_proba(x_fit[cal_cut:])[:, 1], 1e-6, 1.0 - 1e-6)
                    logits = np.log(raw_p / (1.0 - raw_p)).reshape(-1, 1)
                    platt = LogisticRegression(random_state=seed)
                    platt.fit(logits, y_cal)
                    platt_params = {
                        "platt_coef": float(platt.coef_[0, 0]),
                        "platt_intercept": float(platt.intercept_[0]),
                    }
            else:
                est.fit(x_fit, y_train)
            train_s = time.perf_counter() - mt0

            bundle = {
                "model_name": model_name,
                "version": ver_tag,
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "feature_names": FEATURE_NAMES,
                "imputer": imputer,
                "scaler": use_scaler,
                "estimator": est,
                "training_medians": imputer.statistics_.tolist(),
                **platt_params,
            }
            art_path, art_hash, art_bytes = _save_trusted_artifact(model_name, ver_tag, bundle)
            art_kb = art_bytes / 1024.0

            val_probs = _score_bundle_batch(bundle, val_df)
            thresh = _select_validation_threshold(y_val, val_probs)
            test_probs = _score_bundle_batch(bundle, test_df)
            p50_ms, p95_ms = _benchmark_single_row_latency(bundle, test_df)

            mv = ModelVersion(
                model_name=model_name,
                version=ver_tag,
                training_run_id=training_run.id,
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                status="CANDIDATE",
                is_default=False,
                calibration_method=cal_method,
                selected_threshold=thresh,
            )
            db.add(mv)
            db.flush()
            db.add(
                ModelArtifact(
                    model_version_id=mv.id,
                    artifact_path=str(art_path),
                    sha256_hash=art_hash,
                    format="JOBLIB_TRUSTED",
                    size_bytes=art_bytes,
                )
            )

            is_prob = model_name != "isolation_forest"
            val_m = _compute_metrics_dict(
                y_val,
                val_probs,
                thresh,
                is_probabilistic=is_prob,
                train_s=train_s,
                artifact_kb=art_kb,
            )
            test_m = _compute_metrics_dict(
                y_test,
                test_probs,
                thresh,
                is_probabilistic=is_prob,
                train_s=train_s,
                p50_ms=p50_ms,
                p95_ms=p95_ms,
                artifact_kb=art_kb,
            )
            _record_metric_row(db, mv.id, "val", val_m)
            _record_metric_row(db, mv.id, "test", test_m)

            # Unseen-account evaluation
            if len(unseen_test_df) >= 10 and unseen_test_df["is_fraud"].sum() >= 1:
                unseen_probs = _score_bundle_batch(bundle, unseen_test_df)
                unseen_m = _compute_metrics_dict(
                    unseen_test_df["is_fraud"].to_numpy(dtype=int),
                    unseen_probs,
                    thresh,
                    is_probabilistic=is_prob,
                )
                _record_metric_row(db, mv.id, "unseen_accounts", unseen_m)

            # Channel & segment slice evaluations
            slices = {
                "slice_upi": test_df["channel"] == "UPI",
                "slice_imps": test_df["channel"] == "IMPS",
                "slice_neft": test_df["channel"] == "NEFT",
                "slice_rtgs": test_df["channel"] == "RTGS",
                "slice_corporate": test_df["channel"] == "CORPORATE",
                "slice_new_acct": test_df["account_age_days"] < 60.0,
                "slice_established_acct": test_df["account_age_days"] >= 60.0,
                "slice_high_val": test_df["amount_paise"] >= 5_000_000,
                "slice_low_val": test_df["amount_paise"] < 5_000_000,
            }
            for s_name, mask in slices.items():
                sub = test_df[mask]
                if len(sub) >= 10 and sub["is_fraud"].sum() >= 1:
                    sub_probs = _score_bundle_batch(bundle, sub)
                    _record_metric_row(
                        db,
                        mv.id,
                        s_name,
                        _compute_metrics_dict(
                            sub["is_fraud"].to_numpy(dtype=int),
                            sub_probs,
                            thresh,
                            is_probabilistic=is_prob,
                        ),
                    )

            mlflow.log_metrics(
                {
                    f"{model_name}_test_pr_auc": test_m["pr_auc"] or 0.0,
                    f"{model_name}_test_roc_auc": test_m["roc_auc"] or 0.0,
                    f"{model_name}_test_recall": test_m["recall"],
                    f"{model_name}_test_fpr": test_m["fpr"],
                }
            )
            created_model_versions.append((mv, test_m))
            results_summary.append(
                {
                    "model_version_id": mv.id,
                    "model_name": model_name,
                    "version": ver_tag,
                    "threshold": thresh,
                    "test_metrics": test_m,
                }
            )

        # Model E: Deterministic Rule Baseline (comparison benchmark)
        base_val = deterministic_rule_baseline_scores(val_df)
        base_thresh = _select_validation_threshold(y_val, base_val)
        base_test = deterministic_rule_baseline_scores(test_df)
        base_mv = ModelVersion(
            model_name="deterministic_baseline",
            version=ver_tag,
            training_run_id=training_run.id,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            status="CANDIDATE",
            is_default=False,
            calibration_method="rule_heuristic",
            selected_threshold=base_thresh,
        )
        db.add(base_mv)
        db.flush()
        base_m = _compute_metrics_dict(y_test, base_test, base_thresh, is_probabilistic=False)
        _record_metric_row(db, base_mv.id, "test", base_m)
        results_summary.append(
            {
                "model_version_id": base_mv.id,
                "model_name": "deterministic_baseline",
                "version": ver_tag,
                "threshold": base_thresh,
                "test_metrics": base_m,
            }
        )

    # Select evidence-based recommended candidate (PR-AUC primary, Recall@FPR<=5% tie-breaker)
    supervised_cands = [
        r
        for r in results_summary
        if r["model_name"] in {"logistic_regression", "random_forest", "xgboost"}
    ]
    best_cand = max(
        supervised_cands,
        key=lambda r: (
            r["test_metrics"]["pr_auc"] or 0.0,
            r["test_metrics"]["recall"] if r["test_metrics"]["fpr"] <= 0.05 else 0.0,
            -r["test_metrics"]["inference_p95_ms"],
        ),
    )

    # Optionally activate recommended model during bootstrap if no active model exists
    existing_active = db.execute(
        select(ModelVersion).where(ModelVersion.status == "ACTIVE")
    ).scalar_one_or_none()
    if auto_promote_if_none_active and existing_active is None:
        chosen_mv = db.get(ModelVersion, best_cand["model_version_id"])
        if chosen_mv:
            chosen_mv.status = "ACTIVE"
            chosen_mv.is_default = True
            chosen_mv.approved_by_user_id = actor_user_id
            chosen_mv.promoted_at = utc_now()
            _ACTIVE_MODEL_CACHE["version_id"] = None
            _ACTIVE_MODEL_CACHE["bundle"] = None

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    training_run.status = "COMPLETED"
    training_run.duration_seconds = round(time.perf_counter() - run_t0, 2)
    training_run.peak_memory_mb = round(peak_bytes / 1048576.0, 2)
    training_run.completed_at = utc_now()

    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="FRAUD_MODEL_TRAINING_COMPLETED",
        resource_type="model_training_run",
        resource_id=training_run.id,
        outcome="SUCCESS",
        details={
            "run_code": run_code,
            "recommended_model": best_cand["model_name"],
            "recommended_pr_auc": best_cand["test_metrics"]["pr_auc"],
        },
    )
    db.commit()

    return {
        "training_run_id": training_run.id,
        "run_code": run_code,
        "dataset_version_id": ds_ver.id,
        "dataset_tag": ds_ver.dataset_tag,
        "duration_seconds": training_run.duration_seconds,
        "peak_memory_mb": training_run.peak_memory_mb,
        "recommended_default": best_cand["model_name"],
        "models": results_summary,
    }


def promote_model_version(
    db: Session,
    *,
    model_version: ModelVersion,
    actor_user_id: str,
    actor_email: str,
    ip_address: str = "127.0.0.1",
    correlation_id: str = "model-promote",
) -> ModelVersion:
    if model_version.model_name == "deterministic_baseline":
        raise ValueError("Deterministic baseline has no serialized ML artifact to promote.")
    art = db.execute(
        select(ModelArtifact).where(ModelArtifact.model_version_id == model_version.id)
    ).scalar_one_or_none()
    if art is None:
        raise ValueError("Model artifact record missing.")
    # Verify artifact integrity before promoting!
    bundle = load_verified_artifact(art)

    current_actives = (
        db.execute(select(ModelVersion).where(ModelVersion.status == "ACTIVE")).scalars().all()
    )
    for act in current_actives:
        act.status = "RETIRED"
        act.is_default = False

    model_version.status = "ACTIVE"
    model_version.is_default = True
    model_version.approved_by_user_id = actor_user_id
    model_version.promoted_at = utc_now()

    _ACTIVE_MODEL_CACHE["version_id"] = model_version.id
    _ACTIVE_MODEL_CACHE["bundle"] = bundle

    emit_security_event(
        db,
        event_type="FRAUD_MODEL_VERSION_CHANGED",
        category="FRAUD_MODEL",
        severity="MEDIUM",
        summary=f"Promoted {model_version.model_name} {model_version.version} to ACTIVE",
        correlation_id=correlation_id,
        actor_user_id=actor_user_id,
        ip_address=ip_address,
        metadata={"model_version_id": model_version.id, "model_name": model_version.model_name},
    )
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="FRAUD_MODEL_PROMOTED",
        resource_type="model_version",
        resource_id=model_version.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"model_name": model_version.model_name, "version": model_version.version},
    )
    db.commit()
    db.refresh(model_version)
    return model_version


def get_active_model_bundle(db: Session) -> tuple[ModelVersion | None, dict[str, Any] | None]:
    """Load and SHA-256-verify the currently ACTIVE model artifact."""
    mv = db.execute(
        select(ModelVersion).where(ModelVersion.status == "ACTIVE")
    ).scalar_one_or_none()
    if mv is None:
        return None, None
    if _ACTIVE_MODEL_CACHE["version_id"] == mv.id and _ACTIVE_MODEL_CACHE["bundle"] is not None:
        return mv, _ACTIVE_MODEL_CACHE["bundle"]

    art = db.execute(
        select(ModelArtifact).where(ModelArtifact.model_version_id == mv.id)
    ).scalar_one_or_none()
    if art is None:
        return mv, None
    bundle = load_verified_artifact(art)
    _ACTIVE_MODEL_CACHE["version_id"] = mv.id
    _ACTIVE_MODEL_CACHE["bundle"] = bundle
    return mv, bundle


def clear_active_model_cache() -> None:
    _ACTIVE_MODEL_CACHE["version_id"] = None
    _ACTIVE_MODEL_CACHE["bundle"] = None
