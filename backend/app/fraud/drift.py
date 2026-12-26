"""Model Drift Monitoring using PSI, Jensen-Shannon Divergence, and Kolmogorov-Smirnov."""

import json

import numpy as np
from scipy.spatial.distance import jensenshannon
from scipy.stats import ks_2samp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.events import emit_security_event
from app.models.fraud import (
    FraudFeatureSnapshot,
    FraudPrediction,
    ModelDriftAlert,
    ModelDriftMetric,
    ModelVersion,
    RiskScore,
)
from app.siem.rule_engine import run_detection_pipeline

DRIFT_MONITOR_FEATURES = [
    "amount_paise_log",
    "txn_count_24h",
    "device_recognized",
    "beneficiary_age_hours",
]


def _compute_psi(ref: np.ndarray, cur: np.ndarray, bins: int = 10) -> float:
    if len(ref) < 5 or len(cur) < 5:
        return 0.0
    quantiles = np.linspace(0, 100, bins + 1)
    edges = np.unique(np.percentile(ref, quantiles))
    if len(edges) < 3:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf
    ref_counts, _ = np.histogram(ref, bins=edges)
    cur_counts, _ = np.histogram(cur, bins=edges)
    ref_pct = np.clip(ref_counts / max(1, len(ref)), 1e-4, 1.0)
    cur_pct = np.clip(cur_counts / max(1, len(cur)), 1e-4, 1.0)
    return float(np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct)))


def _compute_js(ref: np.ndarray, cur: np.ndarray, bins: int = 10) -> float:
    if len(ref) < 5 or len(cur) < 5:
        return 0.0
    edges = np.linspace(min(ref.min(), cur.min()), max(ref.max(), cur.max()) + 1e-6, bins + 1)
    p = np.histogram(ref, bins=edges)[0].astype(float) + 1e-4
    q = np.histogram(cur, bins=edges)[0].astype(float) + 1e-4
    p /= p.sum()
    q /= q.sum()
    return float(jensenshannon(p, q))


def compute_drift_report(
    db: Session,
    *,
    model_version: ModelVersion,
    reference_df_values: dict[str, np.ndarray],
    current_df_values: dict[str, np.ndarray],
    window_label: str = "live_window",
    psi_threshold: float = 0.25,
    js_threshold: float = 0.15,
    actor_user_id: str | None = None,
) -> ModelDriftMetric:
    """Compute PSI, JS divergence, and KS p-value across monitored features."""
    psi_map: dict[str, float] = {}
    js_scores: list[float] = []
    ks_pvals: list[float] = []
    missing_count = 0
    total_vals = 0

    for feat in DRIFT_MONITOR_FEATURES:
        ref_arr = np.asarray(reference_df_values.get(feat, []), dtype=float)
        cur_arr = np.asarray(current_df_values.get(feat, []), dtype=float)
        if len(cur_arr) == 0 or len(ref_arr) == 0:
            continue
        missing_count += int(np.isnan(cur_arr).sum())
        total_vals += len(cur_arr)
        ref_clean = ref_arr[~np.isnan(ref_arr)]
        cur_clean = cur_arr[~np.isnan(cur_arr)]
        psi_val = _compute_psi(ref_clean, cur_clean)
        js_val = _compute_js(ref_clean, cur_clean)
        psi_map[feat] = round(psi_val, 4)
        js_scores.append(js_val)
        if len(ref_clean) >= 5 and len(cur_clean) >= 5:
            _, pval = ks_2samp(ref_clean, cur_clean)
            ks_pvals.append(float(pval))

    max_psi = max(psi_map.values(), default=0.0)
    mean_js = float(np.mean(js_scores)) if js_scores else 0.0
    min_ks_p = min(ks_pvals) if ks_pvals else 1.0
    miss_rate = round(missing_count / max(1, total_vals), 4)

    preds = [
        p.fraud_probability
        for p in db.execute(
            select(FraudPrediction)
            .where(FraudPrediction.model_version_id == model_version.id)
            .order_by(FraudPrediction.created_at.desc())
            .limit(500)
        )
        .scalars()
        .all()
        if p.fraud_probability is not None
    ]
    rscores = [
        r.composite_score
        for r in db.execute(select(RiskScore).order_by(RiskScore.created_at.desc()).limit(500))
        .scalars()
        .all()
    ]

    sample_n = max((len(v) for v in current_df_values.values()), default=0)
    drift_detected = (max_psi >= psi_threshold) or (mean_js >= js_threshold) or (min_ks_p < 0.01)

    metric = ModelDriftMetric(
        model_version_id=model_version.id,
        window_label=window_label,
        feature_psi_json=json.dumps(psi_map),
        js_divergence_score=round(mean_js, 4),
        ks_pvalue_min=round(min_ks_p, 6),
        missingness_rate=miss_rate,
        mean_pred_prob=round(float(np.mean(preds)), 4) if preds else 0.0,
        mean_risk_score=round(float(np.mean(rscores)), 2) if rscores else 0.0,
        sample_count=sample_n,
        drift_detected=drift_detected,
    )
    db.add(metric)
    db.flush()

    if drift_detected:
        summary = (
            f"Model drift detected on {model_version.model_name} {model_version.version} "
            f"(max_psi={max_psi:.3f}, js={mean_js:.3f}, min_ks_p={min_ks_p:.4g})"
        )
        db.add(
            ModelDriftAlert(
                drift_metric_id=metric.id,
                model_version_id=model_version.id,
                severity="HIGH",
                summary=summary[:255],
                details_json=json.dumps({"psi": psi_map, "js": mean_js, "ks_p_min": min_ks_p}),
            )
        )
        evt = emit_security_event(
            db,
            event_type="FRAUD_MODEL_DRIFT_DETECTED",
            category="FRAUD_MODEL",
            severity="HIGH",
            summary=summary[:255],
            actor_user_id=actor_user_id,
            metadata={"psi": psi_map, "js": mean_js, "ks_p_min": min_ks_p},
        )
        run_detection_pipeline(db, events=[evt], mode="LIVE", executed_by=actor_user_id)

    db.commit()
    db.refresh(metric)
    return metric


def extract_stored_snapshot_arrays(db: Session, limit: int = 500) -> dict[str, np.ndarray]:
    rows = (
        db.execute(
            select(FraudFeatureSnapshot)
            .order_by(FraudFeatureSnapshot.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    buckets: dict[str, list[float]] = {f: [] for f in DRIFT_MONITOR_FEATURES}
    for row in rows:
        feats = json.loads(row.features_json)
        for f in DRIFT_MONITOR_FEATURES:
            if f in feats:
                buckets[f].append(float(feats[f]))
    return {k: np.asarray(v, dtype=float) for k, v in buckets.items()}
