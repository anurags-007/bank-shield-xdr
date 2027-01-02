"""Phase 7 Extended ML Quality, Calibration & Precision-Recall Tradeoff Review.

Strictly isolates training, validation (for calibration/threshold selection), and untouched
holdout test evaluation across:
  1. UNSW-NB15 (checking train/test exact feature overlap, train-only Platt/sigmoid calibration,
     and validation-chosen operating points targeting <=1%, <=3%, <=5%, <=10% val FPR).
  2. ULB European Credit Card Fraud (OpenML 1597, chronological/sequential split without Time,
     checking duplicate overlap, calibrated RF/XGBoost/LR, and Recall vs FPR trade-off across
     <=0.05%, <=0.1%, <=0.5%, <=1.0% validation FPR).

Never tunes thresholds on test holdout. All financial/intrusion ML remains SHADOW_RECOMMENDATION_ONLY.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.datasets import fetch_openml
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from xgboost import XGBClassifier

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "backend" / "data" / "datasets"
OUT_PATH = REPO_ROOT / "benchmarks" / "phase7-ml-calibration-review.json"


class PlattCalibratedWrapper:
    """Out-of-fold train-only Platt sigmoid calibrator compatible with XGBoost & sklearn 1.6+."""

    def __init__(self, base_factory: Any) -> None:
        self._factory = base_factory
        self._base: Any = None
        self._cal = LogisticRegression(max_iter=300, random_state=42)

    def fit(self, X: np.ndarray, y: np.ndarray) -> "PlattCalibratedWrapper":
        skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=42)
        oof = np.zeros(len(y), dtype=np.float64)
        for tr_idx, va_idx in skf.split(X, y):
            m = self._factory()
            m.fit(X[tr_idx], y[tr_idx])
            oof[va_idx] = np.clip(m.predict_proba(X[va_idx])[:, 1], 1e-6, 1.0 - 1e-6)
        logits = np.log(oof / (1.0 - oof)).reshape(-1, 1)
        self._cal.fit(logits, y)
        self._base = self._factory()
        self._base.fit(X, y)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        p = np.clip(self._base.predict_proba(X)[:, 1], 1e-6, 1.0 - 1e-6)
        logits = np.log(p / (1.0 - p)).reshape(-1, 1)
        return self._cal.predict_proba(logits)


def _metrics_dict(y_true: np.ndarray, probs: np.ndarray, thr: float) -> dict[str, Any]:
    preds = (probs >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
    return {
        "threshold": round(float(thr), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 5),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 5),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 5),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 5),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 5),
        "brier": round(float(brier_score_loss(y_true, probs)), 5),
        "fpr": round(float(fp / max(fp + tn, 1)), 5),
        "fnr": round(float(fn / max(fn + tp, 1)), 5),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _best_val_threshold(
    y_val: np.ndarray, p_val: np.ndarray, max_fpr: float, objective: str = "f1"
) -> tuple[float, dict[str, Any]]:
    best_thr = 0.5
    best_score = -1.0
    for thr in np.linspace(0.005, 0.98, 196):
        preds = (p_val >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, preds).ravel()
        fpr = fp / max(fp + tn, 1)
        if fpr > max_fpr:
            continue
        score = (
            recall_score(y_val, preds, zero_division=0)
            if objective == "recall"
            else f1_score(y_val, preds, zero_division=0)
        )
        if score > best_score:
            best_score = score
            best_thr = float(thr)
    # If even 0.98 exceeded max_fpr, clamp conservatively to highest tested threshold
    if best_score < 0:
        best_thr = 0.98
    return best_thr, _metrics_dict(y_val, p_val, best_thr)


def review_unsw_nb15() -> dict[str, Any]:
    df_tr_raw = pd.read_csv(DATA_DIR / "UNSW_NB15_training-set.csv")
    df_te = pd.read_csv(DATA_DIR / "UNSW_NB15_testing-set.csv")
    feat_cols = [c for c in df_tr_raw.columns if c not in {"id", "attack_cat", "label"}]

    tr_dedup = df_tr_raw.drop_duplicates(subset=feat_cols + ["label"]).reset_index(drop=True)
    tr_keys = set(pd.util.hash_pandas_object(tr_dedup[feat_cols], index=False).tolist())
    te_hashes = pd.util.hash_pandas_object(df_te[feat_cols], index=False).tolist()
    overlap_mask = np.array([h in tr_keys for h in te_hashes], dtype=bool)

    y_all = tr_dedup["label"].astype(int).to_numpy()
    X_all = tr_dedup[feat_cols].copy()
    y_test = df_te["label"].astype(int).to_numpy()
    X_test = df_te[feat_cols].copy()
    cats_test = df_te["attack_cat"].astype(str).to_numpy()

    X_tr, X_val, y_tr, y_val = train_test_split(
        X_all, y_all, test_size=0.20, stratify=y_all, random_state=42
    )
    cat_cols = [c for c in feat_cols if X_all[c].dtype == "object"]
    num_cols = [c for c in feat_cols if c not in cat_cols]
    pre = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cat_cols),
        ]
    )
    X_tr_m = pre.fit_transform(X_tr)
    X_val_m = pre.transform(X_val)
    X_te_m = pre.transform(X_test)

    models = {
        "logistic_regression_balanced": LogisticRegression(
            max_iter=400, class_weight="balanced", random_state=42
        ),
        "random_forest_balanced": RandomForestClassifier(
            n_estimators=120,
            max_depth=18,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=42,
        ),
        "xgboost_weighted": XGBClassifier(
            n_estimators=180,
            max_depth=6,
            learning_rate=0.08,
            eval_metric="logloss",
            n_jobs=4,
            random_state=42,
        ),
        "xgboost_sigmoid_calibrated": PlattCalibratedWrapper(
            lambda: XGBClassifier(
                n_estimators=180,
                max_depth=6,
                learning_rate=0.08,
                eval_metric="logloss",
                n_jobs=4,
                random_state=42,
            )
        ),
    }

    comp: dict[str, Any] = {}
    for name, mdl in models.items():
        t0 = time.perf_counter()
        mdl.fit(X_tr_m, y_tr)
        fit_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        val_p = mdl.predict_proba(X_val_m)[:, 1]
        te_p = mdl.predict_proba(X_te_m)[:, 1]

        op_points: dict[str, Any] = {}
        for max_fpr in (0.01, 0.03, 0.05, 0.10):
            thr, val_m = _best_val_threshold(y_val, val_p, max_fpr=max_fpr, objective="f1")
            te_m = _metrics_dict(y_test, te_p, thr)
            op_points[f"val_fpr_cap_{int(max_fpr * 100)}pct"] = {
                "validation": val_m,
                "test_holdout": te_m,
            }

        # Non-overlapping test subset metrics at 3% val FPR cap
        thr3, _ = _best_val_threshold(y_val, val_p, max_fpr=0.03, objective="f1")
        no_ov_idx = ~overlap_mask
        comp[name] = {
            "fit_ms": fit_ms,
            "operating_points": op_points,
            "test_non_overlapping_at_3pct_val_fpr": _metrics_dict(
                y_test[no_ov_idx], te_p[no_ov_idx], thr3
            ),
        }

        if name == "xgboost_sigmoid_calibrated":
            thr_rep = thr3
            preds_rep = (te_p >= thr_rep).astype(int)
            per_fam = {}
            for fam in sorted(set(cats_test)):
                mask = cats_test == fam
                if fam == "Normal":
                    per_fam[fam] = {
                        "count": int(mask.sum()),
                        "false_positive_rate": round(float(preds_rep[mask].mean()), 5),
                    }
                else:
                    per_fam[fam] = {
                        "count": int(mask.sum()),
                        "recall": round(float(preds_rep[mask].mean()), 5),
                    }
            comp[name]["per_family_at_3pct_val_fpr"] = per_fam

    return {
        "dataset": "UNSW-NB15 (Training-Set -> Official Testing-Set)",
        "license": "Academic Research Use (UNSW Canberra / ACCS)",
        "mode_classification": "SHADOW_RECOMMENDATION_ONLY",
        "train_dedup_rows": len(tr_dedup),
        "test_rows": len(df_te),
        "exact_feature_overlap_in_test": int(overlap_mask.sum()),
        "models": comp,
    }


def review_ulb_fraud() -> dict[str, Any]:
    ds = fetch_openml(
        data_id=1597, as_frame=True, parser="auto", data_home=str(DATA_DIR / "openml_cache")
    )
    df = ds.frame.copy()
    df["Class"] = df["Class"].astype(int)
    feat_cols = [c for c in df.columns if c != "Class"]

    n = len(df)
    tr_end = int(n * 0.65)
    val_end = int(n * 0.80)
    df_tr_raw = df.iloc[:tr_end]
    df_tr = df_tr_raw.drop_duplicates(subset=feat_cols + ["Class"]).reset_index(drop=True)
    df_val = df.iloc[tr_end:val_end]
    df_te = df.iloc[val_end:]

    trval_keys = set(
        pd.util.hash_pandas_object(df.iloc[:val_end][feat_cols], index=False).tolist()
    )
    te_hashes = pd.util.hash_pandas_object(df_te[feat_cols], index=False).tolist()
    overlap_mask = np.array([h in trval_keys for h in te_hashes], dtype=bool)
    overlap_cnt = int(overlap_mask.sum())
    no_ov_mask = ~overlap_mask
    te_dedup_mask = np.array(
        (~df_te.duplicated(subset=feat_cols + ["Class"], keep="first")).to_numpy(), dtype=bool
    )
    disjoint_dedup_mask = no_ov_mask & te_dedup_mask

    scaler = StandardScaler()
    X_tr = scaler.fit_transform(df_tr[feat_cols])
    X_val = scaler.transform(df_val[feat_cols])
    X_te = scaler.transform(df_te[feat_cols])
    y_tr = df_tr["Class"].to_numpy()
    y_val = df_val["Class"].to_numpy()
    y_te = df_te["Class"].to_numpy()
    pos_weight = float((y_tr == 0).sum() / max((y_tr == 1).sum(), 1))

    models = {
        "logistic_regression_balanced": LogisticRegression(
            max_iter=400, class_weight="balanced", random_state=42
        ),
        "random_forest_balanced": RandomForestClassifier(
            n_estimators=120,
            max_depth=12,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=42,
        ),
        "random_forest_sigmoid_calibrated": CalibratedClassifierCV(
            RandomForestClassifier(
                n_estimators=120,
                max_depth=12,
                class_weight="balanced_subsample",
                n_jobs=-1,
                random_state=42,
            ),
            method="sigmoid",
            cv=3,
        ),
        "xgboost_sigmoid_calibrated": PlattCalibratedWrapper(
            lambda: XGBClassifier(
                n_estimators=140,
                max_depth=5,
                learning_rate=0.06,
                scale_pos_weight=pos_weight,
                eval_metric="aucpr",
                n_jobs=4,
                random_state=42,
            )
        ),
        "xgboost_weighted": XGBClassifier(
            n_estimators=140,
            max_depth=5,
            learning_rate=0.06,
            scale_pos_weight=pos_weight,
            eval_metric="aucpr",
            n_jobs=4,
            random_state=42,
        ),
    }

    comp: dict[str, Any] = {}
    for name, mdl in models.items():
        t0 = time.perf_counter()
        mdl.fit(X_tr, y_tr)
        fit_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        val_p = mdl.predict_proba(X_val)[:, 1]
        te_p = mdl.predict_proba(X_te)[:, 1]

        op_points: dict[str, Any] = {}
        for max_fpr, obj in [(0.0005, "f1"), (0.001, "f1"), (0.005, "recall"), (0.01, "recall")]:
            thr, val_m = _best_val_threshold(y_val, val_p, max_fpr=max_fpr, objective=obj)
            op_points[f"val_fpr_cap_{max_fpr * 100:.2f}pct_{obj}"] = {
                "validation": val_m,
                "test_holdout": _metrics_dict(y_te, te_p, thr),
                "test_disjoint_deduplicated": _metrics_dict(
                    y_te[disjoint_dedup_mask], te_p[disjoint_dedup_mask], thr
                ),
            }
        comp[name] = {"fit_ms": fit_ms, "operating_points": op_points}

    return {
        "dataset": "ULB European Credit Card Fraud (OpenML 1597, Sequential Split)",
        "license": "ODC-DbCL 1.0",
        "mode_classification": "SHADOW_RECOMMENDATION_ONLY",
        "time_column_present": "Time" in df.columns,
        "train_raw_rows": len(df_tr_raw),
        "train_dedup_rows": len(df_tr),
        "val_rows": len(df_val),
        "test_rows": len(df_te),
        "exact_feature_overlap_in_test": overlap_cnt,
        "test_disjoint_dedup_rows": int(disjoint_dedup_mask.sum()),
        "models": comp,
    }


def main() -> None:
    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "methodology_note": (
            "All calibrations (sigmoid CV=3) and operating thresholds were computed strictly on "
            "training/validation splits without touching holdout labels."
        ),
        "unsw_nb15_calibration_review": review_unsw_nb15(),
        "ulb_fraud_calibration_review": review_ulb_fraud(),
    }
    OUT_PATH.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
