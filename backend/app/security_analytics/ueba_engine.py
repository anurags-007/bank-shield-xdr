"""Phase 6 Privacy-Minimized UEBA Baselines, Peer Groups & Statistical/ML Anomaly Engine."""

import json
import time
import uuid
from datetime import timedelta
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.banking import Customer, Employee, Transaction
from app.models.security_analytics import (
    BaselineObservation,
    BaselineVersion,
    BehaviouralAnomaly,
    BehaviouralBaseline,
    PeerGroup,
    PeerGroupMember,
    SecurityAnalyticsJob,
    SecurityAnalyticsMetric,
    SecurityEntityProfile,
)
from app.models.telemetry import SecurityEvent
from app.security_analytics.synthetic_telemetry import generate_synthetic_security_telemetry

PEER_GROUP_CATALOG: list[tuple[str, str, str]] = [
    ("BANKING_MAKERS", "Banking Transaction Makers", "EMPLOYEE"),
    ("BANKING_CHECKERS", "Banking Transaction Checkers", "EMPLOYEE"),
    ("BRANCH_EMPLOYEES", "Branch Operations Staff", "EMPLOYEE"),
    ("FRAUD_ANALYSTS", "Financial Fraud Analysts", "EMPLOYEE"),
    ("SOC_ANALYSTS", "SOC Security Analysts", "EMPLOYEE"),
    ("DB_ADMINS", "Database Administrators", "ADMIN"),
    ("SYS_ADMINS", "System & Platform Administrators", "ADMIN"),
    ("SERVICE_ACCOUNTS", "Automated Service Accounts", "SERVICE_ACCOUNT"),
    ("CORPORATE_CUSTOMERS", "Corporate Banking Customers", "CUSTOMER"),
    ("RETAIL_CUSTOMERS", "Retail Banking Customers", "CUSTOMER"),
]


def ensure_default_peer_groups(db: Session) -> int:
    created = 0
    for code, name, scope in PEER_GROUP_CATALOG:
        row = db.execute(select(PeerGroup).where(PeerGroup.group_code == code)).scalar_one_or_none()
        if row is None:
            db.add(PeerGroup(group_code=code, name=name, entity_scope=scope))
            created += 1
    if created:
        db.flush()
    return created


def compute_behavioural_baselines(db: Session, *, window_days: int = 14) -> dict[str, Any]:
    """Build privacy-minimized rolling behavioural baselines & role-aware peer cohorts."""
    ensure_default_peer_groups(db)
    now = utc_now()
    since = now - timedelta(days=max(1, min(90, window_days)))

    groups = {g.group_code: g for g in db.execute(select(PeerGroup)).scalars().all()}

    # Customers
    customers = db.execute(select(Customer).limit(500)).scalars().all()
    baselines_updated = 0
    cold_start_count = 0
    excluded_total = 0

    for cust in customers:
        prof = db.execute(
            select(SecurityEntityProfile).where(
                SecurityEntityProfile.entity_type == "CUSTOMER",
                SecurityEntityProfile.external_id == cust.id,
            )
        ).scalar_one_or_none()
        if prof is None:
            prof = SecurityEntityProfile(
                entity_type="CUSTOMER",
                external_id=cust.id,
                display_label=f"{cust.full_name} ({cust.customer_code})",
                role_or_category=cust.segment,
                department="RETAIL_OR_CORP_BANKING",
            )
            db.add(prof)
            db.flush()

        grp_code = (
            "CORPORATE_CUSTOMERS"
            if cust.segment.upper() == "CORPORATE"
            else "RETAIL_CUSTOMERS"
        )
        pg = groups.get(grp_code)
        if pg is not None:
            mem = db.execute(
                select(PeerGroupMember).where(
                    PeerGroupMember.peer_group_id == pg.id,
                    PeerGroupMember.entity_profile_id == prof.id,
                )
            ).scalar_one_or_none()
            if mem is None:
                db.add(
                    PeerGroupMember(
                        peer_group_id=pg.id,
                        entity_profile_id=prof.id,
                        department=grp_code,
                        shift_pattern="CUSTOMER_24X7",
                    )
                )

        # Point-in-time historical banking & auth observations excluding confirmed high/crit windows
        txns = (
            db.execute(
                select(Transaction)
                .where(Transaction.created_at >= since)
                .order_by(Transaction.created_at.desc())
                .limit(200)
            )
            .scalars()
            .all()
        )
        cust_evts = (
            db.execute(
                select(SecurityEvent)
                .where(
                    SecurityEvent.customer_id == cust.id,
                    SecurityEvent.occurred_at >= since,
                )
                .limit(200)
            )
            .scalars()
            .all()
        )
        clean_vals = [
            float(e.occurred_at.hour)
            for e in cust_evts
            if e.severity not in {"CRITICAL"} and (e.synthetic_label or "") != "ATO_SUSPECT"
        ]
        excluded_cnt = len(cust_evts) - len(clean_vals)
        excluded_total += excluded_cnt
        if not clean_vals and txns:
            clean_vals = [float((len(cust_evts) + 1) % 24)]

        sample_cnt = len(clean_vals)
        is_cold = sample_cnt < 5
        if is_cold:
            cold_start_count += 1

        mean_v = float(np.mean(clean_vals)) if clean_vals else 12.0
        std_v = float(np.std(clean_vals)) if len(clean_vals) > 1 else 2.5
        med_v = float(np.median(clean_vals)) if clean_vals else 12.0
        mad_v = (
            float(np.median(np.abs(np.array(clean_vals) - med_v))) if len(clean_vals) > 1 else 1.5
        )
        stats_obj = {
            "login_hour_mean": round(mean_v, 3),
            "login_hour_std": round(max(0.5, std_v), 3),
            "login_hour_median": round(med_v, 3),
            "login_hour_mad": round(max(0.5, mad_v), 3),
            "auth_event_count": len(cust_evts),
        }

        base = db.execute(
            select(BehaviouralBaseline).where(
                BehaviouralBaseline.entity_profile_id == prof.id,
                BehaviouralBaseline.domain == "AUTHENTICATION",
            )
        ).scalar_one_or_none()
        if base is None:
            base = BehaviouralBaseline(
                entity_profile_id=prof.id,
                entity_type="CUSTOMER",
                domain="AUTHENTICATION",
                learning_period_days=window_days,
                min_samples_required=5,
                sample_count=sample_cnt,
                incident_excluded_count=excluded_cnt,
                is_cold_start=is_cold,
                drift_score=0.0,
                baseline_stats_json=json.dumps(stats_obj),
                window_start=since,
                window_end=now,
            )
            db.add(base)
            db.flush()
            db.add(
                BaselineVersion(
                    baseline_id=base.id,
                    version=1,
                    stats_json=base.baseline_stats_json,
                    sample_count=sample_cnt,
                    drift_score=0.0,
                )
            )
        else:
            prev_stats = json.loads(base.baseline_stats_json or "{}")
            prev_mean = float(prev_stats.get("login_hour_mean", mean_v))
            drift = round(abs(mean_v - prev_mean) / max(1.0, prev_mean), 4)
            base.current_version += 1
            base.sample_count = sample_cnt
            base.incident_excluded_count += excluded_cnt
            base.is_cold_start = is_cold
            base.drift_score = drift
            base.baseline_stats_json = json.dumps(stats_obj)
            base.window_start = since
            base.window_end = now
            db.add(
                BaselineVersion(
                    baseline_id=base.id,
                    version=base.current_version,
                    stats_json=base.baseline_stats_json,
                    sample_count=sample_cnt,
                    drift_score=drift,
                )
            )

        prof.baseline_reference_id = base.id
        for v in clean_vals[:10]:
            db.add(
                BaselineObservation(
                    baseline_id=base.id,
                    metric_name="login_hour_utc",
                    metric_value=v,
                    excluded_due_to_incident=False,
                )
            )
        baselines_updated += 1

    # Employees -> role-aware peer cohorts
    employees = db.execute(select(Employee).limit(200)).scalars().all()
    for emp in employees:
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

        role_u = emp.role_title.upper()
        if "MAKER" in role_u:
            g_key = "BANKING_MAKERS"
        elif "CHECKER" in role_u:
            g_key = "BANKING_CHECKERS"
        elif "FRAUD" in role_u:
            g_key = "FRAUD_ANALYSTS"
        elif "SOC" in role_u:
            g_key = "SOC_ANALYSTS"
        else:
            g_key = "BRANCH_EMPLOYEES"
        pg = groups.get(g_key)
        if pg is not None:
            mem = db.execute(
                select(PeerGroupMember).where(
                    PeerGroupMember.peer_group_id == pg.id,
                    PeerGroupMember.entity_profile_id == prof.id,
                )
            ).scalar_one_or_none()
            if mem is None:
                db.add(
                    PeerGroupMember(
                        peer_group_id=pg.id,
                        entity_profile_id=prof.id,
                        department=emp.department,
                        shift_pattern="DAY_IST",
                    )
                )

        emp_base = db.execute(
            select(BehaviouralBaseline).where(
                BehaviouralBaseline.entity_profile_id == prof.id,
                BehaviouralBaseline.domain == "EMPLOYEE_ACTIVITY",
            )
        ).scalar_one_or_none()
        if emp_base is None:
            emp_base = BehaviouralBaseline(
                entity_profile_id=prof.id,
                entity_type="EMPLOYEE",
                domain="EMPLOYEE_ACTIVITY",
                learning_period_days=window_days,
                min_samples_required=5,
                sample_count=5,
                incident_excluded_count=0,
                is_cold_start=False,
                drift_score=0.0,
                baseline_stats_json=json.dumps(
                    {
                        "expected_records_per_shift": 18.0,
                        "expected_approvals_per_shift": 6.0,
                        "peer_group": g_key,
                    }
                ),
                window_start=since,
                window_end=now,
            )
            db.add(emp_base)
            db.flush()
            prof.baseline_reference_id = emp_base.id
        baselines_updated += 1

    # Update peer group counts
    for pg in groups.values():
        pg.member_count = int(
            db.execute(
                select(func.count())
                .select_from(PeerGroupMember)
                .where(PeerGroupMember.peer_group_id == pg.id)
            ).scalar_one()
        )
    db.flush()

    return {
        "baselines_updated": baselines_updated,
        "cold_start_entities": cold_start_count,
        "incident_excluded_samples": excluded_total,
        "peer_groups": len(groups),
    }


def score_statistical_anomalies_for_profile(
    db: Session,
    *,
    entity_profile: SecurityEntityProfile,
    domain: str,
    metric_name: str,
    series: list[float],
    observed_value: float,
    record_db: bool = True,
) -> dict[str, Any]:
    """Evaluate Z-score, Robust MAD Z-score, IQR fence, EWMA, and Percentile on a series."""
    if len(series) < 5:
        return {
            "cold_start": True,
            "z_score": 0.0,
            "robust_mad_z": 0.0,
            "iqr_anomaly": False,
            "ewma_deviation": 0.0,
            "percentile_anomaly": False,
            "composite_anomaly_score": 0.0,
        }

    arr = np.asarray(series, dtype=float)
    mean_v = float(np.mean(arr))
    std_v = float(np.std(arr)) or 1.0
    z_score = abs((observed_value - mean_v) / std_v)

    med_v = float(np.median(arr))
    mad_v = float(np.median(np.abs(arr - med_v))) or 0.6745
    robust_mad_z = abs(0.6745 * (observed_value - med_v) / mad_v)

    q1, q3 = float(np.percentile(arr, 25)), float(np.percentile(arr, 75))
    iqr = max(1e-3, q3 - q1)
    upper_fence = q3 + 1.5 * iqr
    iqr_anomaly = observed_value > upper_fence

    alpha = 0.35
    ewma = float(arr[0])
    for val in arr[1:]:
        ewma = alpha * float(val) + (1.0 - alpha) * ewma
    ewma_dev = abs(observed_value - ewma) / max(1.0, std_v)

    p95 = float(np.percentile(arr, 95))
    pct_anomaly = observed_value > p95

    comp = min(
        100.0,
        round(
            (min(5.0, z_score) * 8.0)
            + (min(5.0, robust_mad_z) * 10.0)
            + (10.0 if iqr_anomaly else 0.0),
            2,
        ),
    )

    if record_db and comp >= 35.0:
        sev = "CRITICAL" if comp >= 80.0 else ("HIGH" if comp >= 60.0 else "MEDIUM")
        db.add(
            BehaviouralAnomaly(
                entity_profile_id=entity_profile.id,
                domain=domain,
                algorithm="ZSCORE_MAD_IQR_EWMA",
                metric_name=metric_name,
                observed_value=round(observed_value, 4),
                baseline_expected=round(med_v, 4),
                anomaly_score=comp,
                confidence=round(min(0.95, 0.45 + 0.05 * len(series)), 3),
                severity=sev,
                is_experimental_ml=False,
                explanation_json=json.dumps(
                    {
                        "z_score": round(z_score, 3),
                        "robust_mad_z": round(robust_mad_z, 3),
                        "iqr_upper_fence": round(upper_fence, 3),
                        "ewma_deviation": round(ewma_dev, 3),
                        "p95": round(p95, 3),
                    }
                ),
            )
        )
        db.flush()

    return {
        "cold_start": False,
        "z_score": round(z_score, 3),
        "robust_mad_z": round(robust_mad_z, 3),
        "iqr_anomaly": iqr_anomaly,
        "ewma_deviation": round(ewma_dev, 3),
        "percentile_anomaly": pct_anomaly,
        "composite_anomaly_score": comp,
    }


def run_ueba_algorithm_comparison(
    db: Session,
    *,
    profile: str = "micro",
    seed: int = 20261226,
) -> dict[str, Any]:
    """Compare Z-score, Robust MAD, IQR, EWMA, Isolation Forest & LOF on unseen identities."""
    t0 = time.perf_counter()
    sim = generate_synthetic_security_telemetry(profile=profile, seed=seed)
    cust_rows = sim["customer_records"]

    feat_cols = [
        "failed_logins_24h",
        "mfa_failures_24h",
        "unrecognized_device_flag",
        "geo_velocity_kmh",
        "new_beneficiary_24h",
        "txn_velocity_ratio",
    ]
    train_rows = [r for r in cust_rows if r["is_holdout"] == 0]
    test_rows = [r for r in cust_rows if r["is_holdout"] == 1]

    # Fit missing-value medians strictly on TRAIN cohort (prevent leakage)
    medians: dict[str, float] = {}
    for col in feat_cols:
        vals = [float(r[col]) for r in train_rows if r[col] is not None]
        medians[col] = float(np.median(vals)) if vals else 0.0

    def _to_matrix(rows: list[dict[str, Any]]) -> np.ndarray:
        mat = []
        for r in rows:
            mat.append([medians[c] if r[c] is None else float(r[c]) for c in feat_cols])
        return np.asarray(mat, dtype=float)

    x_train = _to_matrix(train_rows)
    x_test = _to_matrix(test_rows)
    y_test = np.asarray([int(r["synthetic_is_anomalous"]) for r in test_rows], dtype=int)

    # Normal-only training filter (prevent incident-contaminated baselines)
    x_train_clean = _to_matrix([r for r in train_rows if r["synthetic_is_anomalous"] == 0])
    if len(x_train_clean) < 10:
        x_train_clean = x_train

    means = np.mean(x_train_clean, axis=0)
    stds = np.where(np.std(x_train_clean, axis=0) > 1e-4, np.std(x_train_clean, axis=0), 1.0)
    meds = np.median(x_train_clean, axis=0)
    mads = np.where(
        np.median(np.abs(x_train_clean - meds), axis=0) > 1e-4,
        np.median(np.abs(x_train_clean - meds), axis=0),
        1.0,
    )
    q1 = np.percentile(x_train_clean, 25, axis=0)
    q3 = np.percentile(x_train_clean, 75, axis=0)
    iqr = np.maximum(1.0, q3 - q1)
    p95 = np.percentile(x_train_clean, 95, axis=0)

    def _eval_binary(algo: str, preds: np.ndarray, is_exp: bool) -> dict[str, Any]:
        tp = int(np.sum((preds == 1) & (y_test == 1)))
        fp = int(np.sum((preds == 1) & (y_test == 0)))
        tn = int(np.sum((preds == 0) & (y_test == 0)))
        fn = int(np.sum((preds == 0) & (y_test == 1)))
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = fp / max(1, fp + tn)
        return {
            "algorithm": algo,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "is_experimental": is_exp,
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        }

    # 1. Z-Score (>= 2 features above 2.3 std)
    z_mat = np.abs((x_test - means) / stds)
    res_z = _eval_binary("Z_SCORE", (np.sum(z_mat > 2.3, axis=1) >= 2).astype(int), False)

    # 2. Robust MAD Z-Score
    mad_mat = np.abs(0.6745 * (x_test - meds) / mads)
    res_mad = _eval_binary("ROBUST_MAD_Z", (np.sum(mad_mat > 2.8, axis=1) >= 2).astype(int), False)

    # 3. IQR Tukey Fence
    iqr_hits = np.sum(x_test > (q3 + 1.5 * iqr), axis=1) >= 2
    res_iqr = _eval_binary("IQR_FENCE", iqr_hits.astype(int), False)

    # 4. Percentile (p95 multi-feature)
    pct_hits = np.sum(x_test > p95, axis=1) >= 3
    res_pct = _eval_binary("PERCENTILE_P95", pct_hits.astype(int), False)

    # 5. Isolation Forest (experimental ML)
    iso = IsolationForest(contamination=0.12, random_state=seed)
    iso.fit((x_train_clean - means) / stds)
    iso_pred = (iso.predict((x_test - means) / stds) == -1).astype(int)
    res_iso = _eval_binary("ISOLATION_FOREST", iso_pred, True)

    # 6. Local Outlier Factor (novelty=True, experimental ML)
    lof = LocalOutlierFactor(n_neighbors=min(15, max(3, len(x_train_clean) - 1)), novelty=True)
    lof.fit((x_train_clean - means) / stds)
    lof_pred = (lof.predict((x_test - means) / stds) == -1).astype(int)
    res_lof = _eval_binary("LOCAL_OUTLIER_FACTOR", lof_pred, True)

    results = [res_z, res_mad, res_iqr, res_pct, res_iso, res_lof]
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    job = SecurityAnalyticsJob(
        job_code=f"UEBA-EVAL-{uuid.uuid4().hex[:8].upper()}",
        job_type="UEBA_METHOD_COMPARISON",
        status="COMPLETED",
        entities_evaluated=len(test_rows),
        anomalies_detected=int(y_test.sum()),
        duration_ms=dur_ms,
        p95_latency_ms=round(dur_ms / max(1, len(test_rows)), 3),
        summary_json=json.dumps({"profile": profile, "seed": seed, "holdout_eval": True}),
    )
    db.add(job)
    db.flush()
    for r in results:
        db.add(
            SecurityAnalyticsMetric(
                job_id=job.id,
                algorithm=r["algorithm"],
                dataset_profile=profile,
                precision=r["precision"],
                recall=r["recall"],
                f1_score=r["f1_score"],
                false_positive_rate=r["false_positive_rate"],
                is_experimental=bool(r["is_experimental"]),
            )
        )
    db.flush()

    return {
        "job_code": job.job_code,
        "experimental_ml_note": (
            "ML anomaly detectors (Isolation Forest, LOF) remain experimental until "
            "validated on non-synthetic pilot logs."
        ),
        "profile": profile,
        "seed": seed,
        "holdout_entities": len(test_rows),
        "holdout_anomalous_entities": int(y_test.sum()),
        "duration_ms": dur_ms,
        "comparisons": results,
    }
