"""Reproducible 15-Scenario Synthetic Fraud Dataset Generator (Micro / Small / Standard)."""

import json
import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from app.core.security import canonical_sha256
from app.fraud.features import ACCOUNT_TYPE_MAP, CHANNEL_CODE_MAP, FEATURE_NAMES
from app.models.fraud import DatasetVersion

FRAUD_SCENARIOS: list[str] = [
    "ATO_TRANSFER",
    "UNUSUAL_HIGH_VALUE",
    "RAPID_DEPLETION",
    "ABNORMAL_VELOCITY",
    "NEW_BENEFICIARY_ABUSE",
    "UNRECOGNIZED_DEVICE",
    "DORMANT_REACTIVATION",
    "GEO_ANOMALY",
    "SMURFING_SMALL_BURST",
    "CORPORATE_ANOMALY",
    "EMPLOYEE_ASSISTED",
    "APPROVAL_ANOMALY",
    "MULE_FLOW_PRELIM",
    "AUTH_ANOMALY_TRANSFER",
    "MULTI_ACCOUNT_RING",
]


@dataclass(frozen=True, slots=True)
class FraudDatasetProfile:
    name: str
    transactions: int
    accounts: int


DATASET_PROFILES: dict[str, FraudDatasetProfile] = {
    "micro": FraudDatasetProfile("micro", 1000, 120),
    "small": FraudDatasetProfile("small", 8000, 600),
    "standard": FraudDatasetProfile("standard", 100000, 5000),
    "advanced": FraudDatasetProfile("advanced", 1000000, 25000),
}


def generate_fraud_dataframe(
    *,
    profile: str = "small",
    seed: int = 20261226,
    fraud_prevalence: float = 0.02,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Generate chronologically ordered point-in-time feature rows + ground-truth labels.

    Includes subtle overlapping legitimate edge cases (legitimate high-value transfers,
    legitimate device upgrades, corporate batches) so classification is non-trivial.
    """
    if profile not in DATASET_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Choose from {list(DATASET_PROFILES)}.")
    if not (0.0005 <= fraud_prevalence <= 0.25):
        raise ValueError("fraud_prevalence must be between 0.0005 and 0.25.")

    prof = DATASET_PROFILES[profile]
    n = prof.transactions
    n_accts = prof.accounts
    rng = np.random.default_rng(seed)

    base_ts = datetime(2026, 10, 1, 0, 0, 0, tzinfo=UTC)
    # Chronological timestamps across 60 days
    offsets_sec = np.sort(rng.integers(0, 60 * 86400, size=n))

    # Reserve last 15% of accounts strictly for the held-out test window (unseen cohort)
    n_known_accts = max(10, int(n_accts * 0.85))
    n_unseen_accts = max(5, n_accts - n_known_accts)
    i_test_start = int(math.floor(n * 0.85))
    acct_ids = np.empty(n, dtype=np.int64)
    acct_ids[:i_test_start] = rng.integers(0, n_known_accts, size=i_test_start)
    # In test window, ~65% unseen holdout accounts + ~35% returning accounts
    test_unseen_mask = rng.random(n - i_test_start) < 0.65
    test_accts = np.where(
        test_unseen_mask,
        rng.integers(n_known_accts, n_known_accts + n_unseen_accts, size=n - i_test_start),
        rng.integers(0, n_known_accts, size=n - i_test_start),
    )
    acct_ids[i_test_start:] = test_accts

    acct_age_base = np.empty(n_accts, dtype=float)
    acct_age_base[:n_known_accts] = rng.uniform(30.0, 1800.0, size=n_known_accts)
    # Cold-start / new accounts in holdout cohort (0.5 to 45 days old)
    acct_age_base[n_known_accts:] = rng.uniform(0.5, 45.0, size=n_unseen_accts)
    acct_type_arr = rng.choice(
        ["SAVINGS", "CURRENT", "CORPORATE"], size=n_accts, p=[0.78, 0.14, 0.08]
    )
    acct_avg_amt_paise = rng.lognormal(mean=12.4, sigma=0.85, size=n_accts)  # ~INR 2,500 - 30,000
    acct_bal_paise = acct_avg_amt_paise * rng.uniform(4.0, 28.0, size=n_accts)

    channels = rng.choice(
        ["UPI", "IMPS", "NEFT", "RTGS", "INTERNAL", "CORPORATE", "ATM"],
        size=n,
        p=[0.46, 0.20, 0.14, 0.04, 0.07, 0.04, 0.05],
    )

    is_fraud = (rng.random(n) < fraud_prevalence).astype(int)
    # Ensure at least 15 positives when n >= 1000 so all 15 scenarios can appear
    if is_fraud.sum() < 15 and n >= 1000:
        pick = rng.choice(n, size=15, replace=False)
        is_fraud[pick] = 1

    # Assign fraud scenarios and legitimate archetypes (including hard decoys!)
    scenario_labels = np.array(["NORMAL"] * n, dtype=object)
    fraud_indices = np.where(is_fraud == 1)[0]
    for k, idx in enumerate(fraud_indices):
        scenario_labels[idx] = FRAUD_SCENARIOS[k % len(FRAUD_SCENARIOS)]

    legit_indices = np.where(is_fraud == 0)[0]
    decoy_mask = rng.random(len(legit_indices)) < 0.08
    decoy_types = [
        "LEGIT_HIGH_VALUE",
        "LEGIT_NEW_DEVICE",
        "LEGIT_CORPORATE_PAYROLL",
        "LEGIT_NEW_BENEFICIARY",
    ]
    for idx in legit_indices[decoy_mask]:
        scenario_labels[idx] = decoy_types[int(rng.integers(0, len(decoy_types)))]

    # Vectorized baseline normal distributions
    amounts = acct_avg_amt_paise[acct_ids] * rng.lognormal(mean=0.0, sigma=0.55, size=n)
    amounts = np.clip(amounts, 10_000, 15_000_000)

    hours = np.array([(base_ts + timedelta(seconds=int(s))).hour for s in offsets_sec], dtype=float)
    dows = np.array(
        [(base_ts + timedelta(seconds=int(s))).weekday() for s in offsets_sec], dtype=float
    )
    is_off_hours = ((hours < 6) | (hours >= 22)).astype(float)

    dormancy_days = rng.exponential(scale=2.5, size=n)
    txn_count_1h = rng.poisson(lam=0.35, size=n).astype(float)
    txn_count_24h = txn_count_1h + rng.poisson(lam=1.4, size=n).astype(float)
    time_since_prev = np.clip(dormancy_days * 86400.0, 30.0, 86400.0 * 90.0)
    ben_age_hours = rng.uniform(48.0, 4000.0, size=n)
    is_first_ben = (rng.random(n) < 0.12).astype(float)
    prev_ben_cnt = np.where(is_first_ben == 1, 0.0, rng.integers(1, 35, size=n).astype(float))
    ben_distinct_senders = rng.choice([1.0, 1.0, 1.0, 2.0, 3.0], size=n)
    ben_is_active = np.ones(n, dtype=float)

    failed_logins_1h = np.where(rng.random(n) < 0.02, rng.integers(1, 3, size=n), 0).astype(float)
    mfa_failures_1h = np.where(rng.random(n) < 0.01, 1.0, 0.0)
    device_recognized = np.where(rng.random(n) < 0.94, 1.0, 0.0)
    device_trust = np.clip(rng.normal(loc=84.0, scale=10.0, size=n), 35.0, 99.0)
    device_age_days = rng.uniform(15.0, 900.0, size=n)
    account_device_count = rng.choice([1.0, 1.0, 2.0, 3.0], size=n)

    siem_alerts_24h = np.where(rng.random(n) < 0.02, 1.0, 0.0)
    siem_high_crit_24h = np.where(rng.random(n) < 0.004, 1.0, 0.0)
    auth_anomaly_24h = np.where(rng.random(n) < 0.01, 1.0, 0.0)
    approval_risk = np.zeros(n, dtype=float)

    # Apply hard legitimate decoys (realistic overlap!)
    for idx in legit_indices[decoy_mask]:
        lbl = scenario_labels[idx]
        if lbl == "LEGIT_HIGH_VALUE":
            amounts[idx] = acct_avg_amt_paise[acct_ids[idx]] * rng.uniform(3.5, 6.5)
            channels[idx] = "NEFT"
        elif lbl == "LEGIT_NEW_DEVICE":
            device_recognized[idx] = 0.0
            device_trust[idx] = rng.uniform(62.0, 78.0)
            device_age_days[idx] = rng.uniform(0.5, 3.0)
        elif lbl == "LEGIT_CORPORATE_PAYROLL":
            channels[idx] = "CORPORATE"
            txn_count_1h[idx] = rng.integers(3, 8)
            txn_count_24h[idx] = txn_count_1h[idx] + 5
        elif lbl == "LEGIT_NEW_BENEFICIARY":
            ben_age_hours[idx] = rng.uniform(2.0, 20.0)
            is_first_ben[idx] = 1.0
            prev_ben_cnt[idx] = 0.0

    # Apply subtle + distinct characteristics for the 15 fraud scenarios
    for idx in fraud_indices:
        sc = scenario_labels[idx]
        # Subtle noise so no single feature trivially separates 100% of fraud
        if sc in {"ATO_TRANSFER", "UNRECOGNIZED_DEVICE", "AUTH_ANOMALY_TRANSFER"}:
            device_recognized[idx] = 0.0
            device_trust[idx] = rng.uniform(18.0, 52.0)
            device_age_days[idx] = rng.uniform(0.01, 0.8)
            failed_logins_1h[idx] = float(rng.integers(2, 7))
            mfa_failures_1h[idx] = float(rng.integers(1, 4))
            auth_anomaly_24h[idx] = 1.0
            siem_alerts_24h[idx] += float(rng.integers(1, 4))
            siem_high_crit_24h[idx] += 1.0
            amounts[idx] = acct_avg_amt_paise[acct_ids[idx]] * rng.uniform(2.8, 8.5)
        elif sc in {"UNUSUAL_HIGH_VALUE", "RAPID_DEPLETION", "DORMANT_REACTIVATION"}:
            amounts[idx] = min(acct_bal_paise[acct_ids[idx]] * rng.uniform(0.75, 0.96), 45_000_000)
            if sc == "DORMANT_REACTIVATION":
                dormancy_days[idx] = rng.uniform(65.0, 240.0)
                time_since_prev[idx] = dormancy_days[idx] * 86400.0
            is_first_ben[idx] = 1.0
            prev_ben_cnt[idx] = 0.0
            ben_age_hours[idx] = rng.uniform(0.2, 6.0)
        elif sc in {"ABNORMAL_VELOCITY", "SMURFING_SMALL_BURST"}:
            txn_count_1h[idx] = float(rng.integers(5, 16))
            txn_count_24h[idx] = txn_count_1h[idx] + float(rng.integers(4, 15))
            time_since_prev[idx] = rng.uniform(15.0, 180.0)
            if sc == "SMURFING_SMALL_BURST":
                amounts[idx] = rng.uniform(45_000, 95_000)
                is_off_hours[idx] = 1.0
        elif sc in {"NEW_BENEFICIARY_ABUSE", "MULE_FLOW_PRELIM", "MULTI_ACCOUNT_RING"}:
            ben_age_hours[idx] = rng.uniform(0.1, 3.5)
            is_first_ben[idx] = 1.0
            prev_ben_cnt[idx] = 0.0
            ben_distinct_senders[idx] = float(rng.integers(4, 14))
            account_device_count[idx] = float(rng.integers(3, 8))
            amounts[idx] = acct_avg_amt_paise[acct_ids[idx]] * rng.uniform(2.0, 6.0)
        elif sc in {"CORPORATE_ANOMALY", "EMPLOYEE_ASSISTED", "APPROVAL_ANOMALY"}:
            channels[idx] = "CORPORATE" if sc == "CORPORATE_ANOMALY" else "RTGS"
            is_off_hours[idx] = 1.0
            approval_risk[idx] = float(rng.integers(1, 3))
            siem_alerts_24h[idx] += 2.0
            siem_high_crit_24h[idx] += 1.0
            amounts[idx] = acct_avg_amt_paise[acct_ids[idx]] * rng.uniform(3.0, 9.0)
        elif sc == "GEO_ANOMALY":
            device_recognized[idx] = 0.0
            device_trust[idx] = rng.uniform(25.0, 58.0)
            siem_alerts_24h[idx] += 1.0
            auth_anomaly_24h[idx] = 1.0
            amounts[idx] = acct_avg_amt_paise[acct_ids[idx]] * rng.uniform(2.2, 5.5)

    avg_hist = acct_avg_amt_paise[acct_ids]
    med_hist = avg_hist * 0.85
    bal_hist = np.maximum(amounts * 1.05, acct_bal_paise[acct_ids])
    amt_sum_24h = np.maximum(0.0, txn_count_24h * avg_hist * 0.75)

    df = pd.DataFrame(
        {
            "account_id": acct_ids,
            "timestamp_epoch": offsets_sec,
            "channel": channels,
            "amount_paise": amounts.astype(np.int64),
            "amount_paise_log": np.round(np.log1p(amounts), 5),
            "amount_to_avg_ratio": np.round(amounts / np.maximum(1.0, avg_hist), 4),
            "amount_to_median_ratio": np.round(amounts / np.maximum(1.0, med_hist), 4),
            "amount_to_balance_ratio": np.round(
                np.minimum(10.0, amounts / np.maximum(1.0, bal_hist)), 4
            ),
            "hour_of_day": hours,
            "day_of_week": dows,
            "is_off_hours": is_off_hours,
            "channel_code": np.array([float(CHANNEL_CODE_MAP[c]) for c in channels]),
            "is_high_value_channel": np.isin(channels, ["RTGS", "CORPORATE", "NEFT"]).astype(float),
            "account_age_days": np.round(acct_age_base[acct_ids] + (offsets_sec / 86400.0), 3),
            "account_type_code": np.array(
                [float(ACCOUNT_TYPE_MAP[acct_type_arr[aid]]) for aid in acct_ids]
            ),
            "dormancy_days": np.round(dormancy_days, 3),
            "txn_count_1h": txn_count_1h,
            "txn_count_24h": txn_count_24h,
            "amount_sum_24h_log": np.round(np.log1p(amt_sum_24h), 5),
            "time_since_prev_txn_sec": np.round(time_since_prev, 2),
            "beneficiary_age_hours": np.round(ben_age_hours, 3),
            "is_first_time_beneficiary": is_first_ben,
            "prev_txn_count_with_ben": prev_ben_cnt,
            "ben_distinct_senders_count": ben_distinct_senders,
            "ben_is_active": ben_is_active,
            "recent_failed_logins_1h": failed_logins_1h,
            "recent_mfa_failures_1h": mfa_failures_1h,
            "device_recognized": device_recognized,
            "device_trust_score": np.round(device_trust, 2),
            "device_age_days": np.round(device_age_days, 3),
            "account_device_count": account_device_count,
            "siem_alerts_24h": siem_alerts_24h,
            "siem_high_crit_alerts_24h": siem_high_crit_24h,
            "auth_anomaly_alerts_24h": auth_anomaly_24h,
            "approval_risk_signal": approval_risk,
            "prelim_fan_in_count_7d": ben_distinct_senders,
            # Targets & metadata ONLY (never fed into FEATURE_NAMES!)
            "synthetic_label": scenario_labels,
            "is_fraud": is_fraud,
        }
    )

    scenario_counts = df["synthetic_label"].value_counts().to_dict()
    meta = {
        "profile": profile,
        "seed": seed,
        "fraud_prevalence_requested": fraud_prevalence,
        "fraud_prevalence_actual": round(float(df["is_fraud"].mean()), 6),
        "total_rows": int(len(df)),
        "positive_count": int(df["is_fraud"].sum()),
        "feature_count": len(FEATURE_NAMES),
        "scenario_counts": {str(k): int(v) for k, v in scenario_counts.items()},
        "fingerprint_sha256": canonical_sha256(
            {
                "profile": profile,
                "seed": seed,
                "n": int(len(df)),
                "pos": int(df["is_fraud"].sum()),
                "sum_amt": int(df["amount_paise"].sum()),
            }
        ),
    }
    return df, meta


def chronological_and_account_split(
    df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Chronological 70% train / 15% validation / 15% test split + unseen-account subset."""
    df_sorted = df.sort_values("timestamp_epoch", kind="mergesort").reset_index(drop=True)
    n = len(df_sorted)
    i_train = int(math.floor(n * 0.70))
    i_val = int(math.floor(n * 0.85))

    train_df = df_sorted.iloc[:i_train].copy()
    val_df = df_sorted.iloc[i_train:i_val].copy()
    test_df = df_sorted.iloc[i_val:].copy()

    train_accts = set(train_df["account_id"].unique())
    unseen_test_df = test_df[~test_df["account_id"].isin(train_accts)].copy()
    return train_df, val_df, test_df, unseen_test_df


def register_dataset_version(
    db: Session,
    *,
    meta: dict[str, Any],
    train_rows: int,
    val_rows: int,
    test_rows: int,
    actor_user_id: str | None = None,
) -> DatasetVersion:
    tag = f"DS-{meta['profile'].upper()}-S{meta['seed']}-{uuid.uuid4().hex[:6].upper()}"
    dv = DatasetVersion(
        dataset_tag=tag,
        profile=meta["profile"],
        seed=meta["seed"],
        fraud_prevalence=meta["fraud_prevalence_actual"],
        total_rows=meta["total_rows"],
        train_rows=train_rows,
        val_rows=val_rows,
        test_rows=test_rows,
        positive_count=meta["positive_count"],
        fingerprint_sha256=meta["fingerprint_sha256"],
        metadata_json=json.dumps(meta, sort_keys=True),
        created_by_user_id=actor_user_id,
    )
    db.add(dv)
    db.commit()
    db.refresh(dv)
    return dv
