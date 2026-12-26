"""Versioned, leakage-free point-in-time feature extraction for Fraud ML & Risk Scoring."""

import json
import math
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.banking import BankAccount, Beneficiary, Device, Transaction
from app.models.siem import SecurityAlert
from app.models.telemetry import SecurityEvent

FEATURE_SCHEMA_VERSION = "1.0.0"

FORBIDDEN_LEAKAGE_COLUMNS = frozenset(
    {
        "synthetic_label",
        "is_fraud",
        "fraud_label",
        "target",
        "label",
        "scenario_name",
        "status",
        "failure_reason",
        "executed_at",
        "reversed_by_txn_id",
        "analyst_classification",
        "future_balance",
        "post_txn_alert_count",
        "txn_reference",
        "idempotency_key",
    }
)

CHANNEL_CODE_MAP = {
    "UPI": 1,
    "IMPS": 2,
    "NEFT": 3,
    "RTGS": 4,
    "INTERNAL": 5,
    "CORPORATE": 6,
    "ATM": 7,
}

ACCOUNT_TYPE_MAP = {
    "SAVINGS": 1,
    "CURRENT": 2,
    "CORPORATE": 3,
    "INTERNAL_SYSTEM": 4,
}

FEATURE_NAMES: list[str] = [
    "amount_paise_log",
    "amount_to_avg_ratio",
    "amount_to_median_ratio",
    "amount_to_balance_ratio",
    "hour_of_day",
    "day_of_week",
    "is_off_hours",
    "channel_code",
    "is_high_value_channel",
    "account_age_days",
    "account_type_code",
    "dormancy_days",
    "txn_count_1h",
    "txn_count_24h",
    "amount_sum_24h_log",
    "time_since_prev_txn_sec",
    "beneficiary_age_hours",
    "is_first_time_beneficiary",
    "prev_txn_count_with_ben",
    "ben_distinct_senders_count",
    "ben_is_active",
    "recent_failed_logins_1h",
    "recent_mfa_failures_1h",
    "device_recognized",
    "device_trust_score",
    "device_age_days",
    "account_device_count",
    "siem_alerts_24h",
    "siem_high_crit_alerts_24h",
    "auth_anomaly_alerts_24h",
    "approval_risk_signal",
    "prelim_fan_in_count_7d",
]


class FeatureLeakageError(ValueError):
    """Raised if forbidden post-decision or target columns are passed into feature matrix."""


def assert_no_leakage_columns(columns: list[str] | set[str]) -> None:
    leaked = FORBIDDEN_LEAKAGE_COLUMNS.intersection({str(c).lower() for c in columns})
    if leaked:
        raise FeatureLeakageError(f"Forbidden leakage columns detected: {sorted(leaked)}")


def _as_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def extract_features_for_transaction(
    db: Session,
    *,
    txn: Transaction,
    point_in_time_utc: datetime | None = None,
) -> dict[str, Any]:
    """Extract strictly point-in-time (< cutoff) features for a live transaction."""
    cutoff = _as_utc(point_in_time_utc or txn.submitted_at or txn.created_at)
    missing_features: list[str] = []

    src_acct = db.get(BankAccount, txn.source_account_id)
    if src_acct is None:
        raise ValueError(f"Source account {txn.source_account_id} not found.")

    # Historical executed/submitted transactions strictly BEFORE cutoff
    hist_amts = [
        int(a)
        for a in db.execute(
            select(Transaction.amount_paise)
            .where(
                Transaction.source_account_id == src_acct.id,
                Transaction.created_at < cutoff,
                Transaction.id != txn.id,
            )
            .order_by(Transaction.created_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    ]
    if hist_amts:
        avg_amt = sum(hist_amts) / len(hist_amts)
        sorted_amts = sorted(hist_amts)
        median_amt = float(sorted_amts[len(sorted_amts) // 2])
    else:
        avg_amt = float(txn.amount_paise)
        median_amt = float(txn.amount_paise)
        missing_features.append("historical_transaction_baseline")

    last_txn_ts = db.execute(
        select(func.max(Transaction.created_at)).where(
            Transaction.source_account_id == src_acct.id,
            Transaction.created_at < cutoff,
            Transaction.id != txn.id,
        )
    ).scalar_one()
    if last_txn_ts is not None:
        time_since_prev_sec = max(0.0, (cutoff - _as_utc(last_txn_ts)).total_seconds())
    else:
        time_since_prev_sec = 86400.0 * 30.0

    dormancy_days = round(time_since_prev_sec / 86400.0, 3)

    t_1h = cutoff - timedelta(hours=1)
    t_24h = cutoff - timedelta(hours=24)
    t_7d = cutoff - timedelta(days=7)

    txn_count_1h = int(
        db.execute(
            select(func.count(Transaction.id)).where(
                Transaction.source_account_id == src_acct.id,
                Transaction.created_at >= t_1h,
                Transaction.created_at < cutoff,
                Transaction.id != txn.id,
            )
        ).scalar_one()
        or 0
    )

    row_24h = db.execute(
        select(
            func.count(Transaction.id), func.coalesce(func.sum(Transaction.amount_paise), 0)
        ).where(
            Transaction.source_account_id == src_acct.id,
            Transaction.created_at >= t_24h,
            Transaction.created_at < cutoff,
            Transaction.id != txn.id,
        )
    ).one()
    txn_count_24h = int(row_24h[0] or 0)
    amount_sum_24h = int(row_24h[1] or 0)

    # Beneficiary features
    ben = db.get(Beneficiary, txn.beneficiary_id) if txn.beneficiary_id else None
    if ben is not None:
        ben_age_h = max(0.0, (cutoff - _as_utc(ben.created_at)).total_seconds() / 3600.0)
        ben_is_active = 1.0 if ben.status == "ACTIVE" else 0.0
    else:
        ben_age_h = 720.0
        ben_is_active = 1.0
        missing_features.append("beneficiary_record")

    prev_ben_cnt = int(
        db.execute(
            select(func.count(Transaction.id)).where(
                Transaction.source_account_id == src_acct.id,
                Transaction.destination_account_id == txn.destination_account_id,
                Transaction.created_at < cutoff,
                Transaction.id != txn.id,
            )
        ).scalar_one()
        or 0
    )

    ben_distinct_senders = int(
        db.execute(
            select(func.count(func.distinct(Transaction.source_account_id))).where(
                Transaction.destination_account_id == txn.destination_account_id,
                Transaction.created_at >= t_7d,
                Transaction.created_at < cutoff,
            )
        ).scalar_one()
        or 0
    )

    # Device & Authentication features strictly before cutoff
    dev = db.get(Device, txn.device_id) if txn.device_id else None
    if dev is not None:
        device_recognized = 1.0 if dev.is_trusted else 0.0
        device_trust = float(dev.trust_score)
        device_age_days = max(0.0, (cutoff - _as_utc(dev.registered_at)).total_seconds() / 86400.0)
    else:
        device_recognized = 0.0
        device_trust = 50.0
        device_age_days = 0.0
        missing_features.append("device_telemetry")

    account_device_count = int(
        db.execute(
            select(func.count(Device.id)).where(
                Device.customer_id == src_acct.customer_id,
                Device.registered_at < cutoff,
            )
        ).scalar_one()
        or 0
    )

    failed_logins_1h = int(
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.customer_id == src_acct.customer_id,
                SecurityEvent.event_type == "AUTH_LOGIN_FAILED",
                SecurityEvent.occurred_at >= t_1h,
                SecurityEvent.occurred_at < cutoff,
            )
        ).scalar_one()
        or 0
    )

    mfa_failures_1h = int(
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.customer_id == src_acct.customer_id,
                SecurityEvent.event_type == "AUTH_MFA_FAILED",
                SecurityEvent.occurred_at >= t_1h,
                SecurityEvent.occurred_at < cutoff,
            )
        ).scalar_one()
        or 0
    )

    # SIEM alerts & approval risk signals strictly before cutoff
    siem_alerts_24h = int(
        db.execute(
            select(func.count(SecurityAlert.id)).where(
                SecurityAlert.created_at >= t_24h,
                SecurityAlert.created_at < cutoff,
                (
                    SecurityAlert.related_account_ids_json.contains(src_acct.id)
                    | SecurityAlert.related_user_ids_json.contains(
                        txn.created_by_user_id or "__none__"
                    )
                ),
            )
        ).scalar_one()
        or 0
    )
    siem_high_crit_24h = int(
        db.execute(
            select(func.count(SecurityAlert.id)).where(
                SecurityAlert.created_at >= t_24h,
                SecurityAlert.created_at < cutoff,
                SecurityAlert.severity.in_(["HIGH", "CRITICAL"]),
                (
                    SecurityAlert.related_account_ids_json.contains(src_acct.id)
                    | SecurityAlert.related_user_ids_json.contains(
                        txn.created_by_user_id or "__none__"
                    )
                ),
            )
        ).scalar_one()
        or 0
    )
    auth_anomaly_24h = int(
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.occurred_at >= t_24h,
                SecurityEvent.occurred_at < cutoff,
                SecurityEvent.severity.in_(["HIGH", "CRITICAL"]),
                SecurityEvent.category == "AUTH",
                SecurityEvent.customer_id == src_acct.customer_id,
            )
        ).scalar_one()
        or 0
    )
    approval_risk = int(
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.transaction_id == txn.id,
                SecurityEvent.category == "APPROVAL",
                SecurityEvent.severity.in_(["HIGH", "CRITICAL"]),
                SecurityEvent.occurred_at < cutoff,
            )
        ).scalar_one()
        or 0
    )

    acct_age_days = max(0.0, (cutoff - _as_utc(src_acct.created_at)).total_seconds() / 86400.0)
    avail_bal = max(1.0, float(src_acct.balance_paise))
    hour = cutoff.hour
    dow = cutoff.weekday()
    is_off_hours = 1.0 if (hour < 6 or hour >= 22) else 0.0

    features: dict[str, float] = {
        "amount_paise_log": round(math.log1p(float(txn.amount_paise)), 5),
        "amount_to_avg_ratio": round(float(txn.amount_paise) / max(1.0, avg_amt), 4),
        "amount_to_median_ratio": round(float(txn.amount_paise) / max(1.0, median_amt), 4),
        "amount_to_balance_ratio": round(min(10.0, float(txn.amount_paise) / avail_bal), 4),
        "hour_of_day": float(hour),
        "day_of_week": float(dow),
        "is_off_hours": is_off_hours,
        "channel_code": float(CHANNEL_CODE_MAP.get(txn.channel, 0)),
        "is_high_value_channel": 1.0 if txn.channel in {"RTGS", "CORPORATE", "NEFT"} else 0.0,
        "account_age_days": round(acct_age_days, 3),
        "account_type_code": float(ACCOUNT_TYPE_MAP.get(src_acct.account_type, 1)),
        "dormancy_days": dormancy_days,
        "txn_count_1h": float(txn_count_1h),
        "txn_count_24h": float(txn_count_24h),
        "amount_sum_24h_log": round(math.log1p(float(amount_sum_24h)), 5),
        "time_since_prev_txn_sec": round(time_since_prev_sec, 2),
        "beneficiary_age_hours": round(ben_age_h, 3),
        "is_first_time_beneficiary": 1.0 if prev_ben_cnt == 0 else 0.0,
        "prev_txn_count_with_ben": float(prev_ben_cnt),
        "ben_distinct_senders_count": float(ben_distinct_senders),
        "ben_is_active": ben_is_active,
        "recent_failed_logins_1h": float(failed_logins_1h),
        "recent_mfa_failures_1h": float(mfa_failures_1h),
        "device_recognized": device_recognized,
        "device_trust_score": device_trust,
        "device_age_days": round(device_age_days, 3),
        "account_device_count": float(account_device_count),
        "siem_alerts_24h": float(siem_alerts_24h),
        "siem_high_crit_alerts_24h": float(siem_high_crit_24h),
        "auth_anomaly_alerts_24h": float(auth_anomaly_24h),
        "approval_risk_signal": float(approval_risk),
        "prelim_fan_in_count_7d": float(ben_distinct_senders),
    }

    assert_no_leakage_columns(list(features.keys()))
    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "point_in_time_utc": cutoff,
        "features": features,
        "missing_features": missing_features,
        "context": {
            "channel": txn.channel,
            "amount_paise": txn.amount_paise,
            "account_age_days": acct_age_days,
            "avg_historical_paise": round(avg_amt, 2),
            "json_features": json.dumps(features, sort_keys=True),
        },
    }
