"""Reproducible Detection Engineering Test Lab Scenarios (Scenarios 1-7)."""

import uuid
from datetime import timedelta

from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.telemetry import SecurityEvent
from app.siem.correlation import run_correlation_engine
from app.siem.ingestion import ingest_events_batch
from app.siem.rule_engine import run_detection_pipeline


def run_lab_scenario(
    db: Session,
    *,
    scenario_name: str,
    actor_user_id: str | None = None,
    correlation_id: str = "lab-scenario",
) -> dict:
    """Generate controlled benign test fixtures for Scenarios 1-7 and run SIEM detection."""
    from app.core.config import get_settings

    get_settings().assert_synthetic_allowed("SIEM lab scenario simulation")
    tag = uuid.uuid4().hex[:6].upper()
    now = utc_now()
    raw_batch: list[dict] = []

    if scenario_name == "brute_force":
        ip = f"198.51.100.{int(uuid.uuid4().int % 200) + 10}"
        for idx in range(4):
            raw_batch.append(
                {
                    "source_type": "auth_log",
                    "source_name": "lab-auth-sim",
                    "event_type": "AUTH_LOGIN_FAILED",
                    "category": "AUTH",
                    "severity": "MEDIUM",
                    "ip_address": ip,
                    "correlation_id": f"{correlation_id}-{tag}",
                    "summary": f"Simulated brute-force login failure #{idx + 1}",
                    "occurred_at": (now + timedelta(seconds=idx * 5)).isoformat(),
                    "metadata": {"reason": "INVALID_PASSWORD", "attempt": idx + 1},
                }
            )
    elif scenario_name == "account_takeover":
        cust_id = f"lab-cust-{tag}"
        ip = "203.0.113.99"
        raw_batch = [
            {
                "source_type": "auth_log",
                "source_name": "lab-ato-sim",
                "event_type": "AUTH_LOGIN_FAILED",
                "category": "AUTH",
                "severity": "MEDIUM",
                "customer_id": cust_id,
                "ip_address": ip,
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "ATO lab: failed login attempt before takeover",
                "occurred_at": now.isoformat(),
                "synthetic_label": "ATO_SUSPECT",
            },
            {
                "source_type": "banking_app",
                "source_name": "lab-ato-sim",
                "event_type": "DEVICE_REGISTERED",
                "category": "DEVICE",
                "severity": "LOW",
                "customer_id": cust_id,
                "device_id": f"dev-{tag}",
                "ip_address": ip,
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "ATO lab: unfamiliar device registered",
                "occurred_at": (now + timedelta(seconds=20)).isoformat(),
                "synthetic_label": "ATO_SUSPECT",
            },
            {
                "source_type": "transaction_engine",
                "source_name": "lab-ato-sim",
                "event_type": "ATO_SUSPICIOUS_TRANSFER",
                "category": "FRAUD_INDICATOR",
                "severity": "CRITICAL",
                "customer_id": cust_id,
                "bank_account_id": f"acct-{tag}",
                "transaction_id": f"txn-{tag}",
                "ip_address": ip,
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "ATO lab: suspicious high-value RTGS transfer initiated",
                "occurred_at": (now + timedelta(seconds=45)).isoformat(),
                "synthetic_label": "ATO_SUSPECT",
                "metadata": {"amount_paise": 18_500_000},
            },
        ]
    elif scenario_name == "maker_checker_violation":
        uid = actor_user_id or f"maker-{tag}"
        raw_batch = [
            {
                "source_type": "maker_checker",
                "source_name": "lab-mc-sim",
                "event_type": "UNAUTHORIZED_APPROVAL_ATTEMPT",
                "category": "APPROVAL",
                "severity": "HIGH",
                "actor_user_id": uid,
                "transaction_id": f"txn-{tag}",
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "Lab maker self-approval violation blocked",
                "occurred_at": now.isoformat(),
            },
            {
                "source_type": "maker_checker",
                "source_name": "lab-mc-sim",
                "event_type": "APPROVAL_REPLAY_BLOCKED",
                "category": "APPROVAL",
                "severity": "HIGH",
                "actor_user_id": uid,
                "transaction_id": f"txn-{tag}",
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "Lab approval replay blocked",
                "occurred_at": (now + timedelta(seconds=10)).isoformat(),
            },
        ]
    elif scenario_name == "ledger_integrity":
        raw_batch = [
            {
                "source_type": "ledger_engine",
                "source_name": "lab-ledger-sim",
                "event_type": "LEDGER_RECONCILIATION_FAILED",
                "category": "LEDGER",
                "severity": "CRITICAL",
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": f"Lab simulated ledger imbalance detected ({tag})",
                "occurred_at": now.isoformat(),
                "metadata": {"mismatch_paise": 1000},
            }
        ]
    elif scenario_name == "insider_threat":
        uid = f"emp-user-{tag}"
        for idx in range(3):
            raw_batch.append(
                {
                    "source_type": "employee_activity",
                    "source_name": "lab-insider-sim",
                    "event_type": "INSIDER_BULK_RECORD_ACCESS",
                    "category": "INSIDER",
                    "severity": "HIGH",
                    "actor_user_id": uid,
                    "correlation_id": f"{correlation_id}-{tag}",
                    "summary": f"Lab insider excessive KYC access #{idx + 1}",
                    "occurred_at": (now + timedelta(seconds=idx * 15)).isoformat(),
                }
            )
        raw_batch.append(
            {
                "source_type": "employee_activity",
                "source_name": "lab-insider-sim",
                "event_type": "BULK_DATA_EXPORT",
                "category": "INSIDER",
                "severity": "HIGH",
                "actor_user_id": uid,
                "correlation_id": f"{correlation_id}-{tag}",
                "summary": "Lab insider bulk customer CSV export",
                "occurred_at": (now + timedelta(seconds=60)).isoformat(),
            }
        )
    elif scenario_name == "api_abuse":
        ip = f"198.51.100.{int(uuid.uuid4().int % 200) + 10}"
        for idx in range(5):
            raw_batch.append(
                {
                    "source_type": "api_gateway",
                    "source_name": "lab-api-sim",
                    "event_type": "API_HTTP_403",
                    "category": "API",
                    "severity": "MEDIUM",
                    "ip_address": ip,
                    "correlation_id": f"{correlation_id}-{tag}",
                    "summary": f"Lab API forbidden probe #{idx + 1}",
                    "occurred_at": (now + timedelta(seconds=idx * 3)).isoformat(),
                    "metadata": {"http_status": 403, "path": f"/api/v1/accounts/probe-{idx}"},
                }
            )
    else:
        raise ValueError(f"Unsupported lab scenario: {scenario_name}")

    ingest_res = ingest_events_batch(
        db, raw_events=raw_batch, source_name="detection-lab", correlation_id=correlation_id
    )
    evt_ids = ingest_res["accepted_event_ids"]
    evts = (
        list(db.query(SecurityEvent).filter(SecurityEvent.id.in_(evt_ids)).all()) if evt_ids else []
    )
    det_res = run_detection_pipeline(db, events=evts, mode="LIVE", executed_by=actor_user_id)
    corr_res = run_correlation_engine(db, events=evts)
    return {
        "scenario": scenario_name,
        "ingestion": ingest_res,
        "detection": det_res,
        "correlation": corr_res,
    }
