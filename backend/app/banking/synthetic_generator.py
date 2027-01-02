"""Reproducible synthetic Indian banking & cyber-telemetry dataset generator."""

import json
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import numpy as np
from faker import Faker
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import canonical_sha256
from app.models.banking import (
    BankAccount,
    Beneficiary,
    Customer,
    CustomerProfile,
    Device,
    Employee,
    LedgerAccount,
    LedgerEntry,
    Transaction,
)
from app.models.telemetry import SecurityEvent


@dataclass(frozen=True, slots=True)
class GeneratorProfile:
    name: str
    customers: int
    accounts: int
    employees: int
    devices: int
    transactions: int
    security_events: int


PROFILES: dict[str, GeneratorProfile] = {
    "micro": GeneratorProfile("micro", 15, 25, 4, 30, 80, 120),
    "small": GeneratorProfile("small", 100, 150, 10, 500, 5000, 10000),
    "standard": GeneratorProfile("standard", 5000, 7500, 100, 10000, 100000, 250000),
}

INDIAN_CITIES = [
    ("Mumbai", "Maharashtra"),
    ("Bengaluru", "Karnataka"),
    ("Hyderabad", "Telangana"),
    ("Pune", "Maharashtra"),
    ("Chennai", "Tamil Nadu"),
    ("New Delhi", "Delhi"),
    ("Ahmedabad", "Gujarat"),
    ("Kolkata", "West Bengal"),
    ("Jaipur", "Rajasthan"),
    ("Kochi", "Kerala"),
]

CHANNELS = ["UPI", "IMPS", "NEFT", "RTGS", "INTERNAL", "ATM", "CORPORATE"]
CHANNEL_PROBS = [0.46, 0.20, 0.14, 0.04, 0.08, 0.05, 0.03]


def _batch_insert(db: Session, model_cls, rows: list[dict], chunk_size: int = 2000) -> None:
    if not rows:
        return
    for idx in range(0, len(rows), chunk_size):
        db.bulk_insert_mappings(model_cls, rows[idx : idx + chunk_size])


def generate_synthetic_dataset(
    db: Session,
    *,
    profile_name: str = "small",
    seed: int = 20261225,
    actor_user_id: str | None = None,
    actor_email: str = "system-generator",
    correlation_id: str = "synthetic-gen",
) -> dict:
    """Generate a reproducible, ledger-consistent synthetic banking & cyber event dataset."""
    from app.core.config import get_settings

    get_settings().assert_synthetic_allowed("Synthetic dataset generation")
    if profile_name not in PROFILES:
        raise ValueError(f"Unknown profile '{profile_name}'. Choose from {list(PROFILES)}.")

    prof = PROFILES[profile_name]
    t0 = time.perf_counter()

    rng = np.random.default_rng(seed)
    fake = Faker("en_IN")
    fake.seed_instance(seed)

    treasury_acct = db.execute(
        select(BankAccount).where(BankAccount.account_number == "SIM000000000001")
    ).scalar_one_or_none()
    if treasury_acct is None:
        raise RuntimeError("Treasury account SIM000000000001 missing; run seed first.")
    treasury_ledger = db.execute(
        select(LedgerAccount).where(LedgerAccount.bank_account_id == treasury_acct.id)
    ).scalar_one()

    base_time = datetime(2026, 12, 1, 4, 0, 0, tzinfo=UTC)
    run_tag = uuid.uuid4().hex[:6].upper()

    # 1. Employees
    emp_rows: list[dict] = []
    depts = ["Retail Ops", "SOC", "Treasury", "Corporate Banking", "IT Admin"]
    for i in range(prof.employees):
        emp_rows.append(
            {
                "id": str(uuid.uuid4()),
                "user_id": None,
                "employee_code": f"SYN-EMP-{run_tag}-{i + 1:04d}",
                "full_name": f"{fake.name()} (Synthetic)",
                "department": depts[int(rng.integers(0, len(depts)))],
                "role_title": "Operations Officer" if i % 4 else "Privileged Admin",
                "branch_code": f"SIMBR{int(rng.integers(100, 999))}",
                "is_privileged": bool(i % 4 == 0),
                "is_synthetic": True,
                "created_at": base_time,
            }
        )
    _batch_insert(db, Employee, emp_rows)

    # 2. Customers & Profiles
    cust_rows: list[dict] = []
    prof_rows: list[dict] = []
    for i in range(prof.customers):
        cid = str(uuid.uuid4())
        city, state = INDIAN_CITIES[int(rng.integers(0, len(INDIAN_CITIES)))]
        segment = "CORPORATE" if rng.random() < 0.12 else "RETAIL"
        risk_tier = "HIGH" if rng.random() < 0.08 else ("MEDIUM" if rng.random() < 0.22 else "LOW")
        cust_rows.append(
            {
                "id": cid,
                "user_id": None,
                "customer_code": f"SYN-CUST-{run_tag}-{i + 1:05d}",
                "full_name": f"{fake.name()} (Synthetic)",
                "email": f"syn.{run_tag.lower()}.{i + 1}@synthetic.bankshield.local",
                "phone_masked": (
                    f"+91-9{int(rng.integers(10, 99))}XX-XX{int(rng.integers(1000, 9999))}"
                ),
                "pan_masked": f"SIMP{chr(65 + (i % 26))}{int(rng.integers(1000, 9999))}Z",
                "kyc_status": "VERIFIED" if rng.random() < 0.94 else "PENDING",
                "kyc_risk_tier": risk_tier,
                "segment": segment,
                "is_synthetic": True,
                "created_at": base_time,
                "updated_at": base_time,
            }
        )
        prof_rows.append(
            {
                "id": str(uuid.uuid4()),
                "customer_id": cid,
                "city": city,
                "state": state,
                "occupation": fake.job()[:90],
                "monthly_income_paise": int(rng.integers(25_000, 450_000)) * 100,
                "declared_source_of_funds": "BUSINESS" if segment == "CORPORATE" else "SALARY",
                "is_pep_simulated": bool(rng.random() < 0.02),
                "notes": "Synthetic non-routable profile",
                "updated_at": base_time,
            }
        )
    _batch_insert(db, Customer, cust_rows)
    _batch_insert(db, CustomerProfile, prof_rows)

    # 3. Devices (distributed across customers)
    dev_rows: list[dict] = []
    os_choices = ["Android 14", "iOS 18", "Windows 11", "Ubuntu 24.04"]
    cust_devices: dict[str, list[str]] = {c["id"]: [] for c in cust_rows}
    for i in range(prof.devices):
        did = str(uuid.uuid4())
        c_idx = i % len(cust_rows) if i < len(cust_rows) else int(rng.integers(0, len(cust_rows)))
        cid = cust_rows[c_idx]["id"]
        cust_devices[cid].append(did)
        dev_rows.append(
            {
                "id": did,
                "customer_id": cid,
                "device_fingerprint": f"sim-dev-{run_tag}-{i + 1:06d}",
                "device_name": f"SimDevice-{i + 1:05d}",
                "os_family": os_choices[int(rng.integers(0, len(os_choices)))],
                "app_version": "2.4.0-sim",
                "trust_score": int(rng.integers(55, 99)),
                "is_trusted": True,
                "last_ip": f"10.200.{int(rng.integers(1, 250))}.{int(rng.integers(2, 254))}",
                "registered_at": base_time,
                "last_seen_at": base_time,
            }
        )
    _batch_insert(db, Device, dev_rows)

    # 4. Bank Accounts + Ledger Accounts + Initial Treasury Funding
    acct_rows: list[dict] = []
    ledger_acct_rows: list[dict] = []
    balances: dict[str, int] = {treasury_acct.id: treasury_acct.balance_paise}
    acct_to_ledger: dict[str, str] = {treasury_acct.id: treasury_ledger.id}
    acct_to_customer: dict[str, str] = {}

    txn_rows: list[dict] = []
    ledger_entry_rows: list[dict] = []

    for i in range(prof.accounts):
        aid = str(uuid.uuid4())
        lid = str(uuid.uuid4())
        cid = cust_rows[i % len(cust_rows)]["id"]
        acct_num = f"SIM98{run_tag}{i + 1:07d}"
        acct_type = (
            "CURRENT" if cust_rows[i % len(cust_rows)]["segment"] == "CORPORATE" else "SAVINGS"
        )
        init_paise = int(rng.integers(100_000, 3_500_000)) * 100  # Rs 1L to 35L synthetic balance

        balances[aid] = init_paise
        balances[treasury_acct.id] -= init_paise
        acct_to_ledger[aid] = lid
        acct_to_customer[aid] = cid

        acct_rows.append(
            {
                "id": aid,
                "customer_id": cid,
                "account_number": acct_num,
                "ifsc_code": "SIMB0000001",
                "account_type": acct_type,
                "currency": "INR",
                "status": "ACTIVE",
                "balance_paise": init_paise,
                "allow_overdraft": False,
                "daily_limit_paise": 500_000_000,
                "single_txn_limit_paise": 250_000_000,
                "is_synthetic": True,
                "version": 1,
                "created_at": base_time,
                "updated_at": base_time,
            }
        )
        ledger_acct_rows.append(
            {
                "id": lid,
                "bank_account_id": aid,
                "ledger_code": f"LIAB-{acct_num}",
                "account_name": f"Synthetic {acct_type} {acct_num}",
                "normal_balance": "CREDIT",
                "balance_paise": init_paise,
                "created_at": base_time,
            }
        )

        # Balanced initial funding journal entry
        fund_txn_id = str(uuid.uuid4())
        batch_id = str(uuid.uuid4())
        txn_rows.append(
            {
                "id": fund_txn_id,
                "txn_reference": f"SIMFUND-{run_tag}-{i + 1:06d}",
                "idempotency_key": f"simfund-{run_tag}-{i + 1}",
                "source_account_id": treasury_acct.id,
                "destination_account_id": aid,
                "beneficiary_id": None,
                "device_id": None,
                "channel": "INTERNAL",
                "amount_paise": init_paise,
                "currency": "INR",
                "purpose": "Synthetic initial treasury capitalization",
                "status": "EXECUTED",
                "requires_dual_approval": False,
                "required_approval_levels": 1,
                "current_approval_level": 1,
                "payload_hash": canonical_sha256({"ref": f"fund-{i}", "amt": init_paise}),
                "created_by_user_id": actor_user_id,
                "submitted_at": base_time,
                "approval_expires_at": base_time + timedelta(hours=24),
                "executed_at": base_time,
                "reversed_by_txn_id": None,
                "is_reversal": False,
                "failure_reason": None,
                "is_synthetic": True,
                "synthetic_label": "NORMAL",
                "version": 1,
                "created_at": base_time,
                "updated_at": base_time,
            }
        )
        ledger_entry_rows.append(
            {
                "id": str(uuid.uuid4()),
                "journal_batch_id": batch_id,
                "transaction_id": fund_txn_id,
                "ledger_account_id": treasury_ledger.id,
                "entry_type": "DEBIT",
                "amount_paise": init_paise,
                "running_balance_paise": balances[treasury_acct.id],
                "description": f"Initial synthetic capitalization -> {acct_num}",
                "created_at": base_time,
            }
        )
        ledger_entry_rows.append(
            {
                "id": str(uuid.uuid4()),
                "journal_batch_id": batch_id,
                "transaction_id": fund_txn_id,
                "ledger_account_id": lid,
                "entry_type": "CREDIT",
                "amount_paise": init_paise,
                "running_balance_paise": init_paise,
                "description": f"Initial synthetic opening credit {acct_num}",
                "created_at": base_time,
            }
        )

    # 5. Beneficiaries (sample set)
    ben_rows: list[dict] = []
    acct_ids = [a["id"] for a in acct_rows]
    for i in range(min(len(acct_rows), prof.customers * 2)):
        src_cid = cust_rows[i % len(cust_rows)]["id"]
        dst_acct = acct_rows[(i * 7 + 3) % len(acct_rows)]
        ben_rows.append(
            {
                "id": str(uuid.uuid4()),
                "customer_id": src_cid,
                "beneficiary_name": f"Beneficiary {dst_acct['account_number']}",
                "account_number": dst_acct["account_number"],
                "ifsc_code": "SIMB0000001",
                "upi_vpa": f"ben{run_tag.lower()}{i}@simupi",
                "status": "ACTIVE",
                "cooling_until": base_time,
                "approved_by_user_id": actor_user_id,
                "is_synthetic": True,
                "created_at": base_time,
            }
        )
    # Deduplicate (customer_id, account_number)
    seen_ben: set[tuple[str, str]] = set()
    unique_ben_rows: list[dict] = []
    for b in ben_rows:
        key = (b["customer_id"], b["account_number"])
        if key not in seen_ben:
            seen_ben.add(key)
            unique_ben_rows.append(b)

    # 6. Transactions (Normal + Labelled Suspicious Scenarios)
    mule_hub_id = acct_ids[0]
    mule_exit_id = acct_ids[1] if len(acct_ids) > 1 else acct_ids[0]
    ato_victim_id = acct_ids[2] if len(acct_ids) > 2 else acct_ids[0]
    scenario_counts: dict[str, int] = {
        "NORMAL": 0,
        "ATO_SUSPECT": 0,
        "MULE_FLOW": 0,
        "VELOCITY_ANOMALY": 0,
        "UNUSUAL_BENEFICIARY": 0,
        "APPROVAL_ABUSE": 0,
    }

    sec_event_rows: list[dict] = []

    for i in range(prof.transactions):
        t_offset_sec = int((i / max(1, prof.transactions)) * 20 * 86400) + int(rng.integers(0, 300))
        occurred = base_time + timedelta(seconds=t_offset_sec)

        roll = float(rng.random())
        label = "NORMAL"
        if roll < 0.015:
            label = "MULE_FLOW"
        elif roll < 0.025:
            label = "ATO_SUSPECT"
        elif roll < 0.035:
            label = "VELOCITY_ANOMALY"
        elif roll < 0.043:
            label = "UNUSUAL_BENEFICIARY"
        elif roll < 0.048:
            label = "APPROVAL_ABUSE"

        scenario_counts[label] += 1

        if label == "MULE_FLOW" and len(acct_ids) >= 6:
            if i % 3 == 0:
                src_idx = int(rng.integers(3, min(len(acct_ids), 15)))
                src_id = acct_ids[src_idx]
                dst_id = mule_hub_id
            else:
                src_id = mule_hub_id
                dst_id = mule_exit_id
            channel = "IMPS"
            amt_paise = int(rng.integers(15_000, 95_000)) * 100
        elif label == "ATO_SUSPECT" and len(acct_ids) >= 4:
            src_id = ato_victim_id
            dst_idx = int(rng.integers(0, len(acct_ids)))
            dst_id = (
                acct_ids[dst_idx]
                if acct_ids[dst_idx] != src_id
                else acct_ids[(dst_idx + 1) % len(acct_ids)]
            )
            channel = "RTGS"
            amt_paise = int(rng.integers(45_000, 180_000)) * 100
        else:
            s_idx = int(rng.integers(0, len(acct_ids)))
            d_idx = int(rng.integers(0, len(acct_ids)))
            if d_idx == s_idx:
                d_idx = (s_idx + 1) % len(acct_ids)
            src_id = acct_ids[s_idx]
            dst_id = acct_ids[d_idx]
            channel = str(rng.choice(CHANNELS, p=CHANNEL_PROBS))
            amt_paise = int(np.clip(rng.lognormal(mean=7.8, sigma=1.1), 100, 150_000)) * 100

        if src_id == dst_id:
            continue

        can_execute = balances[src_id] >= amt_paise and label != "APPROVAL_ABUSE"
        txn_id = str(uuid.uuid4())
        txn_ref = f"SIMTXN-{run_tag}-{i + 1:07d}"
        src_cust_id = acct_to_customer[src_id]
        devs = cust_devices.get(src_cust_id, [])
        dev_id = devs[0] if devs else None

        if can_execute:
            status_val = "EXECUTED"
            balances[src_id] -= amt_paise
            balances[dst_id] += amt_paise
            batch_id = str(uuid.uuid4())
            ledger_entry_rows.append(
                {
                    "id": str(uuid.uuid4()),
                    "journal_batch_id": batch_id,
                    "transaction_id": txn_id,
                    "ledger_account_id": acct_to_ledger[src_id],
                    "entry_type": "DEBIT",
                    "amount_paise": amt_paise,
                    "running_balance_paise": balances[src_id],
                    "description": f"DEBIT {channel} {txn_ref}",
                    "created_at": occurred,
                }
            )
            ledger_entry_rows.append(
                {
                    "id": str(uuid.uuid4()),
                    "journal_batch_id": batch_id,
                    "transaction_id": txn_id,
                    "ledger_account_id": acct_to_ledger[dst_id],
                    "entry_type": "CREDIT",
                    "amount_paise": amt_paise,
                    "running_balance_paise": balances[dst_id],
                    "description": f"CREDIT {channel} {txn_ref}",
                    "created_at": occurred,
                }
            )
        else:
            status_val = "ON_HOLD" if label == "APPROVAL_ABUSE" else "FAILED"

        txn_rows.append(
            {
                "id": txn_id,
                "txn_reference": txn_ref,
                "idempotency_key": f"simgen-{run_tag}-{i + 1}",
                "source_account_id": src_id,
                "destination_account_id": dst_id,
                "beneficiary_id": None,
                "device_id": dev_id,
                "channel": channel,
                "amount_paise": amt_paise,
                "currency": "INR",
                "purpose": f"Synthetic {channel} transfer ({label})",
                "status": status_val,
                "requires_dual_approval": amt_paise >= 20_000_000,
                "required_approval_levels": 2 if amt_paise >= 20_000_000 else 1,
                "current_approval_level": 1 if can_execute else 0,
                "payload_hash": canonical_sha256({"ref": txn_ref, "amt": amt_paise}),
                "created_by_user_id": actor_user_id,
                "submitted_at": occurred,
                "approval_expires_at": occurred + timedelta(hours=24),
                "executed_at": occurred if can_execute else None,
                "reversed_by_txn_id": None,
                "is_reversal": False,
                "failure_reason": None
                if can_execute
                else (
                    "APPROVAL_POLICY_HOLD" if label == "APPROVAL_ABUSE" else "INSUFFICIENT_FUNDS"
                ),
                "is_synthetic": True,
                "synthetic_label": label,
                "version": 1,
                "created_at": occurred,
                "updated_at": occurred,
            }
        )

        # Corresponding security event for the transaction
        if len(sec_event_rows) < prof.security_events:
            sev = (
                "INFO"
                if label == "NORMAL"
                else ("CRITICAL" if label in {"ATO_SUSPECT", "APPROVAL_ABUSE"} else "HIGH")
            )
            evt_type = {
                "NORMAL": "TRANSACTION_EXECUTED" if can_execute else "INSUFFICIENT_FUNDS",
                "ATO_SUSPECT": "ATO_SUSPICIOUS_TRANSFER",
                "MULE_FLOW": "MULE_VELOCITY_PATTERN",
                "VELOCITY_ANOMALY": "ABNORMAL_TXN_VELOCITY",
                "UNUSUAL_BENEFICIARY": "UNUSUAL_BENEFICIARY_ACTIVITY",
                "APPROVAL_ABUSE": "UNAUTHORIZED_APPROVAL_ATTEMPT",
            }[label]
            sec_event_rows.append(
                {
                    "id": str(uuid.uuid4()),
                    "schema_version": "1.0",
                    "event_type": evt_type,
                    "category": "BANKING" if label == "NORMAL" else "FRAUD_INDICATOR",
                    "severity": sev,
                    "actor_user_id": actor_user_id,
                    "customer_id": src_cust_id,
                    "bank_account_id": src_id,
                    "transaction_id": txn_id,
                    "device_id": dev_id,
                    "ip_address": f"198.51.100.{int(rng.integers(1, 250))}",
                    "correlation_id": f"sim-{run_tag}-{i // 5}",
                    "summary": f"[{label}] {evt_type} on {txn_ref} ({amt_paise} paise)",
                    "metadata_json": json.dumps(
                        {"channel": channel, "label": label, "amount_paise": amt_paise}
                    ),
                    "is_synthetic": True,
                    "synthetic_label": label,
                    "occurred_at": occurred,
                }
            )

    # 7. Fill remaining security_events target with Auth, Device & Insider Activity events
    remaining_events = prof.security_events - len(sec_event_rows)
    for j in range(max(0, remaining_events)):
        occurred = base_time + timedelta(seconds=int(rng.integers(0, 20 * 86400)))
        r = float(rng.random())
        if r < 0.04:
            evt_type, cat, sev, lbl = (
                "INSIDER_BULK_RECORD_ACCESS",
                "INSIDER",
                "HIGH",
                "INSIDER_ANOMALY",
            )
        elif r < 0.10:
            evt_type, cat, sev, lbl = "AUTH_LOGIN_FAILED", "AUTH", "MEDIUM", "ATO_SUSPECT"
        elif r < 0.16:
            evt_type, cat, sev, lbl = "DEVICE_REGISTERED", "DEVICE", "LOW", "NORMAL"
        else:
            evt_type, cat, sev, lbl = "AUTH_LOGIN_SUCCESS", "AUTH", "INFO", "NORMAL"

        c_row = cust_rows[int(rng.integers(0, len(cust_rows)))]
        sec_event_rows.append(
            {
                "id": str(uuid.uuid4()),
                "schema_version": "1.0",
                "event_type": evt_type,
                "category": cat,
                "severity": sev,
                "actor_user_id": actor_user_id,
                "customer_id": c_row["id"],
                "bank_account_id": None,
                "transaction_id": None,
                "device_id": None,
                "ip_address": f"10.200.{int(rng.integers(1, 250))}.{int(rng.integers(2, 254))}",
                "correlation_id": f"sim-evt-{run_tag}-{j}",
                "summary": f"Synthetic {evt_type} ({lbl})",
                "metadata_json": json.dumps({"profile": profile_name, "label": lbl}),
                "is_synthetic": True,
                "synthetic_label": lbl,
                "occurred_at": occurred,
            }
        )

    # Sync final computed balances into acct_rows & ledger_acct_rows before bulk insert
    for a_row in acct_rows:
        a_row["balance_paise"] = balances[a_row["id"]]
    for l_row in ledger_acct_rows:
        l_row["balance_paise"] = balances[l_row["bank_account_id"]]

    treasury_acct.balance_paise = balances[treasury_acct.id]
    treasury_ledger.balance_paise = balances[treasury_acct.id]

    _batch_insert(db, BankAccount, acct_rows)
    _batch_insert(db, LedgerAccount, ledger_acct_rows)
    _batch_insert(db, Beneficiary, unique_ben_rows)
    _batch_insert(db, Transaction, txn_rows)
    _batch_insert(db, LedgerEntry, ledger_entry_rows)
    _batch_insert(db, SecurityEvent, sec_event_rows)

    elapsed = round(time.perf_counter() - t0, 2)
    summary = {
        "profile": profile_name,
        "seed": seed,
        "run_tag": run_tag,
        "elapsed_seconds": elapsed,
        "created": {
            "customers": len(cust_rows),
            "accounts": len(acct_rows),
            "employees": len(emp_rows),
            "devices": len(dev_rows),
            "beneficiaries": len(unique_ben_rows),
            "transactions": len(txn_rows),
            "ledger_entries": len(ledger_entry_rows),
            "security_events": len(sec_event_rows),
        },
        "scenario_breakdown": scenario_counts,
    }
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="SYNTHETIC_DATASET_GENERATED",
        resource_type="simulation",
        resource_id=run_tag,
        outcome="SUCCESS",
        correlation_id=correlation_id,
        details=summary,
    )
    db.commit()
    return summary
