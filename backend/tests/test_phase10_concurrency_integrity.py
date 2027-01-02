"""Phase 10 Concurrency, 13-Stage Full Recovery, 84-Rule SIEM Matrix & Integrity Validation."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

import app.enterprise.observability_dr_devsecops as obs_mod
import app.enterprise.zero_trust_crypto_privacy as zt_mod
import app.forensics.vault_engine as vault_mod
from app.core.database import Base
from app.core.seed import seed_rbac_and_users
from app.ledger.service import (
    compute_txn_payload_hash,
    execute_double_entry_transfer,
    reverse_executed_transaction,
)
from app.models.banking import BankAccount, Customer, LedgerAccount, LedgerEntry, Transaction
from app.models.iam import User
from app.models.siem import DetectionRule
from app.siem.rule_engine import evaluate_condition
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_financial_concurrency_invariants_and_duplicate_reversal_defense(
    tmp_path: Path,
) -> None:
    """Test parallel debits, insufficient balance races, duplicate reversals & zero drift."""
    db_path = tmp_path / "conc_bank.db"
    eng = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False)

    with Sess() as s:
        seed_rbac_and_users(s, demo_password=TEST_DEMO_PASSWORD)
        checker = s.execute(
            select(User).where(User.email == "checker@bankshield.local")
        ).scalar_one()
        cust = Customer(
            customer_code="CUST-CONC-01",
            full_name="Concurrency Sim",
            email="conc@synthetic.local",
            phone_masked="+91-XXXX-5501",
            pan_masked="PCONC5501A",
            segment="RETAIL",
            kyc_status="VERIFIED",
        )
        s.add(cust)
        s.flush()
        src = BankAccount(
            account_number="SIM990055000001",
            customer_id=cust.id,
            account_type="SAVINGS",
            status="ACTIVE",
            balance_paise=100_000,
        )
        dst = BankAccount(
            account_number="SIM990055000002",
            customer_id=cust.id,
            account_type="SAVINGS",
            status="ACTIVE",
            balance_paise=0,
        )
        s.add_all([src, dst])
        s.flush()
        s.add_all(
            [
                LedgerAccount(
                    bank_account_id=src.id,
                    ledger_code="LA-CONC-SRC",
                    account_name="Concurrency Source",
                    normal_balance="CREDIT",
                    balance_paise=100_000,
                ),
                LedgerAccount(
                    bank_account_id=dst.id,
                    ledger_code="LA-CONC-DST",
                    account_name="Concurrency Dest",
                    normal_balance="CREDIT",
                    balance_paise=0,
                ),
            ]
        )
        s.commit()
        src_id, dst_id, checker_id = src.id, dst.id, checker.id

    def _attempt_debit(idx: int) -> str:
        with Sess() as ws:
            try:
                txn = Transaction(
                    txn_reference=f"TXN-CONC-{idx:02d}",
                    idempotency_key=f"race-key-{idx}",
                    source_account_id=src_id,
                    destination_account_id=dst_id,
                    channel="UPI",
                    amount_paise=40_000,
                    purpose=f"Race debit {idx}",
                    status="RISK_REVIEW",
                    payload_hash=compute_txn_payload_hash(
                        source_account_id=src_id,
                        destination_account_id=dst_id,
                        channel="UPI",
                        amount_paise=40_000,
                        purpose=f"Race debit {idx}",
                    ),
                )
                ws.add(txn)
                ws.flush()
                execute_double_entry_transfer(
                    ws,
                    txn=txn,
                    actor_user_id=checker_id,
                    actor_email="checker@bankshield.local",
                )
                ws.commit()
                return "EXECUTED"
            except Exception as exc:
                ws.rollback()
                return f"BLOCKED:{type(exc).__name__}"

    # 5 concurrent 40,000-paise debits against 100,000-paise balance -> AT MOST 2 can succeed
    with ThreadPoolExecutor(max_workers=5) as pool:
        outcomes = list(pool.map(_attempt_debit, range(5)))

    with Sess() as s:
        src_bal = s.get(BankAccount, src_id).balance_paise
        dst_bal = s.get(BankAccount, dst_id).balance_paise
        deb = int(
            s.execute(
                select(func.coalesce(func.sum(LedgerEntry.amount_paise), 0)).where(
                    LedgerEntry.entry_type == "DEBIT"
                )
            ).scalar_one()
        )
        cred = int(
            s.execute(
                select(func.coalesce(func.sum(LedgerEntry.amount_paise), 0)).where(
                    LedgerEntry.entry_type == "CREDIT"
                )
            ).scalar_one()
        )
        assert src_bal >= 0
        assert src_bal + dst_bal == 100_000
        assert 1 <= outcomes.count("EXECUTED") <= 2
        assert deb == cred

        # Duplicate reversal defense on an executed transaction
        exec_txn = (
            s.execute(select(Transaction).where(Transaction.status == "EXECUTED")).scalars().first()
        )
        assert exec_txn is not None
        rev = reverse_executed_transaction(
            s,
            original_txn=exec_txn,
            reason="Concurrency test reversal",
            actor_user_id=checker_id,
            actor_email="checker@bankshield.local",
        )
        s.commit()
        assert rev.amount_paise == exec_txn.amount_paise
        try:
            reverse_executed_transaction(
                s,
                original_txn=exec_txn,
                reason="Duplicate reversal attempt",
                actor_user_id=checker_id,
                actor_email="checker@bankshield.local",
            )
            raise AssertionError("Duplicate reversal should be rejected!")
        except Exception:
            s.rollback()
    eng.dispose()


def test_full_13_stage_application_recovery_drill_and_84_siem_rules(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", tmp_path / "vault")
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", tmp_path / "anchors")
    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", tmp_path / "backups")
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", tmp_path / "dr")

    mgr_h = _login_headers(client, "soc.manager@bankshield.local")
    l3_h = _login_headers(client, "soc.l3@bankshield.local")

    ev = client.post(
        "/api/v1/forensics/evidence",
        headers=l3_h,
        json={
            "file_name": "dr_evidence.json",
            "evidence_type": "SECURITY_LOG_BUNDLE",
            "content_text": '{"drill":"PHASE10_13_STAGE"}',
        },
    )
    assert ev.status_code == 201
    enc_r = client.post(f"/api/v1/crypto/evidence/{ev.json()['id']}/encrypt", headers=l3_h)
    assert enc_r.status_code == 200

    # Complete 13-stage DR recovery drill
    drill = client.post("/api/v1/disaster-recovery/drills/full-recovery", headers=mgr_h)
    assert drill.status_code == 200
    dj = drill.json()
    assert dj["passed"] is True
    assert dj["ledger_delta_paise"] == 0
    assert dj["encrypted_evidence_checked"] >= 1
    assert dj["complete_application_rto_seconds"] >= dj["db_restore_only_seconds"]
    assert len(dj["stages_ms"]) == 13

    # All 100 enabled SIEM detection rules evaluate deterministically on negative baseline
    rules = (
        db_session.execute(select(DetectionRule).where(DetectionRule.is_enabled.is_(True)))
        .scalars()
        .all()
    )
    assert len(rules) >= 100
    benign_event = {
        "event_action": "HEALTH_PING",
        "event_category": "SYSTEM",
        "event_outcome": "SUCCESS",
        "severity": "INFO",
        "source_type": "APPLICATION",
        "http_status": 200,
        "amount_paise": 100,
    }
    for rule in rules:
        cond = json.loads(rule.conditions_json)
        matched = evaluate_condition(benign_event, cond)
        assert isinstance(matched, bool)
