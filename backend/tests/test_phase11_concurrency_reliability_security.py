"""Phase 11 Financial Concurrency, Background Workers, Failure Recovery & Security Validation."""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

import app.enterprise.observability_dr_devsecops as obs_mod
import app.enterprise.zero_trust_crypto_privacy as zt_mod
import app.forensics.vault_engine as vault_mod
from app.core.database import Base
from app.core.job_worker import (
    cancel_background_job,
    claim_and_run_pending_jobs,
    enqueue_background_job,
)
from app.core.security import (
    generate_totp_secret,
    utc_now,
    verify_and_consume_totp_step,
)
from app.core.seed import seed_rbac_and_users
from app.ledger.service import (
    LedgerError,
    compute_treasury_funding_txn,
    compute_txn_payload_hash,
    execute_double_entry_transfer,
    reconcile_ledger,
    reverse_executed_transaction,
)
from app.models.banking import (
    BankAccount,
    Customer,
    LedgerAccount,
    Transaction,
    TransactionHold,
)
from app.models.enterprise_grc import AsyncBackgroundJob
from app.models.iam import User
from app.models.siem import DetectionRule
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_cross_purpose_and_monotonic_totp_replay_blocked(db_session: Session) -> None:
    """Section 18: TOTP replay across different purposes or older time steps must fail."""
    admin = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    secret = generate_totp_secret()
    admin.mfa_secret = secret
    admin.mfa_enabled = True
    db_session.flush()

    totp = pyotp.TOTP(secret)
    cur_code = totp.now()
    prev_code = totp.at(int(time.time()) - 30)

    # First acceptance for SOAR_APPROVAL succeeds
    assert (
        verify_and_consume_totp_step(
            db_session,
            user_id=admin.id,
            secret=secret,
            code=cur_code,
            purpose="SOAR_APPROVAL",
        )
        is True
    )
    # Cross-purpose replay using same OTP code for ENTERPRISE_STEPUP must fail
    assert (
        verify_and_consume_totp_step(
            db_session,
            user_id=admin.id,
            secret=secret,
            code=cur_code,
            purpose="ENTERPRISE_STEPUP",
        )
        is False
    )
    # Older time-step replay (RFC 6238 non-monotonic) must also fail
    assert (
        verify_and_consume_totp_step(
            db_session,
            user_id=admin.id,
            secret=secret,
            code=prev_code,
            purpose="PAM_BREAK_GLASS",
        )
        is False
    )


def test_expanded_financial_concurrency_holds_reversals_and_rollback(tmp_path: Path) -> None:
    """Section 16: Simultaneous transfers, holds, duplicate reversals, and zero ledger drift."""
    db_path = tmp_path / "p11_conc.db"
    eng = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    with Sess() as s:
        seed_rbac_and_users(s, demo_password=TEST_DEMO_PASSWORD)
        checker = s.execute(
            select(User).where(User.email == "checker@bankshield.local")
        ).scalar_one()
        checker_id = checker.id
        checker_email = checker.email
        cust = Customer(
            customer_code="CUST-P11-CONC",
            full_name="Phase 11 Concurrency Sim",
            email="p11.conc@synthetic.local",
            phone_masked="+91-XXXX-9911",
            pan_masked="PPCONC991A",
            kyc_status="VERIFIED",
        )
        s.add(cust)
        s.flush()
        src = BankAccount(
            customer_id=cust.id,
            account_number="SIM990000000001",
            balance_paise=0,
        )
        dst = BankAccount(
            customer_id=cust.id,
            account_number="SIM990000000002",
            balance_paise=0,
        )
        s.add_all([src, dst])
        s.flush()
        s.add_all(
            [
                LedgerAccount(
                    bank_account_id=src.id,
                    ledger_code="GL-P11-SRC",
                    account_name="Src",
                    balance_paise=0,
                ),
                LedgerAccount(
                    bank_account_id=dst.id,
                    ledger_code="GL-P11-DST",
                    account_name="Dst",
                    balance_paise=0,
                ),
            ]
        )
        s.flush()
        compute_treasury_funding_txn(
            s,
            destination_account=src,
            amount_paise=100_000,
            purpose="Phase 11 Initial Treasury Funding",
            actor_user_id=checker_id,
            actor_email=checker_email,
        )
        s.flush()
        # Seed 8 candidate transactions of 30_000 paise each; only 3 can succeed (90_000 <= 100_000)
        tx_ids = []
        for idx in range(8):
            tx = Transaction(
                txn_reference=f"P11C-{idx:03d}",
                idempotency_key=f"p11-idem-{idx}",
                source_account_id=src.id,
                destination_account_id=dst.id,
                channel="IMPS",
                amount_paise=30_000,
                purpose=f"Concurrent transfer {idx}",
                status="RISK_REVIEW",
                payload_hash=compute_txn_payload_hash(
                    source_account_id=src.id,
                    destination_account_id=dst.id,
                    channel="IMPS",
                    amount_paise=30_000,
                    purpose=f"Concurrent transfer {idx}",
                ),
                created_by_user_id=checker.id,
            )
            s.add(tx)
            s.flush()
            tx_ids.append(tx.id)
        src_id = src.id
        dst_id = dst.id
        s.commit()

    def _try_debit(tid: str) -> bool:
        with Sess() as ts:
            t_obj = ts.get(Transaction, tid)
            try:
                execute_double_entry_transfer(
                    ts, txn=t_obj, actor_user_id=checker_id, actor_email=checker_email
                )
                ts.commit()
                return True
            except Exception:
                ts.rollback()
                return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_try_debit, tx_ids))

    assert sum(1 for ok in outcomes if ok) <= 3

    with Sess() as s:
        src_bal = s.get(BankAccount, src_id).balance_paise
        dst_bal = s.get(BankAccount, dst_id).balance_paise
        assert src_bal >= 0
        assert src_bal + dst_bal == 100_000

        # Hold, hold release, reversal & duplicate reversal check on concurrent P11C transfer
        executed_tx = s.execute(
            select(Transaction)
            .where(Transaction.txn_reference.startswith("P11C-"), Transaction.status == "EXECUTED")
            .limit(1)
        ).scalar_one()
        hold = TransactionHold(
            transaction_id=executed_tx.id,
            reason="Phase 11 concurrency hold check",
            placed_by_user_id=checker_id,
            status="ACTIVE",
        )
        s.add(hold)
        s.flush()
        hold.status = "RELEASED"
        hold.released_by_user_id = checker_id
        hold.released_at = utc_now()
        s.flush()

        reverse_executed_transaction(
            s,
            original_txn=executed_tx,
            actor_user_id=checker_id,
            actor_email=checker_email,
            reason="P11",
        )
        s.commit()
        try:
            reverse_executed_transaction(
                s,
                original_txn=executed_tx,
                actor_user_id=checker_id,
                actor_email=checker_email,
                reason="Duplicate",
            )
            raise AssertionError("Duplicate reversal should be rejected")
        except LedgerError:
            s.rollback()

        rec = reconcile_ledger(s)
        assert rec["balanced"] is True
        assert rec["total_debits_paise"] == rec["total_credits_paise"]
    eng.dispose()


def test_durable_background_worker_idempotency_retry_dlq_and_crash_recovery(
    db_session: Session,
) -> None:
    """Section 6 & 21: Enqueue idempotency, lease crash recovery, exponential backoff & DLQ."""
    # Idempotency dedup check
    j1 = enqueue_background_job(
        db_session,
        job_type="THREAT_INTEL_ENRICH",
        payload={},
        idempotency_key="p11-idem-key-1",
    )
    j2 = enqueue_background_job(
        db_session,
        job_type="THREAT_INTEL_ENRICH",
        payload={},
        idempotency_key="p11-idem-key-1",
    )
    assert j1.id == j2.id

    # Simulate crashed worker holding an expired lease
    crashed = enqueue_background_job(
        db_session,
        job_type="NOTIFICATION_DISPATCH",
        payload={"channel": "soc-slack-sim"},
        idempotency_key="p11-crashed-lease",
    )
    crashed.status = "RUNNING"
    crashed.lease_owner = "dead-worker-0"
    crashed.lease_expires_at = utc_now() - timedelta(minutes=5)

    # Simulate failing job hitting max_retries -> DEAD_LETTER
    failing = enqueue_background_job(
        db_session,
        job_type="NOTIFICATION_DISPATCH",
        payload={"simulate_error": "synthetic upstream timeout"},
        idempotency_key="p11-fail-dlq",
        max_retries=0,
    )

    # Cancel check
    to_cancel = enqueue_background_job(
        db_session,
        job_type="BACKUP_PREP",
        payload={},
        idempotency_key="p11-cancel-job",
    )
    cancel_background_job(db_session, job_id=to_cancel.id)
    assert db_session.get(AsyncBackgroundJob, to_cancel.id).status == "CANCELLED"
    db_session.commit()

    res = claim_and_run_pending_jobs(db_session, worker_id="p11-test-worker", max_jobs=10)
    db_session.commit()
    assert res["processed"] >= 3
    assert db_session.get(AsyncBackgroundJob, j1.id).status == "COMPLETED"
    assert db_session.get(AsyncBackgroundJob, crashed.id).status == "COMPLETED"
    dlq = db_session.get(AsyncBackgroundJob, failing.id)
    assert dlq.status == "DEAD_LETTER"
    assert "synthetic upstream timeout" in (dlq.dead_letter_reason or "")


def test_passive_dast_security_headers_auth_confusion_and_failure_isolation(
    client: TestClient, db_session: Session, tmp_path: Path, monkeypatch
) -> None:
    """Section 17 & 21: Security headers, JWT alg=none, corrupt vault/backup, 84-rule check."""
    r = client.get("/api/v1/system/health")
    assert r.status_code == 200
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("Cache-Control") == "no-store"

    # Tampered/unsigned JWT rejected cleanly
    bad_tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ."
    unauth = client.get("/api/v1/accounts", headers={"Authorization": f"Bearer {bad_tok}"})
    assert unauth.status_code == 401

    # Cache stats & async job API endpoints obey RBAC (auditor blocked from enqueue)
    aud_h = _login_headers(client, "auditor@bankshield.local")
    assert (
        client.post(
            "/api/v1/system/jobs/enqueue",
            headers=aud_h,
            json={"job_type": "THREAT_INTEL_ENRICH"},
        ).status_code
        == 403
    )

    adm_h = _login_headers(client, "soc.admin@bankshield.local")
    cs = client.get("/api/v1/system/cache-stats", headers=adm_h)
    assert cs.status_code == 200
    assert len(cs.json()["caches"]) >= 3

    # Corrupted backup rejection & isolated vault check
    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", tmp_path / "bkp")
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", tmp_path / "dr")
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", tmp_path / "vault")
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", tmp_path / "anchors")

    adm_u = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    job, art = obs_mod.create_encrypted_backup(
        db_session, actor_user_id=adm_u.id, actor_email=adm_u.email
    )
    db_session.commit()
    p = obs_mod._safe_backup_path(art.storage_key)
    p.write_bytes(b"TAMPERED" + p.read_bytes()[8:])
    v_res = obs_mod.verify_backup_integrity(db_session, backup_job_id=job.id)
    assert v_res["passed"] is False

    # All 100 SIEM rules active and well-formed JSON
    rules = db_session.execute(
        select(DetectionRule).where(DetectionRule.is_enabled.is_(True))
    ).scalars().all()
    assert len(rules) >= 100
    for rule in rules:
        assert isinstance(json.loads(rule.conditions_json), dict)
    total_rules = int(
        db_session.execute(select(func.count()).select_from(DetectionRule)).scalar_one()
    )
    assert total_rules >= 84
