"""Phase 2 tests: Banking, Double-Entry Ledger, Concurrency, Maker-Checker, BOLA, and Generator."""

import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.banking.synthetic_generator import generate_synthetic_dataset
from app.core.audit import verify_audit_chain
from app.core.database import Base
from app.core.rbac import AuthenticatedPrincipal
from app.core.seed import seed_rbac_and_users
from app.ledger.service import (
    LedgerError,
    compute_txn_payload_hash,
    execute_double_entry_transfer,
    reconcile_ledger,
)
from app.models.banking import BankAccount, Customer, LedgerAccount, LedgerEntry, Transaction
from app.models.iam import Role, User, UserRole
from app.models.telemetry import SecurityEvent
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str, totp: str | None = None) -> dict[str, str]:
    payload = {"email": email, "password": TEST_DEMO_PASSWORD}
    if totp:
        payload["totp_code"] = totp
    r = client.post("/api/v1/auth/login", json=payload)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _create_customer_and_account(
    client: TestClient, headers: dict[str, str], email: str, initial_paise: int
) -> tuple[dict, dict]:
    cust = client.post(
        "/api/v1/customers",
        headers=headers,
        json={
            "full_name": f"Synthetic {email}",
            "email": email,
            "segment": "RETAIL",
            "kyc_status": "VERIFIED",
        },
    )
    assert cust.status_code == 201, cust.text
    cust_data = cust.json()

    acct = client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "customer_id": cust_data["id"],
            "account_type": "SAVINGS",
            "initial_deposit_paise": initial_paise,
            "daily_limit_paise": 50_000_000,
            "single_txn_limit_paise": 25_000_000,
        },
    )
    assert acct.status_code == 201, acct.text
    return cust_data, acct.json()


def test_bola_unauthorized_customer_and_account_access(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    other_cust, other_acct = _create_customer_and_account(
        client, admin_h, "victim.other@synthetic.local", 500_000
    )

    cust_h = _login_headers(client, "customer.demo@bankshield.local")
    # Own customer list only returns own record
    my_list = client.get("/api/v1/customers", headers=cust_h)
    assert my_list.status_code == 200
    assert all(c["email"] == "customer.demo@bankshield.local" for c in my_list.json()["items"])

    # Direct access to another customer's record & account must be blocked (BOLA)
    r_cust = client.get(f"/api/v1/customers/{other_cust['id']}", headers=cust_h)
    assert r_cust.status_code == 403
    r_acct = client.get(f"/api/v1/accounts/{other_acct['id']}", headers=cust_h)
    assert r_acct.status_code == 403

    events = (
        db_session.execute(
            select(SecurityEvent).where(SecurityEvent.event_type == "UNAUTHORIZED_ACCOUNT_ACCESS")
        )
        .scalars()
        .all()
    )
    assert len(events) >= 2


def test_maker_checker_full_lifecycle_reversal_and_reconciliation(
    client: TestClient, db_session: Session
) -> None:
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    _, src_acct = _create_customer_and_account(client, maker_h, "src.mc@synthetic.local", 1_000_000)
    _, dst_acct = _create_customer_and_account(client, maker_h, "dst.mc@synthetic.local", 200_000)

    # Checker is barred from creating transactions
    bad_create = client.post(
        "/api/v1/transactions",
        headers=checker_h,
        json={
            "source_account_id": src_acct["id"],
            "destination_account_id": dst_acct["id"],
            "channel": "IMPS",
            "amount_paise": 100_000,
            "purpose": "Unauthorized checker creation",
        },
    )
    assert bad_create.status_code == 403

    # Maker creates with idempotency key
    idem_key = f"idem-{uuid.uuid4()}"
    t_resp = client.post(
        "/api/v1/transactions",
        headers={**maker_h, "Idempotency-Key": idem_key},
        json={
            "source_account_id": src_acct["id"],
            "destination_account_id": dst_acct["id"],
            "channel": "IMPS",
            "amount_paise": 300_000,
            "purpose": "Vendor invoice settlement",
        },
    )
    assert t_resp.status_code == 201
    txn = t_resp.json()
    assert txn["status"] == "CREATED"

    # Duplicate idempotent request returns same transaction without duplicating
    t_dup = client.post(
        "/api/v1/transactions",
        headers={**maker_h, "Idempotency-Key": idem_key},
        json={
            "source_account_id": src_acct["id"],
            "destination_account_id": dst_acct["id"],
            "channel": "IMPS",
            "amount_paise": 300_000,
            "purpose": "Vendor invoice settlement",
        },
    )
    assert t_dup.status_code == 201
    assert t_dup.json()["id"] == txn["id"]

    # Invalid state transition: cannot approve CREATED before submit
    premature = client.post(
        f"/api/v1/transactions/{txn['id']}/approve",
        headers=checker_h,
        json={"reason": "Too early"},
    )
    assert premature.status_code == 409

    # Maker submits -> PENDING_APPROVAL
    sub = client.post(f"/api/v1/transactions/{txn['id']}/submit", headers=maker_h)
    assert sub.status_code == 200
    assert sub.json()["status"] == "PENDING_APPROVAL"

    # Maker cannot approve
    self_app = client.post(
        f"/api/v1/transactions/{txn['id']}/approve",
        headers=maker_h,
        json={"reason": "Self approve attempt"},
    )
    assert self_app.status_code == 403

    # Checker approves -> enters RISK_REVIEW (never bypasses risk review!)
    appr_idem = f"appr-{uuid.uuid4()}"
    appr = client.post(
        f"/api/v1/transactions/{txn['id']}/approve",
        headers={**checker_h, "Idempotency-Key": appr_idem},
        json={"reason": "Verified invoice", "expected_payload_hash": txn["payload_hash"]},
    )
    assert appr.status_code == 200
    assert appr.json()["status"] == "RISK_REVIEW"

    # Approval replay with same idempotency key is blocked
    replay = client.post(
        f"/api/v1/transactions/{txn['id']}/approve",
        headers={**checker_h, "Idempotency-Key": appr_idem},
        json={"reason": "Replay"},
    )
    assert replay.status_code == 409

    # Fraud analyst clears DEV-ONLY risk review -> EXECUTED
    exec_resp = client.post(
        f"/api/v1/transactions/{txn['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE", "reason": "Clean synthetic check"},
    )
    assert exec_resp.status_code == 200
    assert exec_resp.json()["status"] == "EXECUTED"

    # Duplicate execution attempt fails
    dup_exec = client.post(
        f"/api/v1/transactions/{txn['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE", "reason": "Retry"},
    )
    assert dup_exec.status_code == 409

    # Check updated balances
    assert (
        client.get(f"/api/v1/accounts/{src_acct['id']}", headers=maker_h).json()["balance_paise"]
        == 700_000
    )
    assert (
        client.get(f"/api/v1/accounts/{dst_acct['id']}", headers=maker_h).json()["balance_paise"]
        == 500_000
    )

    # Reverse transaction via compensating entries
    rev_resp = client.post(
        f"/api/v1/transactions/{txn['id']}/reverse",
        headers=checker_h,
        json={"reason": "Duplicate invoice claim"},
    )
    assert rev_resp.status_code == 200
    assert (
        client.get(f"/api/v1/accounts/{src_acct['id']}", headers=maker_h).json()["balance_paise"]
        == 1_000_000
    )
    assert (
        client.get(f"/api/v1/accounts/{dst_acct['id']}", headers=maker_h).json()["balance_paise"]
        == 200_000
    )

    # Reconcile ledger -> must be balanced
    rec = client.post("/api/v1/ledger/reconcile", headers=checker_h)
    assert rec.status_code == 200
    assert rec.json()["balanced"] is True

    # Audit chain remains intact
    assert verify_audit_chain(db_session)["valid"] is True


def test_modification_after_submit_invalidates_and_blocks_stale_approval(
    client: TestClient,
) -> None:
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    _, a1 = _create_customer_and_account(client, maker_h, "mod1@synthetic.local", 1_000_000)
    _, a2 = _create_customer_and_account(client, maker_h, "mod2@synthetic.local", 100_000)

    txn = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "NEFT",
            "amount_paise": 50_000,
            "purpose": "Initial purpose",
        },
    ).json()
    old_hash = txn["payload_hash"]

    client.post(f"/api/v1/transactions/{txn['id']}/submit", headers=maker_h)

    # Maker modifies amount after submission -> resets to CREATED & changes payload_hash
    mod = client.patch(
        f"/api/v1/transactions/{txn['id']}",
        headers=maker_h,
        json={"amount_paise": 90_000},
    )
    assert mod.status_code == 200
    assert mod.json()["status"] == "CREATED"
    assert mod.json()["payload_hash"] != old_hash

    # Re-submit and attempt approval with stale hash -> rejected 409
    client.post(f"/api/v1/transactions/{txn['id']}/submit", headers=maker_h)
    stale = client.post(
        f"/api/v1/transactions/{txn['id']}/approve",
        headers=checker_h,
        json={"reason": "Stale hash", "expected_payload_hash": old_hash},
    )
    assert stale.status_code == 409


def test_self_approval_blocked_even_for_privileged_maker_and_mfa_for_high_value(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    # Create two users: one with both create & approve (testing backend self-approval guard),
    # and a second checker with MFA enrolled for dual-approval testing.
    checker_role = db_session.execute(
        select(Role).where(Role.name == "banking_checker")
    ).scalar_one()
    maker_role = db_session.execute(select(Role).where(Role.name == "banking_maker")).scalar_one()

    dual_user_res = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "email": "dual.tester@bankshield.local",
            "full_name": "Dual Guard Tester",
            "password": TEST_DEMO_PASSWORD,
            "role_names": ["banking_maker"],
        },
    )
    assert dual_user_res.status_code == 201
    dual_user_id = dual_user_res.json()["id"]
    # Grant checker role directly in DB to verify transaction-level maker != checker guard
    db_session.add(UserRole(user_id=dual_user_id, role_id=checker_role.id, assigned_by="test"))
    db_session.commit()

    dual_h = _login_headers(client, "dual.tester@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")

    # Enroll MFA on checker@bankshield.local
    mfa_secret = client.post("/api/v1/auth/mfa/setup", headers=checker_h).json()["secret"]
    client.post(
        "/api/v1/auth/mfa/verify",
        headers=checker_h,
        json={"totp_code": pyotp.TOTP(mfa_secret).now()},
    )
    checker_mfa_h = _login_headers(
        client, "checker@bankshield.local", totp=pyotp.TOTP(mfa_secret).now()
    )

    # Second checker without MFA
    c2_res = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "email": "checker2@bankshield.local",
            "full_name": "Second Checker",
            "password": TEST_DEMO_PASSWORD,
            "role_names": ["banking_checker"],
        },
    )
    assert c2_res.status_code == 201
    c2_h = _login_headers(client, "checker2@bankshield.local")

    _, a1 = _create_customer_and_account(client, dual_h, "hv1@synthetic.local", 100_000_000)
    _, a2 = _create_customer_and_account(client, dual_h, "hv2@synthetic.local", 100_000)

    # High-value >= 20,000,000 paise (INR 2,00,000) triggers dual approval
    hv_txn = client.post(
        "/api/v1/transactions",
        headers=dual_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "RTGS",
            "amount_paise": 25_000_000,
            "purpose": "High value RTGS",
        },
    ).json()
    assert hv_txn["requires_dual_approval"] is True
    assert hv_txn["required_approval_levels"] == 2
    client.post(f"/api/v1/transactions/{hv_txn['id']}/submit", headers=dual_h)

    # Self-approval by creator blocked even though they hold checker role
    self_r = client.post(
        f"/api/v1/transactions/{hv_txn['id']}/approve",
        headers=dual_h,
        json={"reason": "Self approve"},
    )
    assert self_r.status_code == 403

    # Level 1 approval without MFA blocked (403)
    no_mfa = client.post(
        f"/api/v1/transactions/{hv_txn['id']}/approve",
        headers=c2_h,
        json={"reason": "No MFA"},
    )
    assert no_mfa.status_code == 403

    # Level 1 approval by checker_mfa_h succeeds -> stays PENDING_APPROVAL (level 1/2)
    l1 = client.post(
        f"/api/v1/transactions/{hv_txn['id']}/approve",
        headers=checker_mfa_h,
        json={"reason": "L1 MFA verified"},
    )
    assert l1.status_code == 200
    assert l1.json()["status"] == "PENDING_APPROVAL"
    assert l1.json()["current_approval_level"] == 1

    # Same checker cannot perform level 2 approval
    dup_c = client.post(
        f"/api/v1/transactions/{hv_txn['id']}/approve",
        headers=checker_mfa_h,
        json={"reason": "Same checker L2"},
    )
    assert dup_c.status_code == 403

    # Clean up unused variable warning
    assert maker_role.name == "banking_maker"


def test_insufficient_funds_limit_violation_and_reconciliation_tamper_detection(
    client: TestClient, db_session: Session
) -> None:
    maker_h = _login_headers(client, "maker@bankshield.local")
    checker_h = _login_headers(client, "checker@bankshield.local")
    fraud_h = _login_headers(client, "fraud.analyst@bankshield.local")

    _, a1 = _create_customer_and_account(client, maker_h, "lim1@synthetic.local", 100_000)
    _, a2 = _create_customer_and_account(client, maker_h, "lim2@synthetic.local", 100_000)

    # 1. Insufficient funds (within limit 25M, but balance is only 100k)
    txn_insuff = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "UPI",
            "amount_paise": 500_000,
            "purpose": "Over balance",
        },
    ).json()
    client.post(f"/api/v1/transactions/{txn_insuff['id']}/submit", headers=maker_h)
    client.post(f"/api/v1/transactions/{txn_insuff['id']}/approve", headers=checker_h, json={})
    fail_exec = client.post(
        f"/api/v1/transactions/{txn_insuff['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE"},
    )
    assert fail_exec.status_code == 422
    assert (
        client.get(f"/api/v1/accounts/{a1['id']}", headers=maker_h).json()["balance_paise"]
        == 100_000
    )

    # 2. Single-transaction limit exceeded (> 25,000,000 paise)
    txn_lim = client.post(
        "/api/v1/transactions",
        headers=maker_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "NEFT",
            "amount_paise": 30_000_000,
            "purpose": "Over single txn limit",
        },
    ).json()
    client.post(f"/api/v1/transactions/{txn_lim['id']}/submit", headers=maker_h)
    # Enroll MFA on two distinct checkers to satisfy dual-approval before limit check
    # First enroll MFA on checker
    sec = client.post("/api/v1/auth/mfa/setup", headers=checker_h).json()["secret"]
    client.post(
        "/api/v1/auth/mfa/verify",
        headers=checker_h,
        json={"totp_code": pyotp.TOTP(sec).now()},
    )
    checker_mfa = _login_headers(client, "checker@bankshield.local", totp=pyotp.TOTP(sec).now())
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "email": "c_lim@bankshield.local",
            "full_name": "Checker Limit",
            "password": TEST_DEMO_PASSWORD,
            "role_names": ["banking_checker"],
        },
    )
    c_lim_h = _login_headers(client, "c_lim@bankshield.local")
    c_lim_sec = client.post("/api/v1/auth/mfa/setup", headers=c_lim_h).json()["secret"]
    client.post(
        "/api/v1/auth/mfa/verify",
        headers=c_lim_h,
        json={"totp_code": pyotp.TOTP(c_lim_sec).now()},
    )
    c_lim_mfa = _login_headers(client, "c_lim@bankshield.local", totp=pyotp.TOTP(c_lim_sec).now())

    client.post(f"/api/v1/transactions/{txn_lim['id']}/approve", headers=checker_mfa, json={})
    client.post(f"/api/v1/transactions/{txn_lim['id']}/approve", headers=c_lim_mfa, json={})
    lim_exec = client.post(
        f"/api/v1/transactions/{txn_lim['id']}/risk-review",
        headers=fraud_h,
        json={"decision": "CLEAR_AND_EXECUTE"},
    )
    assert lim_exec.status_code == 422

    # 3. Direct DB balance tampering triggers reconciliation alert
    acct_obj = db_session.get(BankAccount, a1["id"])
    assert acct_obj is not None
    acct_obj.balance_paise += 999
    db_session.commit()

    rec = reconcile_ledger(db_session)
    assert rec["balanced"] is False
    assert len(rec["account_mismatches"]) == 1


def test_concurrent_transactions_prevent_double_spend(tmp_path: Path) -> None:
    """Two concurrent workers racing on the same balance cannot both succeed."""
    db_file = tmp_path / "concurrent_test.db"
    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 15},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    LocalSession = sessionmaker(bind=eng, autoflush=False, autocommit=False)

    with LocalSession() as db:
        seed_rbac_and_users(db, demo_password=TEST_DEMO_PASSWORD)
        admin = db.execute(
            select(User).where(User.email == "soc.admin@bankshield.local")
        ).scalar_one()
        c1 = Customer(
            customer_code="CONC-C1",
            full_name="Conc 1",
            email="c1@conc.local",
            phone_masked="000",
            pan_masked="SIM001",
        )
        c2 = Customer(
            customer_code="CONC-C2",
            full_name="Conc 2",
            email="c2@conc.local",
            phone_masked="000",
            pan_masked="SIM002",
        )
        db.add_all([c1, c2])
        db.flush()
        a1 = BankAccount(
            customer_id=c1.id, account_number="SIMCONC1", balance_paise=100_000, status="ACTIVE"
        )
        a2 = BankAccount(
            customer_id=c2.id, account_number="SIMCONC2", balance_paise=0, status="ACTIVE"
        )
        db.add_all([a1, a2])
        db.flush()
        la1 = LedgerAccount(
            bank_account_id=a1.id,
            ledger_code="LIAB-CONC1",
            account_name="Conc1",
            balance_paise=100_000,
        )
        la2 = LedgerAccount(
            bank_account_id=a2.id, ledger_code="LIAB-CONC2", account_name="Conc2", balance_paise=0
        )
        db.add_all([la1, la2])
        db.flush()
        # Seed initial ledger entry for a1 so reconciliation is exact
        t0 = Transaction(
            txn_reference="CONC-INIT",
            source_account_id=a2.id,
            destination_account_id=a1.id,
            channel="INTERNAL",
            amount_paise=100_000,
            purpose="Init",
            status="EXECUTED",
            payload_hash="init",
        )
        db.add(t0)
        db.flush()
        db.add_all(
            [
                LedgerEntry(
                    journal_batch_id="init-b",
                    transaction_id=t0.id,
                    ledger_account_id=la2.id,
                    entry_type="DEBIT",
                    amount_paise=100_000,
                    running_balance_paise=-100_000,
                    description="init",
                ),
                LedgerEntry(
                    journal_batch_id="init-b",
                    transaction_id=t0.id,
                    ledger_account_id=la1.id,
                    entry_type="CREDIT",
                    amount_paise=100_000,
                    running_balance_paise=100_000,
                    description="init",
                ),
            ]
        )
        la2.balance_paise = -100_000
        a2.balance_paise = -100_000
        a2.allow_overdraft = True

        # Create two 80,000 paise transactions racing against 100,000 paise balance
        t_ids: list[str] = []
        for idx in range(2):
            tx = Transaction(
                txn_reference=f"CONC-RACE-{idx}",
                source_account_id=a1.id,
                destination_account_id=a2.id,
                channel="IMPS",
                amount_paise=80_000,
                purpose=f"Race {idx}",
                status="RISK_REVIEW",
                payload_hash=compute_txn_payload_hash(
                    source_account_id=a1.id,
                    destination_account_id=a2.id,
                    channel="IMPS",
                    amount_paise=80_000,
                    purpose=f"Race {idx}",
                ),
                created_by_user_id=admin.id,
            )
            db.add(tx)
            db.flush()
            t_ids.append(tx.id)
        db.commit()
        a1_id = a1.id
        admin_id = admin.id

    def _worker(tid: str) -> str:
        with LocalSession() as s:
            tx = s.get(Transaction, tid)
            assert tx is not None
            try:
                execute_double_entry_transfer(
                    s,
                    txn=tx,
                    actor_user_id=admin_id,
                    actor_email="race@bankshield.local",
                )
                s.commit()
                return "EXECUTED"
            except LedgerError as exc:
                s.rollback()
                return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(_worker, t_ids))

    assert outcomes.count("EXECUTED") == 1
    with LocalSession() as db:
        acct1 = db.get(BankAccount, a1_id)
        assert acct1 is not None
        assert acct1.balance_paise == 20_000  # Never negative!
        assert reconcile_ledger(db)["balanced"] is True
    eng.dispose()


def test_synthetic_generator_reproducibility_and_ledger_parity(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    res = client.post(
        "/api/v1/simulation/generate",
        headers=admin_h,
        json={"profile": "micro", "seed": 424242},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["created"]["customers"] == 15
    assert data["created"]["accounts"] == 25
    assert data["created"]["transactions"] >= 80
    assert data["created"]["security_events"] == 120

    # Ledger reconciliation must be 100% balanced after synthetic generation
    rec = reconcile_ledger(db_session)
    assert rec["balanced"] is True
    assert rec["total_debits_paise"] == rec["total_credits_paise"]

    # Deterministic scenario counts across identical seed runs
    res2 = generate_synthetic_dataset(db_session, profile_name="micro", seed=424242)
    assert res2["scenario_breakdown"] == data["scenario_breakdown"]
    assert db_session.execute(select(func.count(Transaction.id))).scalar_one() >= 160
    assert AuthenticatedPrincipal is not None
