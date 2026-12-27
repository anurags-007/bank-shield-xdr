"""Phase 15 Security Regression Suite verifying remediation of BSX-001 through BSX-012."""

from __future__ import annotations

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import Base, get_db
from app.core.seed import seed_rbac_and_users
from app.enterprise.zero_trust_crypto_privacy import (
    decrypt_vault_evidence,
    encrypt_vault_evidence,
    verify_oidc_id_token,
)
from app.forensics import vault_engine as vault_mod
from app.forensics.reports_and_export import generate_incident_report
from app.main import create_app
from app.models.iam import User
from app.models.siem import IntegrationConfiguration
from app.models.soar_forensics import Incident
from app.siem.adapters import WazuhAdapter
from app.siem.rule_engine import RuleParseError, safe_compile_regex
from tests.conftest import TEST_DEMO_PASSWORD


def _make_threaded_client(tmp_path: Path, name: str):
    eng = create_engine(
        f"sqlite:///{tmp_path / name}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    sm = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    with sm() as s:
        seed_rbac_and_users(s, demo_password=TEST_DEMO_PASSWORD)
    app = create_app()

    def _odb():
        s = sm()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _odb
    return eng, TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient, email: str, totp: str | None = None) -> tuple[int, dict]:
    body: dict = {"email": email, "password": TEST_DEMO_PASSWORD}
    if totp:
        body["totp_code"] = totp
    r = client.post("/api/v1/auth/login", json=body)
    return r.status_code, r.json()


def test_bsx_001_002_005_007_auth_mfa_sse_refresh_hardening(
    client: TestClient, db_session: Session, tmp_path: Path
) -> None:
    _, adm = _login(client, "soc.admin@bankshield.local")
    adm_h = {"Authorization": f"Bearer {adm['access_token']}"}

    # BSX-012: weak password & bad email rejected cleanly with 422 JSON
    assert (
        client.post(
            "/api/v1/users",
            headers=adm_h,
            json={
                "email": "not-an-email",
                "full_name": "Bad Email",
                "password": "WeakPassword1!",
                "role_names": ["soc_analyst_l1"],
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/users",
            headers=adm_h,
            json={
                "email": "weakpass@bankshield.local",
                "full_name": "Weak Pass",
                "password": "aaaaaaaaaaaa",
                "role_names": ["soc_analyst_l1"],
            },
        ).status_code
        == 422
    )

    assert (
        client.post(
            "/api/v1/users",
            headers=adm_h,
            json={
                "email": "p15.l1@bankshield.local",
                "full_name": "P15 L1",
                "password": TEST_DEMO_PASSWORD,
                "role_names": ["soc_analyst_l1"],
            },
        ).status_code
        == 201
    )

    _, l1 = _login(client, "p15.l1@bankshield.local")
    l1_h = {"Authorization": f"Bearer {l1['access_token']}"}
    setup_r = client.post("/api/v1/auth/mfa/setup", headers=l1_h)
    assert setup_r.status_code == 200
    secret = setup_r.json()["secret"]
    totp = pyotp.TOTP(secret)

    # Enable MFA
    assert (
        client.post(
            "/api/v1/auth/mfa/verify", headers=l1_h, json={"totp_code": totp.now()}
        ).status_code
        == 200
    )

    # BSX-001: Active MFA user CANNOT downgrade MFA via /mfa/setup without step-up
    downgrade_r = client.post("/api/v1/auth/mfa/setup", headers=l1_h)
    assert downgrade_r.status_code == 403
    l1_user = db_session.execute(
        select(User).where(User.email == "p15.l1@bankshield.local")
    ).scalar_one()
    db_session.refresh(l1_user)
    assert l1_user.mfa_enabled is True

    # BSX-007: Replay same TOTP code on /auth/login is blocked after first login
    c_code = totp.now()
    st1, _ = _login(client, "p15.l1@bankshield.local", totp=c_code)
    st2, _ = _login(client, "p15.l1@bankshield.local", totp=c_code)
    assert st1 == 200
    assert st2 == 401

    # BSX-007: Repeated wrong TOTP codes trigger MAX_LOGIN_ATTEMPTS lockout (423)
    for idx in range(3):
        client.post(
            "/api/v1/auth/login",
            json={
                "email": "p15.l1@bankshield.local",
                "password": TEST_DEMO_PASSWORD,
                "totp_code": f"00000{idx}",
            },
        )
    lock_st, _ = _login(client, "p15.l1@bankshield.local", totp="000009")
    assert lock_st == 423

    # BSX-002: /siem/stream rejects URL ?token= even for ACTIVE tokens and rejects revoked tickets
    _, l3 = _login(client, "soc.l3@bankshield.local")
    l3_tok = l3["access_token"]
    l3_h = {"Authorization": f"Bearer {l3_tok}"}
    with client.stream("GET", f"/api/v1/siem/stream?token={l3_tok}") as s_q:
        assert s_q.status_code == 401
    ticket_r = client.post("/api/v1/siem/stream-ticket", headers=l3_h)
    assert ticket_r.status_code == 200
    ticket = ticket_r.json()["ticket"]

    assert client.post("/api/v1/auth/logout", headers=l3_h).status_code == 200
    with client.stream("GET", f"/api/v1/siem/stream?token={l3_tok}") as s1:
        assert s1.status_code == 401
    with client.stream("GET", f"/api/v1/siem/stream?ticket={ticket}") as s2:
        assert s2.status_code == 401

    # BSX-005: Concurrent /auth/refresh allows at most 1 successful rotation
    eng_c, th_client = _make_threaded_client(tmp_path, "p15_refresh_race.db")
    try:
        _, frd = _login(th_client, "fraud.analyst@bankshield.local")
        ref_tok = frd["refresh_token"]
        barrier = threading.Barrier(4)

        def _ref(_i: int) -> int:
            cl = TestClient(th_client.app, raise_server_exceptions=False)
            barrier.wait()
            resp = cl.post("/api/v1/auth/refresh", json={"refresh_token": ref_tok})
            cl.close()
            return resp.status_code

        with ThreadPoolExecutor(max_workers=4) as ex:
            statuses = list(ex.map(_ref, range(4)))
        assert statuses.count(200) <= 1
    finally:
        th_client.close()
        eng_c.dispose()


def test_bsx_003_006_ssrf_and_redos_hardening(db_session: Session) -> None:
    # BSX-003: OIDC jwks_uri SSRF blocked BEFORE socket connect
    hdr = (
        base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT","kid":"k1"}')
        .rstrip(b"=")
        .decode()
    )
    pay = (
        base64.urlsafe_b64encode(b'{"sub":"u1","iss":"https://idp.sim","aud":"app"}')
        .rstrip(b"=")
        .decode()
    )
    tok = f"{hdr}.{pay}.sig"
    with pytest.raises(ValueError, match="Blocked untrusted OIDC jwks_uri"):
        verify_oidc_id_token(
            tok,
            expected_issuer="https://idp.sim",
            expected_audience="app",
            jwks_uri="http://127.0.0.1:8000/jwks.json",
        )

    # BSX-003: SIEM Adapter SSRF & insecure TLS guard
    bad_cfg = IntegrationConfiguration(
        integration_type="WAZUH",
        name="wazuh-ssrf-test",
        endpoint_url="http://169.254.169.254/latest",
        auth_mode="ENV_BEARER",
        verify_tls=True,
        is_enabled=True,
    )
    assert WazuhAdapter.check_health(bad_cfg)["status"] == "BLOCKED_SSRF_GUARD"

    tls_cfg = IntegrationConfiguration(
        integration_type="WAZUH",
        name="wazuh-tls-test",
        endpoint_url="https://wazuh.sim.invalid",
        auth_mode="ENV_BEARER",
        verify_tls=False,
        is_enabled=True,
    )
    assert WazuhAdapter.check_health(tls_cfg)["status"] == "BLOCKED_INSECURE_TLS"

    # BSX-006: ReDoS patterns, backreferences & lookarounds rejected cleanly
    for evil in (
        "(a+)+$",
        "((a)+)+$",
        "(a|a)+$",
        "(a+){1,50}$",
        ".*.*.*.*x",
        r"(a)\1+$",
        "(?=a+)+b",
    ):
        with pytest.raises(RuleParseError):
            safe_compile_regex(evil)
    assert safe_compile_regex(r"^AUTH_LOGIN_(FAILED|LOCKED)$").match("AUTH_LOGIN_FAILED")


def test_bsx_004_008_010_011_012_bola_bfla_ledger_and_headers(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", (tmp_path / "vault").resolve())
    from app.enterprise import observability_dr_devsecops as obs_mod

    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", (tmp_path / "bkp").resolve())
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", (tmp_path / "dr").resolve())

    _, adm = _login(client, "soc.admin@bankshield.local")
    adm_h = {"Authorization": f"Bearer {adm['access_token']}"}
    _, mkr = _login(client, "maker@bankshield.local")
    mkr_h = {"Authorization": f"Bearer {mkr['access_token']}"}
    _, cst = _login(client, "customer.demo@bankshield.local")
    cst_h = {"Authorization": f"Bearer {cst['access_token']}"}

    c_r = client.post(
        "/api/v1/customers",
        headers=mkr_h,
        json={"full_name": "P15 Victim", "email": "p15v@bankshield.local"},
    ).json()
    a1 = client.post(
        "/api/v1/accounts",
        headers=mkr_h,
        json={
            "customer_id": c_r["id"],
            "account_type": "SAVINGS",
            "initial_deposit_paise": 500000,
        },
    ).json()
    a2 = client.post(
        "/api/v1/accounts",
        headers=mkr_h,
        json={
            "customer_id": c_r["id"],
            "account_type": "SAVINGS",
            "initial_deposit_paise": 100000,
        },
    ).json()

    # BSX-004: Cross-user idempotency key probe returns 409 Conflict
    idem = "shared-guessable-idem-key-123"
    t_mk = client.post(
        "/api/v1/transactions",
        headers={**mkr_h, "Idempotency-Key": idem},
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "IMPS",
            "amount_paise": 1500,
            "purpose": "Top secret treasury note",
        },
    )
    assert t_mk.status_code == 201
    t_probe = client.post(
        "/api/v1/transactions",
        headers={**cst_h, "Idempotency-Key": idem},
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "IMPS",
            "amount_paise": 100,
            "purpose": "probe",
        },
    )
    assert t_probe.status_code == 409

    # BSX-010: Oversized int64 amount rejected cleanly with 422
    over_r = client.post(
        "/api/v1/transactions",
        headers=mkr_h,
        json={
            "source_account_id": a1["id"],
            "destination_account_id": a2["id"],
            "channel": "IMPS",
            "amount_paise": 99_999_999_999_999_999_999,
            "purpose": "Overflow test",
        },
    )
    assert over_r.status_code == 422

    # BSX-010: Concurrent reversal returns 1x 200 and remaining 409 (zero 500s)
    eng_r, rev_client = _make_threaded_client(tmp_path, "p15_rev_race.db")
    try:
        _, rmkr = _login(rev_client, "maker@bankshield.local")
        rmkr_h = {"Authorization": f"Bearer {rmkr['access_token']}"}
        _, rchk = _login(rev_client, "checker@bankshield.local")
        rchk_h = {"Authorization": f"Bearer {rchk['access_token']}"}
        _, rfrd = _login(rev_client, "fraud.analyst@bankshield.local")
        rfrd_h = {"Authorization": f"Bearer {rfrd['access_token']}"}
        rc = rev_client.post(
            "/api/v1/customers",
            headers=rmkr_h,
            json={"full_name": "P15 Rev Cust", "email": "p15rev@bankshield.local"},
        ).json()
        ra1 = rev_client.post(
            "/api/v1/accounts",
            headers=rmkr_h,
            json={
                "customer_id": rc["id"],
                "account_type": "SAVINGS",
                "initial_deposit_paise": 500000,
            },
        ).json()
        ra2 = rev_client.post(
            "/api/v1/accounts",
            headers=rmkr_h,
            json={
                "customer_id": rc["id"],
                "account_type": "SAVINGS",
                "initial_deposit_paise": 100000,
            },
        ).json()
        rtx = rev_client.post(
            "/api/v1/transactions",
            headers=rmkr_h,
            json={
                "source_account_id": ra1["id"],
                "destination_account_id": ra2["id"],
                "channel": "IMPS",
                "amount_paise": 2500,
                "purpose": "Concurrent reversal test",
            },
        ).json()
        rtx_id = rtx["id"]
        rev_client.post(f"/api/v1/transactions/{rtx_id}/submit", headers=rmkr_h)
        rev_client.post(
            f"/api/v1/transactions/{rtx_id}/approve", headers=rchk_h, json={"reason": "ok"}
        )
        assert (
            rev_client.post(
                f"/api/v1/transactions/{rtx_id}/risk-review",
                headers=rfrd_h,
                json={"decision": "CLEAR_AND_EXECUTE", "reason": "ok"},
            ).status_code
            == 200
        )
        bar_rev = threading.Barrier(4)

        def _rev(_i: int) -> int:
            cl = TestClient(rev_client.app, raise_server_exceptions=False)
            bar_rev.wait()
            r = cl.post(
                f"/api/v1/transactions/{rtx_id}/reverse",
                headers=rchk_h,
                json={"reason": "concurrent race"},
            )
            cl.close()
            return r.status_code

        with ThreadPoolExecutor(max_workers=4) as ex:
            rev_statuses = list(ex.map(_rev, range(4)))
        assert all(s != 500 for s in rev_statuses), rev_statuses
        assert rev_statuses.count(200) == 1
    finally:
        rev_client.close()
        eng_r.dispose()

    # BSX-008: read_only_observer blocked from /system/jobs/enqueue and /process (403)
    client.post(
        "/api/v1/users",
        headers=adm_h,
        json={
            "email": "obs.p15@bankshield.local",
            "full_name": "Observer P15",
            "password": TEST_DEMO_PASSWORD,
            "role_names": ["read_only_observer"],
        },
    )
    _, obs = _login(client, "obs.p15@bankshield.local")
    obs_h = {"Authorization": f"Bearer {obs['access_token']}"}
    assert (
        client.post(
            "/api/v1/system/jobs/enqueue",
            headers=obs_h,
            json={"job_type": "SIEM_DETECT_PENDING"},
        ).status_code
        == 403
    )
    assert client.post("/api/v1/system/jobs/process", headers=obs_h).status_code == 403

    # BSX-011: /metrics requires auth; CSP & sanitized X-Correlation-ID enforced
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers=adm_h).status_code == 200
    h_resp = client.get(
        "/api/v1/system/health",
        headers={"X-Correlation-ID": "bad\r\nInjected: true" + ("X" * 200)},
    )
    assert "content-security-policy" in {k.lower() for k in h_resp.headers}
    assert len(h_resp.headers["x-correlation-id"]) <= 64
    assert "\r" not in h_resp.headers["x-correlation-id"]

    # BSX-009: AES-256-GCM removes plaintext .bin while verify/download keep working
    adm_u = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    ev = vault_mod.register_forensic_evidence(
        db_session,
        raw_bytes=b'{"secret":"p15_vault"}',
        file_name="p15.json",
        evidence_type="LOG_SAMPLE",
        original_source="p15",
        collection_method="DIRECT",
        collector_user_id=adm_u.id,
        collector_identity=adm_u.email,
    )
    db_session.commit()
    encrypt_vault_evidence(
        db_session, evidence_id=ev.id, actor_user_id=adm_u.id, actor_email=adm_u.email
    )
    db_session.commit()
    assert not vault_mod.resolve_safe_vault_path(ev.storage_key).exists()
    assert b"p15_vault" in decrypt_vault_evidence(db_session, evidence_id=ev.id)
    dl = client.get(f"/api/v1/forensics/evidence/{ev.id}/download", headers=adm_h)
    assert dl.status_code == 200

    # BSX-012: HTML report escapes HTML characters safely
    inc = Incident(
        incident_code="INC-<script>alert(1)</script>",
        title="XSS Test",
        summary="Test",
        category="CYBER_FRAUD",
        severity="HIGH",
        status="OPEN",
        primary_entity_type="BANK_ACCOUNT",
        primary_entity_id=a1["id"],
    )
    db_session.add(inc)
    db_session.commit()
    rpt = generate_incident_report(
        db_session,
        incident_id=inc.id,
        report_type="EXECUTIVE",
        report_format="HTML",
        author_user_id=adm_u.id,
        author_email=adm_u.email,
    )
    db_session.commit()
    html_text = vault_mod.resolve_safe_vault_path(rpt.storage_key).read_text(encoding="utf-8")
    assert "<script>" not in html_text
    assert "&lt;script&gt;" in html_text

    # BSX-014 (Phase 15B): Cumulative balance overflow ceiling blocked cleanly with 422
    from app.ledger.service import (
        MAX_ACCOUNT_BALANCE_PAISE,
        LedgerError,
        execute_double_entry_transfer,
    )
    from app.models.banking import BankAccount, Transaction

    src_acct = db_session.get(BankAccount, a1["id"])
    dst_acct = db_session.get(BankAccount, a2["id"])
    assert src_acct is not None and dst_acct is not None
    src_acct.balance_paise = MAX_ACCOUNT_BALANCE_PAISE - 100
    dst_acct.balance_paise = MAX_ACCOUNT_BALANCE_PAISE - 100
    db_session.flush()
    ceil_txn = Transaction(
        txn_reference="SIMTXN-CEIL-001",
        idempotency_key="ceil-001",
        source_account_id=src_acct.id,
        destination_account_id=dst_acct.id,
        channel="IMPS",
        amount_paise=500,
        currency="INR",
        purpose="Cumulative ceiling check",
        status="RISK_REVIEW",
        payload_hash="0" * 64,
        is_synthetic=True,
    )
    db_session.add(ceil_txn)
    db_session.flush()
    with pytest.raises(LedgerError) as exc_info:
        execute_double_entry_transfer(
            db_session,
            txn=ceil_txn,
            actor_user_id=adm_u.id,
            actor_email=adm_u.email,
            allow_system_funding=True,
        )
    assert exc_info.value.status_code == 422
    db_session.rollback()

    # BSX-007 (Phase 15B): DR restore blocks MFA-enrolled user omitting mfa_code
    mgr_u = db_session.execute(
        select(User).where(User.email == "soc.manager@bankshield.local")
    ).scalar_one()
    mgr_u.mfa_secret = pyotp.random_base32()
    mgr_u.mfa_enabled = True
    db_session.commit()
    bk_r = client.post(
        "/api/v1/backups", headers=adm_h, json={"scope": "PHASE15B_DR_MFA"}
    ).json()
    rr_r = client.post(
        "/api/v1/restores/request", headers=adm_h, json={"backup_job_id": bk_r["id"]}
    ).json()
    # Login manager WITHOUT totp only fails if password login enforces MFA, so craft non-mfa token
    from app.core.security import create_access_token
    from app.models.iam import UserSession

    mgr_sess = UserSession(
        user_id=mgr_u.id,
        refresh_token_hash="p15b-hash-" + mgr_u.id[:8],
        token_family_id="fam-" + mgr_u.id[:8],
        ip_address="127.0.0.1",
        user_agent="pytest",
        expires_at=mgr_u.created_at.replace(year=2099),
    )
    db_session.add(mgr_sess)
    db_session.flush()
    mgr_unverified_tok = create_access_token(
        subject=mgr_u.id,
        email=mgr_u.email,
        session_id=mgr_sess.id,
        roles=["soc_manager"],
        permissions=["restore:approve"],
        mfa_verified=False,
    )
    db_session.commit()
    dr_block = client.post(
        f"/api/v1/restores/{rr_r['id']}/approve-execute",
        headers={"Authorization": f"Bearer {mgr_unverified_tok}"},
        json={},
    )
    assert dr_block.status_code == 403
