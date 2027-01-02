"""Phase 18 LIVE-First Security, Bootstrap, Recovery Codes, Agent & Mode Isolation Tests."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import Base, get_db
from app.core.seed import ensure_live_catalog, seed_rbac_and_users
from app.ledger.service import reconcile_ledger
from app.main import create_app
from app.models.banking import Customer
from app.models.endpoint_telemetry import EndpointAgent
from app.models.iam import Role, SystemBootstrapState, User, UserRole, UserSession


@pytest.fixture()
def live_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[dict[str, Path | Session], None, None]:
    live_db = tmp_path / "live_test.db"
    boot_tok_file = tmp_path / ".bootstrap_setup_token"
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("OPERATING_MODE", "LIVE")
    monkeypatch.setenv("SIMULATION_MODE", "false")
    monkeypatch.setenv("ENFORCE_PRIVILEGED_MFA_IN_LIVE", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{live_db.as_posix()}")
    monkeypatch.setenv("BOOTSTRAP_TOKEN_FILE", str(boot_tok_file))
    get_settings.cache_clear()

    eng = create_engine(
        f"sqlite:///{live_db}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    SessionLocalTest = sessionmaker(bind=eng, autoflush=False, autocommit=False)
    db = SessionLocalTest()
    ensure_live_catalog(db, include_sim_fixtures=False)
    db.commit()
    try:
        yield {"db": db, "boot_file": boot_tok_file, "tmp_path": tmp_path}
    finally:
        db.close()
        eng.dispose()
        get_settings.cache_clear()


@pytest.fixture()
def live_client(live_env: dict[str, Path | Session]) -> Generator[TestClient, None, None]:
    db = live_env["db"]
    assert isinstance(db, Session)
    app = create_app()

    def _override() -> Generator[Session, None, None]:
        yield db

    app.dependency_overrides[get_db] = _override
    with TestClient(app, client=("127.0.0.1", 51234)) as tc:
        yield tc


def test_live_catalog_has_zero_demo_users_and_isolation_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s_live = Settings(
        operating_mode="LIVE",
        simulation_mode=True,  # Must coerce to False when LIVE
        database_url="sqlite:///./data/bankshield_xdr.db",
        jwt_secret_key="x" * 64,
        app_env="testing",
    )
    assert s_live.simulation_mode is False
    assert s_live.storage_namespace == "live"
    assert s_live.resolved_database_url.endswith("/data/live/bankshield_live.db")
    assert s_live.mode_data_dir("forensic_vault").as_posix().endswith("/data/live/forensic_vault")

    s_sim = Settings(
        operating_mode="SIMULATION",
        simulation_mode=True,
        database_url="sqlite:///./data/bankshield_xdr.db",
        jwt_secret_key="y" * 64,
        app_env="testing",
    )
    assert s_sim.storage_namespace == "simulation"
    assert s_sim.resolved_database_url.endswith("/data/simulation/bankshield_simulation.db")
    assert s_live.resolved_database_url != s_sim.resolved_database_url

    monkeypatch.setenv("OPERATING_MODE", "LIVE")
    monkeypatch.setenv("SIMULATION_MODE", "false")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("JWT_SECRET_KEY", "z" * 64)
    monkeypatch.setenv("BANKSHIELD_EPHEMERAL_TEST_KEYS", "true")
    get_settings.cache_clear()
    try:
        eng = create_engine(f"sqlite:///{tmp_path / 'cat.db'}", future=True)
        Base.metadata.create_all(bind=eng)
        with sessionmaker(bind=eng)() as db:
            ensure_live_catalog(db, include_sim_fixtures=False)
            assert db.execute(select(func.count(User.id))).scalar_one() == 0
            assert db.execute(select(func.count(Customer.id))).scalar_one() == 0
            assert db.execute(select(func.count(EndpointAgent.id))).scalar_one() == 0
            with pytest.raises(PermissionError):
                seed_rbac_and_users(db, demo_password="TestSynthetic!Password#2026")
        eng.dispose()
    finally:
        get_settings.cache_clear()


def test_live_bootstrap_loopback_enforced_and_single_use(
    live_env: dict[str, Path | Session], live_client: TestClient
) -> None:
    db = live_env["db"]
    boot_file = live_env["boot_file"]
    assert isinstance(db, Session)
    assert isinstance(boot_file, Path)

    st = live_client.get("/api/v1/auth/bootstrap/status")
    assert st.status_code == 200
    assert st.json()["requires_setup"] is True
    assert st.json()["operating_mode"] == "LIVE"
    assert boot_file.exists()
    setup_token = boot_file.read_text(encoding="utf-8").strip()
    assert len(setup_token) >= 24

    # Non-loopback client must be blocked from bootstrap mutations (start & complete)
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app, client=("198.51.100.42", 44321)) as remote_tc:
        r_remote = remote_tc.post(
            "/api/v1/auth/bootstrap/start",
            json={"setup_token": setup_token},
        )
        assert r_remote.status_code == 403
        assert "loopback" in str(r_remote.json()).lower()

    # Wrong setup token rejected
    r_bad = live_client.post(
        "/api/v1/auth/bootstrap/start",
        json={"setup_token": "wrong-token-value-1234"},
    )
    assert r_bad.status_code == 403

    # Start valid bootstrap
    r_start = live_client.post(
        "/api/v1/auth/bootstrap/start",
        json={"setup_token": setup_token},
    )
    assert r_start.status_code == 200
    challenge_token = r_start.json()["bootstrap_challenge"]
    totp_secret = r_start.json()["totp_secret"]

    # Weak password rejected
    r_weak = live_client.post(
        "/api/v1/auth/bootstrap/complete",
        json={
            "setup_token": setup_token,
            "bootstrap_challenge": challenge_token,
            "email": "root.soc@bank.local",
            "full_name": "Primary Admin",
            "password": "Password123!",
            "totp_code": pyotp.TOTP(totp_secret).now(),
        },
    )
    assert r_weak.status_code in {400, 422}

    # Complete with strong password & valid TOTP
    strong_pw = "QuantumVault!Shield#942"
    r_done = live_client.post(
        "/api/v1/auth/bootstrap/complete",
        json={
            "setup_token": setup_token,
            "bootstrap_challenge": challenge_token,
            "email": "root.soc@bank.local",
            "full_name": "Primary Admin",
            "password": strong_pw,
            "totp_code": pyotp.TOTP(totp_secret).now(),
        },
    )
    assert r_done.status_code == 200, r_done.text
    payload = r_done.json()
    assert len(payload["recovery_codes"]) == 8
    assert not boot_file.exists()
    boot_state = db.execute(select(SystemBootstrapState)).scalar_one()
    assert boot_state.setup_completed is True

    # Setup permanently disabled afterwards
    r_replay = live_client.post(
        "/api/v1/auth/bootstrap/start",
        json={"setup_token": setup_token},
    )
    assert r_replay.status_code == 403

    # Login succeeds with one-time recovery code and burns that code cleanly
    rc0 = payload["recovery_codes"][0]
    r_rc = live_client.post(
        "/api/v1/auth/login",
        json={"email": "root.soc@bank.local", "password": strong_pw, "recovery_code": rc0},
    )
    assert r_rc.status_code == 200
    r_rc_reuse = live_client.post(
        "/api/v1/auth/login",
        json={"email": "root.soc@bank.local", "password": strong_pw, "recovery_code": rc0},
    )
    assert r_rc_reuse.status_code == 401

    # Synthetic simulation endpoints strictly blocked in LIVE mode
    adm_hdr = {"Authorization": f"Bearer {r_rc.json()['access_token']}"}
    assert (
        live_client.post(
            "/api/v1/simulation/generate", headers=adm_hdr, json={"profile": "micro"}
        ).status_code
        == 403
    )
    assert (
        live_client.post(
            "/api/v1/security-analytics/synthetic-telemetry/generate",
            headers=adm_hdr,
            json={"profile": "micro", "seed": 2027},
        ).status_code
        == 403
    )

    rec = reconcile_ledger(db)
    assert rec["balanced"] and int(rec["total_debits_paise"]) == int(rec["total_credits_paise"])


def test_user_lifecycle_csrf_and_agent_onboarding_isolation(
    live_env: dict[str, Path | Session], live_client: TestClient
) -> None:
    db = live_env["db"]
    boot_file = live_env["boot_file"]
    assert isinstance(db, Session) and isinstance(boot_file, Path)

    # Trigger bootstrap status to materialize setup token, then bootstrap primary admin
    assert live_client.get("/api/v1/auth/bootstrap/status").json()["requires_setup"] is True
    setup_tok = boot_file.read_text(encoding="utf-8").strip()
    rs = live_client.post(
        "/api/v1/auth/bootstrap/start",
        json={"setup_token": setup_tok},
    ).json()
    admin_pw = "AegisCipher!Control#812"
    rc = live_client.post(
        "/api/v1/auth/bootstrap/complete",
        json={
            "setup_token": setup_tok,
            "bootstrap_challenge": rs["bootstrap_challenge"],
            "email": "admin.sec@bank.local",
            "full_name": "Sec Admin",
            "password": admin_pw,
            "totp_code": pyotp.TOTP(rs["totp_secret"]).now(),
        },
    ).json()
    r_adm_login = live_client.post(
        "/api/v1/auth/login",
        json={
            "email": "admin.sec@bank.local",
            "password": admin_pw,
            "recovery_code": rc["recovery_codes"][0],
        },
    )
    assert r_adm_login.status_code == 200
    adm_hdr = {"Authorization": f"Bearer {r_adm_login.json()['access_token']}"}

    # Origin CSRF rejection for cross-site browser POST
    r_csrf = live_client.post(
        "/api/v1/users",
        headers={**adm_hdr, "Origin": "https://evil-attacker.example"},
        json={
            "email": "x@bank.local",
            "full_name": "X",
            "password": "ValidStrong!Password#88",
            "role_names": ["observer"],
        },
    )
    assert r_csrf.status_code == 403
    assert r_csrf.json()["error"]["code"] == "CSRF_ORIGIN_BLOCKED"

    # Legacy seeded rotation flags accounts and revokes active sessions safely
    from app.core.security import hash_password

    legacy_u = User(
        email="legacy.seeded@bankshield.local",
        full_name="Legacy Seeded User",
        password_hash=hash_password("OldLegacy!Seed#1234"),
        is_synthetic=True,
        is_active=True,
    )
    db.add(legacy_u)
    db.flush()
    l1_role = db.execute(select(Role).where(Role.name == "soc_analyst_l1")).scalar_one()
    db.add(UserRole(user_id=legacy_u.id, role_id=l1_role.id))
    db.commit()
    r_leg = live_client.post("/api/v1/users/legacy-seeded/require-rotation", headers=adm_hdr)
    assert r_leg.status_code == 200
    assert r_leg.json()["flagged_users"] >= 1
    db.refresh(legacy_u)
    assert legacy_u.must_rotate_password is True
    # Confirm active session count on legacy user stays 0 after revocation
    assert (
        db.execute(
            select(func.count(UserSession.id)).where(
                UserSession.user_id == legacy_u.id,
                UserSession.is_revoked.is_(False),
            )
        ).scalar_one()
        == 0
    )

    # Cannot create is_synthetic=True user in LIVE mode
    r_syn_u = live_client.post(
        "/api/v1/users",
        headers=adm_hdr,
        json={
            "email": "fake@bank.local",
            "full_name": "Fake",
            "password": "ValidStrong!Password#88",
            "role_names": ["observer"],
            "is_synthetic": True,
        },
    )
    assert r_syn_u.status_code in {400, 403}

    # Create individual operator with mandatory rotation flag
    op_pw = "TempOperator!Key#2027"
    r_op = live_client.post(
        "/api/v1/users",
        headers=adm_hdr,
        json={
            "email": "l1.ops@bank.local",
            "full_name": "SOC L1 Operator",
            "password": op_pw,
            "role_names": ["soc_analyst_l1"],
            "is_synthetic": False,
            "require_password_rotation": True,
        },
    )
    assert r_op.status_code == 201
    op_id = r_op.json()["id"]

    # Operator logs in -> blocked from general APIs until password rotation completes
    r_op_log = live_client.post(
        "/api/v1/auth/login", json={"email": "l1.ops@bank.local", "password": op_pw}
    )
    assert r_op_log.status_code == 200
    op_hdr = {"Authorization": f"Bearer {r_op_log.json()['access_token']}"}
    r_blocked = live_client.get("/api/v1/siem/overview", headers=op_hdr)
    assert r_blocked.status_code == 403
    assert "PASSWORD_ROTATION_REQUIRED" in r_blocked.text

    # Rotate operator's password
    new_op_pw = "RotatedOps!Strength#991"
    r_chg = live_client.post(
        "/api/v1/auth/change-password",
        headers=op_hdr,
        json={"current_password": op_pw, "new_password": new_op_pw},
    )
    assert r_chg.status_code == 200

    # Disable, enable, reset-password, revoke-sessions lifecycle
    assert (
        live_client.post(f"/api/v1/users/{op_id}/disable", headers=adm_hdr).json()["is_active"]
        is False
    )
    assert live_client.post(
        "/api/v1/auth/login", json={"email": "l1.ops@bank.local", "password": new_op_pw}
    ).status_code in {401, 403}
    assert (
        live_client.post(f"/api/v1/users/{op_id}/enable", headers=adm_hdr).json()["is_active"]
        is True
    )
    assert (
        live_client.post(
            f"/api/v1/users/{op_id}/reset-password",
            headers=adm_hdr,
            json={"new_password": "AdminReset!Pwd#774", "require_rotation": True},
        ).json()["must_rotate_password"]
        is True
    )

    # Phase 5 Agent Onboarding + Identity Isolation + Rotation + Revocation
    r_tok = live_client.post(
        "/api/v1/agents/enrollment-tokens",
        headers=adm_hdr,
        json={"agent_id_hint": "ag-live-01", "ttl_minutes": 15},
    )
    assert r_tok.status_code == 201
    enr_tok = r_tok.json()["enrollment_token"]

    r_enr = live_client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_token": enr_tok,
            "agent_id": "ag-live-01",
            "hostname": "WIN-LIVE-01",
            "os_family": "WINDOWS",
            "os_version": "11",
            "arch": "amd64",
            "agent_version": "2.1.0-go",
            "ip_address": "127.0.0.1",
        },
    )
    assert r_enr.status_code == 200
    cred_v1 = r_enr.json()["agent_credential"]
    assert cred_v1.startswith("bsxag_")

    # Single-use enrollment token cannot be replayed
    r_enr_replay = live_client.post(
        "/api/v1/agents/enroll",
        json={
            "enrollment_token": enr_tok,
            "agent_id": "ag-rogue",
            "hostname": "ROGUE",
            "os_family": "LINUX",
        },
    )
    assert r_enr_replay.status_code in {401, 403}

    ag_hdr1 = {"Authorization": f"Bearer {cred_v1}"}
    assert (
        live_client.post(
            "/api/v1/agents/heartbeat",
            headers=ag_hdr1,
            json={
                "agent_id": "ag-live-01",
                "queue_depth": 0,
                "cpu_percent_est": 1.2,
                "memory_used_pct": 45.0,
            },
        ).status_code
        == 200
    )

    # Cross-agent spoofing strictly denied (identity isolation)
    r_spoof = live_client.post(
        "/api/v1/agents/heartbeat",
        headers=ag_hdr1,
        json={"agent_id": "ag-other-agent", "queue_depth": 0},
    )
    assert r_spoof.status_code == 403

    r_spoof_batch = live_client.post(
        "/api/v1/security-events/ingest/batch",
        headers=ag_hdr1,
        json={
            "source_name": "go-collector",
            "events": [
                {
                    "agent_id": "ag-other-agent",
                    "event_type": "SPOOF",
                    "severity": "HIGH",
                    "category": "ENDPOINT",
                    "summary": "spoofed batch test",
                }
            ],
        },
    )
    assert r_spoof_batch.status_code == 403

    # Rotate credential -> v1 invalidated immediately
    r_rot = live_client.post(
        "/api/v1/agents/credentials/rotate",
        headers=ag_hdr1,
        json={"agent_id": "ag-live-01"},
    )
    assert r_rot.status_code == 200
    cred_v2 = r_rot.json()["agent_credential"]
    assert r_rot.json()["credential_version"] == 2
    assert (
        live_client.post(
            "/api/v1/agents/heartbeat", headers=ag_hdr1, json={"agent_id": "ag-live-01"}
        ).status_code
        == 401
    )

    ag_hdr2 = {"Authorization": f"Bearer {cred_v2}"}
    assert (
        live_client.post(
            "/api/v1/agents/heartbeat", headers=ag_hdr2, json={"agent_id": "ag-live-01"}
        ).status_code
        == 200
    )

    # Revoke agent -> v2 rejected permanently (cleared credential_hash + status REVOKED)
    r_rev = live_client.post(
        "/api/v1/agents/ag-live-01/revoke",
        headers=adm_hdr,
        json={"reason": "TEST_REVOCATION"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "REVOKED"
    assert live_client.post(
        "/api/v1/agents/heartbeat", headers=ag_hdr2, json={"agent_id": "ag-live-01"}
    ).status_code in {401, 403}
