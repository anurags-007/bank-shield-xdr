"""Phase 1 tests: Auth, MFA, Refresh Token Rotation, RBAC, SoD, and Audit Hash Chain."""

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import verify_audit_chain
from app.models.governance import AuditLog
from tests.conftest import TEST_DEMO_PASSWORD


def _login(
    client: TestClient, email: str, password: str = TEST_DEMO_PASSWORD, totp: str | None = None
):
    payload: dict[str, str] = {"email": email, "password": password}
    if totp is not None:
        payload["totp_code"] = totp
    return client.post("/api/v1/auth/login", json=payload)


def test_liveness_and_security_headers(client: TestClient) -> None:
    resp = client.get("/api/v1/system/health", headers={"X-Correlation-ID": "trace-phase1-001"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["simulation_mode"] is True
    assert resp.headers["X-Correlation-ID"] == "trace-phase1-001"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_login_me_and_logout_revokes_session(client: TestClient) -> None:
    login_resp = _login(client, "soc.admin@bankshield.local")
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert "super_admin" in me_resp.json()["roles"]

    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Access token tied to revoked session must immediately fail
    me_after = client.get("/api/v1/auth/me", headers=headers)
    assert me_after.status_code == 401


def test_brute_force_lockout(client: TestClient) -> None:
    for _ in range(3):
        r = _login(client, "maker@bankshield.local", password="WrongPassword!123")
        assert r.status_code == 401

    locked_resp = _login(client, "maker@bankshield.local", password=TEST_DEMO_PASSWORD)
    assert locked_resp.status_code == 423


def test_totp_mfa_enrollment_and_login_challenge(client: TestClient) -> None:
    r = _login(client, "soc.l3@bankshield.local")
    assert r.status_code == 200
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

    setup_resp = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]

    code = pyotp.TOTP(secret).now()
    verify_resp = client.post("/api/v1/auth/mfa/verify", json={"totp_code": code}, headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["mfa_enabled"] is True

    # Login without TOTP must fail with MFA_REQUIRED
    no_mfa_resp = _login(client, "soc.l3@bankshield.local")
    assert no_mfa_resp.status_code == 401
    assert no_mfa_resp.json()["error"]["message"] == "MFA_REQUIRED"

    # Login with valid TOTP succeeds
    ok_resp = _login(client, "soc.l3@bankshield.local", totp=pyotp.TOTP(secret).now())
    assert ok_resp.status_code == 200
    assert ok_resp.json()["mfa_verified"] is True


def test_refresh_token_rotation_and_reuse_detection(client: TestClient) -> None:
    login_resp = _login(client, "fraud.analyst@bankshield.local")
    assert login_resp.status_code == 200
    first_refresh = login_resp.json()["refresh_token"]

    rot_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert rot_resp.status_code == 200
    second_access = rot_resp.json()["access_token"]

    # Reusing already-rotated refresh token must trigger family revocation
    reuse_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert reuse_resp.status_code == 401
    assert "reuse detected" in reuse_resp.json()["error"]["message"].lower()

    # The newer rotated session in the same family must now also be revoked
    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {second_access}"})
    assert me_resp.status_code == 401


def test_rbac_separation_of_duties_and_mass_assignment_protection(client: TestClient) -> None:
    admin_tok = _login(client, "soc.admin@bankshield.local").json()["access_token"]
    auditor_tok = _login(client, "auditor@bankshield.local").json()["access_token"]
    checker_tok = _login(client, "checker@bankshield.local").json()["access_token"]

    # Banking checker cannot read users or audit logs
    assert (
        client.get("/api/v1/users", headers={"Authorization": f"Bearer {checker_tok}"}).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/system/audit-logs", headers={"Authorization": f"Bearer {checker_tok}"}
        ).status_code
        == 403
    )

    # Auditor can read & verify audit logs, but cannot create users
    assert (
        client.get(
            "/api/v1/system/audit-logs", headers={"Authorization": f"Bearer {auditor_tok}"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/users",
            json={
                "email": "blocked@bankshield.local",
                "full_name": "Blocked",
                "password": "LongEnoughPassword!23",
                "role_names": ["read_only_observer"],
            },
            headers={"Authorization": f"Bearer {auditor_tok}"},
        ).status_code
        == 403
    )

    # Admin cannot assign both banking_maker and banking_checker to same user
    sod_resp = client.post(
        "/api/v1/users",
        json={
            "email": "sod.conflict@bankshield.local",
            "full_name": "SoD Conflict",
            "password": "LongEnoughPassword!23",
            "role_names": ["banking_maker", "banking_checker"],
        },
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert sod_resp.status_code == 400

    # Extra unknown field (mass-assignment attempt) is rejected by StrictSchema
    extra_resp = client.post(
        "/api/v1/users",
        json={
            "email": "valid.new@bankshield.local",
            "full_name": "Valid User",
            "password": "LongEnoughPassword!23",
            "role_names": ["read_only_observer"],
            "is_superuser": True,
        },
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert extra_resp.status_code == 422


def test_audit_hash_chain_verification_and_tamper_detection(
    client: TestClient, db_session: Session
) -> None:
    auditor_tok = _login(client, "auditor@bankshield.local").json()["access_token"]
    verify_resp = client.post(
        "/api/v1/system/audit-logs/verify",
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["total_checked"] >= 2

    # Simulate direct DB tampering on sequence 1
    first_log = db_session.execute(select(AuditLog).where(AuditLog.sequence_no == 1)).scalar_one()
    first_log.outcome = "TAMPERED"
    db_session.commit()

    check = verify_audit_chain(db_session)
    assert check["valid"] is False
    assert check["broken_at_sequence"] == 1
