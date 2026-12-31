"""Phase 10 Security: Ed25519 Checkpoints, OIDC JWKS, Zero Trust, TOTP & 12-Role RBAC."""

import base64
import hashlib
import importlib.util
import json
import sys
from datetime import timedelta
from pathlib import Path

import jwt
import pyotp
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.enterprise.zero_trust_crypto_privacy as zt_mod
from app.core.security import generate_totp_secret, utc_now
from app.enterprise.zero_trust_crypto_privacy import (
    verify_audit_checkpoint,
    verify_checkpoint_bundle_offline,
)
from app.models.enterprise_grc import AuditCheckpoint, EvidenceAnchorRecord, TotpUsedStep
from app.models.governance import AuditLog
from app.models.iam import User, UserSession
from app.models.security_analytics import SecurityEntityProfile
from tests.conftest import TEST_DEMO_PASSWORD


def _login_headers(client: TestClient, email: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": TEST_DEMO_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_ed25519_checkpoints_key_rotation_offline_cli_and_anchor_tamper(
    client: TestClient, db_session: Session, monkeypatch, tmp_path: Path
) -> None:
    anchor_dir = tmp_path / "anchors"
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", anchor_dir)
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    mgr_h = _login_headers(client, "soc.manager@bankshield.local")

    # 1. Create Ed25519 signed Merkle checkpoint
    c1 = client.post("/api/v1/audit/checkpoints", headers=admin_h)
    assert c1.status_code == 200
    assert c1.json()["signature_algorithm"] == "Ed25519"
    chk1_id = c1.json()["id"]
    key1_id = c1.json()["signing_key_id"]

    ver1 = client.get(f"/api/v1/audit/checkpoints/{chk1_id}/verify", headers=l3_h)
    assert ver1.status_code == 200
    vj = ver1.json()
    assert vj["signature_algorithm"] == "Ed25519"
    assert vj["asymmetric_verified"] is True
    assert vj["legacy_symmetric_verified"] is False
    assert vj["anchor_present"] is True
    assert vj["anchor_receipt_valid"] is True
    assert vj["external_worm_status"] == "NOT_LIVE_VERIFIED"
    assert vj["is_true_worm"] is False

    # 2. Export bundle & verify offline + via standalone CLI verifier script
    bnd = client.get(f"/api/v1/audit/checkpoints/{chk1_id}/export-bundle", headers=l3_h)
    assert bnd.status_code == 200
    bundle = bnd.json()
    assert verify_checkpoint_bundle_offline(bundle)["valid"] is True

    bundle_file = tmp_path / "bundle.json"
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
    cli_path = Path(__file__).resolve().parents[2] / "scripts" / "verify_checkpoint.py"
    spec = importlib.util.spec_from_file_location("verify_checkpoint", str(cli_path))
    assert spec is not None and spec.loader is not None
    vc_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vc_mod)
    monkeypatch.setattr(sys, "argv", ["verify_checkpoint.py", str(bundle_file)])
    assert vc_mod.main() == 0

    # Wrong public key must fail verification
    other_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_pem = (
        other_priv.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    assert (
        verify_checkpoint_bundle_offline(bundle, expected_public_key_pem=wrong_pem)["valid"]
        is False
    )

    # 3. Rotate Ed25519 key -> V1 checkpoint remains verifiable, new checkpoint uses V2 key
    rot = client.post(
        "/api/v1/audit/checkpoints/rotate-signing-key",
        headers=admin_h,
        json={"purpose": "AUDIT_ED25519"},
    )
    assert rot.status_code == 200
    assert rot.json()["version"] == 2
    assert rot.json()["new_key_id"] != key1_id

    pub_list = client.get("/api/v1/audit/checkpoints/public-keys", headers=l3_h)
    assert pub_list.status_code == 200
    assert len(pub_list.json()["keys"]) == 2

    c2 = client.post("/api/v1/audit/checkpoints", headers=mgr_h)
    assert c2.status_code == 200
    assert c2.json()["signing_key_id"] == rot.json()["new_key_id"]
    assert (
        client.get(f"/api/v1/audit/checkpoints/{chk1_id}/verify", headers=l3_h).json()[
            "asymmetric_verified"
        ]
        is True
    )

    # 4. Anchor tamper / missing anchor file detection
    anchor_file = anchor_dir / f"{c1.json()['checkpoint_code']}.anchor.json"
    anchor_file.write_text('{"tampered":true}', encoding="utf-8")
    v_tamp = verify_audit_checkpoint(db_session, checkpoint_id=chk1_id)
    assert v_tamp["anchor_present"] is True
    assert v_tamp["anchor_receipt_valid"] is False

    anchor_file.unlink()
    v_miss = verify_audit_checkpoint(db_session, checkpoint_id=chk1_id)
    assert v_miss["anchor_present"] is False

    # 5. Historical HMAC checkpoint preserved honestly as legacy symmetric
    from app.core.kms import unwrap_dek_material

    hmac_key = zt_mod._get_active_key(db_session, "AUDIT_SIGNING")
    legacy_manifest = '{"checkpoint_code":"CHK-LEGACY01"}'
    import hashlib as _hl
    import hmac as _hm

    hmac_raw = unwrap_dek_material(
        db_session,
        wrapped_key_b64=hmac_key.wrapped_key_b64,
        key_id=hmac_key.key_id,
        purpose="AUDIT_SIGNING",
        version=hmac_key.version,
        audit_access=False,
    )
    legacy_sig = _hm.new(hmac_raw, legacy_manifest.encode("utf-8"), _hl.sha256).hexdigest()
    leg = AuditCheckpoint(
        checkpoint_code="CHK-LEGACY01",
        audit_count=1,
        evidence_count=0,
        merkle_root_sha256="a" * 64,
        signature_hmac_sha256=legacy_sig,
        signature_algorithm="HMAC-SHA256",
        signing_key_id=hmac_key.key_id,
        manifest_json=legacy_manifest,
    )
    db_session.add(leg)
    db_session.flush()
    db_session.add(
        EvidenceAnchorRecord(
            checkpoint_id=leg.id,
            anchor_mode="LOCAL_SIGNED_CHECKPOINT",
            anchor_location="data/audit_anchors/CHK-LEGACY01.anchor.json",
            receipt_sha256="b" * 64,
            is_true_worm=False,
        )
    )
    db_session.commit()
    v_leg = verify_audit_checkpoint(db_session, checkpoint_id=leg.id)
    assert v_leg["signature_algorithm"] == "HMAC-SHA256"
    assert v_leg["asymmetric_verified"] is False
    assert v_leg["legacy_symmetric_verified"] is True


def test_oidc_jwks_cryptographic_verification_pkce_and_downgrade_rejection(
    client: TestClient,
) -> None:
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk_dict["kid"] = "keycloak-sim-k1"
    jwk_dict["use"] = "sig"
    jwks_data = {"keys": [jwk_dict]}

    now_ts = int(utc_now().timestamp())
    verifier = "sample-high-entropy-pkce-verifier-string-123456"
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )

    valid_tok = jwt.encode(
        {
            "sub": "kc-user-01",
            "iss": "https://sso.bankshield.local/realms/bankshield",
            "aud": "bankshield-api",
            "nonce": "nonce-xyz",
            "iat": now_ts - 10,
            "nbf": now_ts - 10,
            "exp": now_ts + 300,
        },
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "keycloak-sim-k1"},
    )
    ok = client.post(
        "/api/v1/zero-trust/oidc-verify-jwks",
        headers=l3_h,
        json={
            "id_token": valid_tok,
            "expected_issuer": "https://sso.bankshield.local/realms/bankshield",
            "expected_audience": "bankshield-api",
            "expected_nonce": "nonce-xyz",
            "jwks_data": jwks_data,
            "pkce_verifier": verifier,
            "pkce_challenge": challenge,
            "expected_state": "st-99",
            "received_state": "st-99",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["valid"] is True
    assert ok.json()["pkce_verified"] is True
    assert ok.json()["live_keycloak_verified"] is False

    # Reject alg=none or HS256 downgrade
    none_tok = jwt.encode(
        {"sub": "attacker", "iss": "x", "aud": "y", "iat": now_ts, "exp": now_ts + 100},
        key=None,
        algorithm="none",
    )
    bad_alg = client.post(
        "/api/v1/zero-trust/oidc-verify-jwks",
        headers=l3_h,
        json={
            "id_token": none_tok,
            "expected_issuer": "https://evil.local",
            "expected_audience": "aud-y",
            "jwks_data": jwks_data,
        },
    )
    assert bad_alg.status_code == 401

    # Reject wrong PKCE verifier
    bad_pkce = client.post(
        "/api/v1/zero-trust/oidc-verify-jwks",
        headers=l3_h,
        json={
            "id_token": valid_tok,
            "expected_issuer": "https://sso.bankshield.local/realms/bankshield",
            "expected_audience": "bankshield-api",
            "jwks_data": jwks_data,
            "pkce_verifier": "wrong-verifier",
            "pkce_challenge": challenge,
        },
    )
    assert bad_pkce.status_code == 401


def test_runtime_zero_trust_enforcement_and_atomic_totp_zero_otp_leakage(
    client: TestClient, db_session: Session
) -> None:
    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    adm_u = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()

    # 1. Atomic TOTP time-step replay check without storing any OTP code/hash in AuditLog
    from app.core.mfa_crypto import encrypt_mfa_secret

    secret = generate_totp_secret()
    adm_u.mfa_secret = encrypt_mfa_secret(db_session, user_id=adm_u.id, plaintext_secret=secret)
    adm_u.mfa_enabled = True
    db_session.commit()

    code = pyotp.TOTP(secret).now()
    r1 = client.post(
        "/api/v1/crypto/keys/rotate",
        headers=admin_h,
        json={"purpose": "VAULT_AES_GCM", "mfa_code": code},
    )
    assert r1.status_code == 200

    # Immediate replay within same 30s time step MUST be blocked!
    r2 = client.post(
        "/api/v1/crypto/keys/rotate",
        headers=admin_h,
        json={"purpose": "VAULT_AES_GCM", "mfa_code": code},
    )
    assert r2.status_code == 403
    assert db_session.execute(select(TotpUsedStep)).scalars().all()
    logs = db_session.execute(select(AuditLog)).scalars().all()
    for log in logs:
        assert code not in log.details_json
        assert "totp_digest" not in log.details_json

    # 2. High entity risk blocks non-MFA session on mutating endpoints
    prof = SecurityEntityProfile(
        entity_type="EMPLOYEE",
        external_id="soc.l3@bankshield.local",
        display_label="High Risk L3 Test",
        latest_risk_score=91.5,
        latest_risk_tier="CRITICAL",
        risk_confidence=0.95,
    )
    db_session.add(prof)
    db_session.commit()
    l3_h = _login_headers(client, "soc.l3@bankshield.local")
    zt_block = client.post(
        "/api/v1/compliance/evidence/collect",
        headers=l3_h,
    )
    assert zt_block.status_code == 403

    # 3. Expired >8h Zero Trust session lifetime is rejected
    sess = (
        db_session.execute(select(UserSession).where(UserSession.user_id == adm_u.id))
        .scalars()
        .first()
    )
    assert sess is not None
    sess.created_at = utc_now() - timedelta(hours=9)
    db_session.commit()
    expired_resp = client.get("/api/v1/compliance/overview", headers=admin_h)
    assert expired_resp.status_code == 401


def test_12_role_permission_matrix_and_enterprise_registry_endpoints(
    client: TestClient, db_session: Session
) -> None:
    from app.core.security import hash_password
    from app.models.iam import Role, UserRole

    # Create temporary users for the 4 non-seeded RBAC roles to cover all 12 roles
    extra_roles = ["soc_analyst_l1", "soc_analyst_l2", "compliance_officer", "read_only_observer"]
    for rname in extra_roles:
        u = User(
            email=f"{rname}@bankshield.local",
            full_name=f"Synthetic {rname}",
            password_hash=hash_password(TEST_DEMO_PASSWORD),
            is_active=True,
            is_locked=False,
            is_synthetic=True,
        )
        db_session.add(u)
        db_session.flush()
        role_obj = db_session.execute(select(Role).where(Role.name == rname)).scalar_one()
        db_session.add(UserRole(user_id=u.id, role_id=role_obj.id))
    db_session.commit()

    role_emails = [
        ("soc.admin@bankshield.local", True),
        ("soc.manager@bankshield.local", False),
        ("soc.l3@bankshield.local", True),
        ("compliance_officer@bankshield.local", True),
        ("soc_analyst_l1@bankshield.local", False),
        ("soc_analyst_l2@bankshield.local", False),
        ("fraud.analyst@bankshield.local", False),
        ("maker@bankshield.local", False),
        ("checker@bankshield.local", False),
        ("auditor@bankshield.local", False),
        ("read_only_observer@bankshield.local", False),
        ("customer.demo@bankshield.local", False),
    ]
    for email, can_collect_compliance in role_emails:
        h = _login_headers(client, email)
        resp = client.post("/api/v1/compliance/evidence/collect", headers=h)
        if can_collect_compliance:
            assert resp.status_code == 200, f"{email} failed: {resp.text}"
        else:
            assert resp.status_code == 403, f"{email} unexpectedly allowed"

    admin_h = _login_headers(client, "soc.admin@bankshield.local")
    reg = client.get("/api/v1/integrations/registry", headers=admin_h)
    assert reg.status_code == 200
    assert reg.json()["total"] == 18

    fnd = client.get("/api/v1/security/findings-register", headers=admin_h)
    assert fnd.status_code == 200
    assert fnd.json()["open_release_blockers"] == 0

    cc = client.get("/api/v1/command-center/enterprise-summary", headers=admin_h)
    assert cc.status_code == 200
    assert cc.json()["ledger_parity_delta_paise"] == 0
    assert cc.json()["compliance_controls_total"] == 110
