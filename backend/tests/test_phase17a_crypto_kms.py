"""Phase 17A Security Test Suite: KMS Envelope Encryption, Encrypted MFA, JWT & Rotation."""

from __future__ import annotations

import base64
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import httpx
import pyotp
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.core.database import Base, get_db
from app.core.kms import (
    KmsAccessDeniedError,
    KmsConfigurationError,
    LocalMasterKeyProvider,
    OpenBaoTransitProvider,
    ProviderOutageError,
    is_wrapped_dek,
    unwrap_dek_material,
    wrap_dek_material,
)
from app.core.mfa_crypto import (
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    is_encrypted_mfa_secret,
    migrate_legacy_unwrapped_deks,
    migrate_plaintext_mfa_secrets,
)
from app.core.seed import seed_rbac_and_users
from app.enterprise.observability_dr_devsecops import (
    create_encrypted_backup,
    verify_backup_integrity,
)
from app.enterprise.zero_trust_crypto_privacy import (
    decrypt_vault_evidence,
    encrypt_vault_evidence,
    ensure_default_keys_and_secrets,
    rotate_encryption_key,
)
from app.forensics import vault_engine as vault_mod
from app.main import create_app
from app.models.enterprise_grc import EncryptionKeyVersion
from app.models.governance import AuditLog
from app.models.iam import User
from app.models.soar_forensics import ForensicEvidence, Incident
from tests.conftest import TEST_DEMO_PASSWORD


def _login(client: TestClient, email: str, totp: str | None = None) -> tuple[int, dict]:
    body: dict = {"email": email, "password": TEST_DEMO_PASSWORD}
    if totp:
        body["totp_code"] = totp
    r = client.post("/api/v1/auth/login", json=body)
    return r.status_code, r.json()


def test_mfa_encrypted_at_rest_cross_user_and_tamper_rejected(
    client: TestClient, db_session: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    _, adm = _login(client, "soc.admin@bankshield.local")
    adm_h = {"Authorization": f"Bearer {adm['access_token']}"}

    # Enroll MFA for admin
    setup = client.post("/api/v1/auth/mfa/setup", headers=adm_h)
    assert setup.status_code == 200
    secret = setup.json()["secret"]

    adm_user = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()
    assert adm_user.mfa_secret is not None
    assert is_encrypted_mfa_secret(adm_user.mfa_secret)
    assert secret not in adm_user.mfa_secret  # never plaintext in DB

    code = pyotp.TOTP(secret).now()
    ver = client.post("/api/v1/auth/mfa/verify", headers=adm_h, json={"totp_code": code})
    assert ver.status_code == 200 and ver.json()["mfa_enabled"] is True

    # Cross-user ciphertext substitution must fail AAD check
    other_user = db_session.execute(
        select(User).where(User.email == "soc.manager@bankshield.local")
    ).scalar_one()
    with pytest.raises(KmsAccessDeniedError):
        decrypt_mfa_secret(db_session, user_id=other_user.id, stored_value=adm_user.mfa_secret)

    # Ciphertext tampering must fail AES-GCM tag verification
    parts = adm_user.mfa_secret.split(":")
    tampered_ct = base64.b64decode(parts[4])
    flipped = bytes([tampered_ct[0] ^ 0xFF]) + tampered_ct[1:]
    tampered_env = ":".join(
        [parts[0], parts[1], parts[2], parts[3], base64.b64encode(flipped).decode("ascii")]
    )
    with pytest.raises(KmsAccessDeniedError):
        decrypt_mfa_secret(db_session, user_id=adm_user.id, stored_value=tampered_env)

    # Plaintext fallback must be rejected
    with pytest.raises(KmsAccessDeniedError):
        decrypt_mfa_secret(db_session, user_id=adm_user.id, stored_value=secret)

    # Verify secret never leaked into logs or audit records
    assert secret not in caplog.text
    audits = db_session.execute(select(AuditLog)).scalars().all()
    for a in audits:
        assert secret not in (a.details_json or "")


def test_legacy_plaintext_mfa_and_unwrapped_dek_migration_idempotent(
    db_session: Session,
) -> None:
    # Simulate legacy unwrapped DEK and legacy plaintext MFA secret
    legacy_raw = os.urandom(32)
    legacy_key = EncryptionKeyVersion(
        key_id="KEY-LEGA-V1-000001",
        purpose="VAULT_AES_GCM",
        algorithm="AES-256-GCM",
        version=1,
        wrapped_key_b64=base64.b64encode(legacy_raw).decode("ascii"),
        status="ACTIVE",
    )
    db_session.add(legacy_key)

    user = db_session.execute(
        select(User).where(User.email == "soc.l3@bankshield.local")
    ).scalar_one()
    raw_totp = pyotp.random_base32()
    user.mfa_secret = raw_totp
    user.mfa_enabled = True
    db_session.commit()

    # Unwrapped DEK must be rejected before migration
    with pytest.raises(KmsAccessDeniedError):
        unwrap_dek_material(
            db_session,
            wrapped_key_b64=legacy_key.wrapped_key_b64,
            key_id=legacy_key.key_id,
            purpose=legacy_key.purpose,
            version=legacy_key.version,
        )

    # Run migration
    dek_res = migrate_legacy_unwrapped_deks(db_session)
    mfa_res = migrate_plaintext_mfa_secrets(db_session)
    db_session.commit()

    assert dek_res["deks_wrapped"] >= 1
    assert mfa_res["mfa_migrated"] == 1
    assert is_wrapped_dek(legacy_key.wrapped_key_b64)
    assert is_encrypted_mfa_secret(user.mfa_secret)
    assert decrypt_mfa_secret(db_session, user_id=user.id, stored_value=user.mfa_secret) == raw_totp

    # Idempotent re-run: no double encryption
    dek_res2 = migrate_legacy_unwrapped_deks(db_session)
    mfa_res2 = migrate_plaintext_mfa_secrets(db_session)
    assert dek_res2["deks_wrapped"] == 0
    assert mfa_res2["mfa_migrated"] == 0
    assert decrypt_mfa_secret(db_session, user_id=user.id, stored_value=user.mfa_secret) == raw_totp


def test_wrong_and_missing_master_key_and_purpose_separation(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    kek1 = base64.b64encode(os.urandom(32)).decode("ascii")
    kek2 = base64.b64encode(os.urandom(32)).decode("ascii")
    monkeypatch.setenv("BANKSHIELD_MASTER_KEK_B64", kek1)

    raw_dek = os.urandom(32)
    wrapped = wrap_dek_material(raw_dek, key_id="KEY-TEST-1", purpose="VAULT_AES_GCM", version=1)

    # Wrong purpose AAD must fail
    with pytest.raises(KmsAccessDeniedError):
        unwrap_dek_material(
            db_session,
            wrapped_key_b64=wrapped,
            key_id="KEY-TEST-1",
            purpose="MFA_SECRET_AES_GCM",
            version=1,
        )

    # Wrong master KEK must fail
    monkeypatch.setenv("BANKSHIELD_MASTER_KEK_B64", kek2)
    with pytest.raises(KmsAccessDeniedError):
        unwrap_dek_material(
            db_session,
            wrapped_key_b64=wrapped,
            key_id="KEY-TEST-1",
            purpose="VAULT_AES_GCM",
            version=1,
        )

    # Missing master KEK in production/profile-b must fail closed
    monkeypatch.delenv("BANKSHIELD_MASTER_KEK_B64", raising=False)
    with patch("app.core.kms.get_settings") as mock_settings:
        mock_settings.return_value = Settings(
            app_env="production",
            deployment_profile="profile-b-enterprise",
            jwt_secret_key="A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        )
        with pytest.raises(KmsConfigurationError):
            LocalMasterKeyProvider()._load_master_kek()


def test_concurrent_mfa_verification_and_replay_blocked(tmp_path: Path) -> None:
    from sqlalchemy import event

    eng = create_engine(
        f"sqlite:///{tmp_path / 'conc_mfa.db'}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _wal(dbapi_conn, _):
        c = dbapi_conn.cursor()
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=15000")
        c.close()

    Base.metadata.create_all(bind=eng)
    sm = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    with sm() as s:
        seed_rbac_and_users(s, demo_password=TEST_DEMO_PASSWORD)
        u = s.execute(select(User).where(User.email == "maker@bankshield.local")).scalar_one()
        raw_totp = pyotp.random_base32()
        u.mfa_secret = encrypt_mfa_secret(s, user_id=u.id, plaintext_secret=raw_totp)
        u.mfa_enabled = True
        s.commit()

    app = create_app()

    def _odb():
        s = sm()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _odb
    code = pyotp.TOTP(raw_totp).now()

    def _attempt(_i: int) -> bool:
        from app.core.security import verify_and_consume_totp_step

        with sm() as sess:
            row = sess.execute(
                select(User).where(User.email == "maker@bankshield.local")
            ).scalar_one()
            dec = decrypt_mfa_secret(sess, user_id=row.id, stored_value=row.mfa_secret)
            ok = verify_and_consume_totp_step(
                sess, user_id=row.id, secret=dec, code=code, purpose="AUTH_LOGIN"
            )
            sess.commit()
            return ok

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_attempt, range(4)))
    assert results.count(True) == 1, f"Expected exactly 1 success, got {results}"
    assert results.count(False) == 3, f"Expected 3 replays blocked, got {results}"


def test_key_rotation_interrupted_recovery_and_backup_restore(
    db_session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", tmp_path / "vault")
    import app.enterprise.observability_dr_devsecops as dr_mod
    import app.enterprise.zero_trust_crypto_privacy as zt_mod

    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", tmp_path / "anchors")
    monkeypatch.setattr(dr_mod, "BACKUP_ROOT", tmp_path / "backups")
    monkeypatch.setattr(dr_mod, "DR_ISOLATED_ROOT", tmp_path / "dr")

    ensure_default_keys_and_secrets(db_session)
    adm = db_session.execute(
        select(User).where(User.email == "soc.admin@bankshield.local")
    ).scalar_one()

    # Create incident + encrypted forensic evidence
    inc = Incident(
        incident_code="INC-17A-TEST",
        title="Phase 17A Test Incident",
        category="CYBER_FRAUD",
        severity="HIGH",
        status="OPEN",
        primary_entity_type="USER",
        primary_entity_id=adm.id,
        assigned_to_user_id=adm.id,
    )
    db_session.add(inc)
    db_session.flush()
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)
    raw_blob = b"synthetic-forensic-evidence-payload-17a"
    (vault_dir / "ev17a.bin").write_bytes(raw_blob)
    ev = ForensicEvidence(
        evidence_code="EV-17A-001",
        incident_id=inc.id,
        evidence_type="MEMORY_SNAPSHOT",
        original_source="lab-host-01",
        collection_method="SYNTHETIC_API",
        collector_identity=adm.email,
        file_name="ev17a.bin",
        file_size_bytes=len(raw_blob),
        storage_key="ev17a.bin",
        sha256_hash="0" * 64,
    )
    db_session.add(ev)
    db_session.flush()

    encrypt_vault_evidence(
        db_session, evidence_id=ev.id, actor_user_id=adm.id, actor_email=adm.email
    )
    db_session.commit()

    # Rotate VAULT_AES_GCM key & verify evidence still decrypts
    rot = rotate_encryption_key(
        db_session, purpose="VAULT_AES_GCM", actor_user_id=adm.id, actor_email=adm.email
    )
    db_session.commit()
    assert rot["objects_re_encrypted"] == 1
    assert decrypt_vault_evidence(db_session, evidence_id=ev.id) == raw_blob

    # Simulate interrupted rotation (crash before commit): old key & evidence must stay intact
    try:
        with patch.object(
            zt_mod, "atomic_write_restricted", side_effect=OSError("Simulated disk crash")
        ):
            rotate_encryption_key(
                db_session, purpose="VAULT_AES_GCM", actor_user_id=adm.id, actor_email=adm.email
            )
    except OSError:
        db_session.rollback()
    assert decrypt_vault_evidence(db_session, evidence_id=ev.id) == raw_blob

    # Backup encryption & integrity verification using wrapped BACKUP_AES_GCM DEK
    job, _art = create_encrypted_backup(
        db_session, actor_user_id=adm.id, actor_email=adm.email
    )
    db_session.commit()
    ver = verify_backup_integrity(db_session, backup_job_id=job.id)
    assert ver["passed"] is True

    # Verify key-access audit events exist without leaking secrets
    actions = {
        a.action
        for a in db_session.execute(
            select(AuditLog).where(AuditLog.resource_type == "encryption_key")
        ).scalars()
    }
    assert {"KEY_CREATED", "KEY_DECRYPT_ACCESS", "KEY_ROTATED"}.issubset(actions)


def test_jwt_validation_and_openbao_outage_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reject placeholder, short, low-entropy secrets and alg=none in persistent envs
    for bad in ("CHANGE_ME_PLEASE_12345678901234567890", "a" * 40, "short"):
        with pytest.raises(ValidationError):
            Settings(app_env="production", jwt_secret_key=bad)
        with pytest.raises(ValidationError):
            Settings(
                app_env="development",
                deployment_profile="profile-b-enterprise",
                jwt_secret_key=bad,
            )

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            jwt_secret_key="X9#kP2!mQ7$vL4@nR8&wZ1^tB5*yD3(jF6",
            jwt_algorithm="none",
        )

    # OpenBao provider rejects root token and fails closed on 503 outage
    monkeypatch.setenv("KMS_PROVIDER", "openbao")
    monkeypatch.setenv("OPENBAO_ADDR", "https://openbao.internal:8200")
    monkeypatch.setenv("OPENBAO_TOKEN", "hvs.root-forbidden")
    with pytest.raises(KmsConfigurationError):
        OpenBaoTransitProvider()

    monkeypatch.setenv("OPENBAO_TOKEN", "hvs.scoped-app-token")
    prov = OpenBaoTransitProvider()
    with patch("httpx.Client.request", side_effect=httpx.ConnectTimeout("Outage")):
        with pytest.raises(ProviderOutageError):
            prov.unwrap_key("vault:v1:abc", aad=b"test")


def test_dpapi_master_key_persistence_corruption_and_missing_key_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BANKSHIELD_MASTER_KEK_B64", raising=False)
    key_file = tmp_path / "dpapi_master.bin"
    db_file = tmp_path / "existing_enc.db"

    eng = create_engine(f"sqlite:///{db_file}", future=True)
    Base.metadata.create_all(bind=eng)
    sm = sessionmaker(bind=eng, autoflush=False, autocommit=False)

    with patch("app.core.kms.get_settings") as mock_settings:
        mock_settings.return_value = Settings(
            app_env="development",
            deployment_profile="profile-a-lightweight",
            database_url=f"sqlite:///{db_file}",
            master_key_file=str(key_file),
            jwt_secret_key="X9#kP2!mQ7$vL4@nR8&wZ1^tB5*yD3(jF6",
        )
        # First init creates DPAPI-protected file on Windows (outside SQLite)
        prov1 = LocalMasterKeyProvider()
        wrapped = prov1.wrap_key(os.urandom(32), aad=b"dek:v1|K1|VAULT_AES_GCM|1")
        assert key_file.exists()
        raw_file = key_file.read_bytes()
        if os.name == "nt":
            assert raw_file.startswith(b"DPAPI:")
        else:
            assert raw_file.startswith(b"RAW:")

        # Restart persistence: new provider instance unwraps with same DPAPI key
        prov2 = LocalMasterKeyProvider()
        assert len(prov2.unwrap_key(wrapped, aad=b"dek:v1|K1|VAULT_AES_GCM|1")) == 32

        # Corrupted key file must fail closed
        key_file.write_bytes(b"CORRUPTED_HEADER")
        with pytest.raises(KmsConfigurationError):
            LocalMasterKeyProvider()._load_master_kek()

        # Missing key file when DB already has wrapped DEKs must refuse auto-generation
        key_file.unlink()
        with sm() as s:
            s.add(
                EncryptionKeyVersion(
                    key_id="KEY-EXIST-1",
                    purpose="VAULT_AES_GCM",
                    algorithm="AES-256-GCM",
                    version=1,
                    wrapped_key_b64=wrapped,
                    status="ACTIVE",
                )
            )
            s.commit()
        with pytest.raises(KmsConfigurationError):
            LocalMasterKeyProvider()._load_master_kek()
    eng.dispose()


def test_jwt_rs256_hs256_separation_and_multi_worker_consistency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import jwt as pyjwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.core.config import get_settings
    from app.core.security import create_access_token, decode_access_token

    # RS256 without PEM keys must fail
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            jwt_algorithm="RS256",
            jwt_secret_key="X9#kP2!mQ7$vL4@nR8&wZ1^tB5*yD3(jF6",
        )

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setenv("JWT_PRIVATE_KEY_PEM", priv_pem)
    monkeypatch.setenv("JWT_PUBLIC_KEY_PEM", pub_pem)
    get_settings.cache_clear()
    try:
        tok = create_access_token(
            subject="u1",
            email="u1@bankshield.local",
            session_id="s1",
            roles=["auditor"],
            permissions=["audit:read"],
            mfa_verified=True,
        )
        claims = decode_access_token(tok)
        assert claims["sub"] == "u1"

        # Algorithm confusion: HS256 decoder with public key must fail
        with pytest.raises(pyjwt.InvalidTokenError):
            pyjwt.decode(tok, pub_pem, algorithms=["HS256"])
    finally:
        monkeypatch.delenv("JWT_ALGORITHM", raising=False)
        monkeypatch.delenv("JWT_PRIVATE_KEY_PEM", raising=False)
        monkeypatch.delenv("JWT_PUBLIC_KEY_PEM", raising=False)
        get_settings.cache_clear()


def test_alembic_0012_to_0013_populated_legacy_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from alembic import command
    from alembic.config import Config

    from app.core.kms import is_wrapped_dek
    from app.core.mfa_crypto import is_encrypted_mfa_secret
    from app.enterprise.zero_trust_crypto_privacy import verify_audit_checkpoint
    from app.ledger.service import reconcile_ledger

    db_file = tmp_path / "legacy_0012.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv(
        "BANKSHIELD_MASTER_KEK_B64", base64.b64encode(os.urandom(32)).decode("ascii")
    )
    from app.core.config import get_settings

    get_settings.cache_clear()

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    try:
        command.upgrade(cfg, "20261225_0012")
        eng = create_engine(db_url, future=True)
        sm = sessionmaker(bind=eng, autoflush=False, autocommit=False)
        with sm() as s:
            import uuid

            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from sqlalchemy import column, table

            from app.core.security import hash_password, utc_now
            from app.models.enterprise_grc import AuditCheckpoint

            now = utc_now()
            adm_id = str(uuid.uuid4())
            raw_totp = pyotp.random_base32()
            users_t = table(
                "users",
                column("id"),
                column("email"),
                column("full_name"),
                column("password_hash"),
                column("is_active"),
                column("is_locked"),
                column("failed_login_attempts"),
                column("mfa_secret"),
                column("mfa_enabled"),
                column("is_synthetic"),
                column("created_at"),
                column("updated_at"),
            )
            s.execute(
                users_t.insert().values(
                    id=adm_id,
                    email="soc.admin@bankshield.local",
                    full_name="Legacy 0012 Admin",
                    password_hash=hash_password(TEST_DEMO_PASSWORD),
                    is_active=True,
                    is_locked=False,
                    failed_login_attempts=0,
                    mfa_secret=raw_totp,
                    mfa_enabled=True,
                    is_synthetic=True,
                    created_at=now,
                    updated_at=now,
                )
            )

            # Seed legacy unwrapped v1.3.1 VAULT_AES_GCM + AUDIT_SIGNING + AUDIT_ED25519 keys
            legacy_raw = os.urandom(32)
            s.add(
                EncryptionKeyVersion(
                    key_id="VAULT-V1-LEGACY",
                    purpose="VAULT_AES_GCM",
                    algorithm="AES-256-GCM",
                    version=1,
                    status="ACTIVE",
                    wrapped_key_b64=base64.b64encode(legacy_raw).decode("ascii"),
                )
            )
            wrap_key = os.urandom(32)
            wrap_key_id = "AUDIT-SIGN-V1-LEGACY"
            s.add(
                EncryptionKeyVersion(
                    key_id=wrap_key_id,
                    purpose="AUDIT_SIGNING",
                    algorithm="HMAC-SHA256",
                    version=1,
                    status="ACTIVE",
                    wrapped_key_b64=base64.b64encode(wrap_key).decode("ascii"),
                )
            )
            priv = ed25519.Ed25519PrivateKey.generate()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = (
                priv.public_key()
                .public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                .decode("ascii")
            )
            ed_key_id = f"KEY-ED25-V1-{uuid.uuid4().hex[:6].upper()}"
            nonce = os.urandom(12)
            enc_priv = AESGCM(wrap_key).encrypt(nonce, priv_pem, ed_key_id.encode("utf-8"))
            envelope = json.dumps(
                {
                    "wrap_key_id": wrap_key_id,
                    "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                    "enc_priv_b64": base64.b64encode(enc_priv).decode("ascii"),
                    "pub_pem": pub_pem,
                }
            )
            s.add(
                EncryptionKeyVersion(
                    key_id=ed_key_id,
                    purpose="AUDIT_ED25519",
                    algorithm="Ed25519",
                    version=1,
                    wrapped_key_b64=base64.b64encode(envelope.encode("utf-8")).decode("ascii"),
                    status="ACTIVE",
                )
            )
            code = f"CHK-{uuid.uuid4().hex[:8].upper()}"
            manifest = {
                "checkpoint_code": code,
                "audit_count": 0,
                "evidence_count": 0,
                "merkle_root_sha256": "0" * 64,
                "signing_key_id": ed_key_id,
                "signature_algorithm": "Ed25519",
                "generated_at": now.isoformat(),
            }
            raw_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
            ed_sig_b64 = base64.b64encode(priv.sign(raw_manifest)).decode("ascii")
            chk = AuditCheckpoint(
                checkpoint_code=code,
                audit_count=0,
                evidence_count=0,
                merkle_root_sha256="0" * 64,
                signature_hmac_sha256="0" * 64,
                signature_algorithm="Ed25519",
                signature_b64=ed_sig_b64,
                public_key_pem=pub_pem,
                signed_at=now,
                signing_key_id=ed_key_id,
                manifest_json=raw_manifest.decode("utf-8"),
                created_by_user_id=adm_id,
            )
            s.add(chk)
            s.flush()
            chk_id = chk.id
            s.commit()

        # Upgrade 0012 -> 0013
        command.upgrade(cfg, "20261230_0013")
        # Idempotent re-run through v2.2 head (0019)
        command.upgrade(cfg, "head")

        with sm() as s:
            adm2 = s.execute(
                select(User).where(User.email == "soc.admin@bankshield.local")
            ).scalar_one()
            assert adm2.org_id == "default-org"
            assert adm2.mfa_enabled is True
            assert is_encrypted_mfa_secret(adm2.mfa_secret)
            assert decrypt_mfa_secret(s, user_id=adm2.id, stored_value=adm2.mfa_secret) == raw_totp

            deks = s.execute(
                select(EncryptionKeyVersion).where(
                    EncryptionKeyVersion.purpose != "AUDIT_ED25519"
                )
            ).scalars().all()
            assert all(is_wrapped_dek(d.wrapped_key_b64) for d in deks)

            # Historical Ed25519 key & checkpoint preserved
            ver_chk = verify_audit_checkpoint(s, checkpoint_id=chk_id)
            assert ver_chk["signature_valid"] is True
            assert ver_chk["signing_key_id"] == ed_key_id

            rec = reconcile_ledger(s)
            assert rec["balanced"] is True
            assert rec["total_debits_paise"] == rec["total_credits_paise"]

        # Downgrade back to plaintext must be forbidden
        with pytest.raises(RuntimeError):
            command.downgrade(cfg, "20261225_0012")
        eng.dispose()
    finally:
        monkeypatch.delenv("DATABASE_URL", raising=False)
        get_settings.cache_clear()


def test_multi_process_audit_chain_integrity(tmp_path: Path) -> None:
    import subprocess
    import sys

    from app.core.audit import verify_audit_chain

    db_file = tmp_path / "multiproc_audit.db"
    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        future=True,
    )
    Base.metadata.create_all(bind=eng)
    with eng.connect() as conn:
        conn.exec_driver_sql("PRAGMA journal_mode=WAL")
    eng.dispose()

    worker_code = (
        "import sys\n"
        "from sqlalchemy import create_engine, event\n"
        "from sqlalchemy.orm import sessionmaker\n"
        "from app.core.audit import record_audit_log\n"
        "eng = create_engine(f'sqlite:///{sys.argv[1]}', connect_args={'timeout': 30.0})\n"
        "@event.listens_for(eng, 'connect')\n"
        "def _p(c, _):\n"
        "    cur = c.cursor()\n"
        "    cur.execute('PRAGMA busy_timeout=15000')\n"
        "    cur.close()\n"
        "S = sessionmaker(bind=eng)\n"
        "wid = sys.argv[2]\n"
        "for i in range(8):\n"
        "    with S() as s:\n"
        "        record_audit_log(s, actor_user_id=None, actor_email=f'w{wid}@test', "
        "action='MULTI_PROC_TEST', resource_type='test', resource_id=f'{wid}-{i}')\n"
        "        s.commit()\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    p1 = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", worker_code, str(db_file), "1"], env=env
    )
    p2 = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", worker_code, str(db_file), "2"], env=env
    )
    assert p1.wait(timeout=30) == 0
    assert p2.wait(timeout=30) == 0

    eng2 = create_engine(f"sqlite:///{db_file}", future=True)
    with Session(eng2) as s:
        res = verify_audit_chain(s)
        assert res["valid"] is True, res
        assert res["total_checked"] == 16
    eng2.dispose()


def test_cryptographic_dependency_backward_compatibility() -> None:
    """Verify Argon2id 25.x, aes-gcm 0.11, ed25519-dalek 3.0, and sha2 0.11 compatibility."""
    import hashlib

    import bankshield_rust_engine as bsx
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from app.core.security import hash_password, verify_password

    # 1. Argon2id legacy parameter hash format ($argon2id$v=19$m=65536,t=3,p=2$) & current verify
    pw = "SupplyChainVerify!2027"
    h = hash_password(pw)
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=2$")
    assert verify_password(pw, h) is True
    assert verify_password("wrong-password", h) is False

    # 2. Published Ed25519 release signature remains verifiable via upgraded ed25519-dalek 3.0
    repo_root = Path(__file__).resolve().parents[2]
    man_bytes = (repo_root / "release" / "release-manifest.json").read_bytes()
    sig_obj = json.loads((repo_root / "release" / "release-manifest.sig.json").read_text())
    assert bsx.verify_ed25519_sig(sig_obj["public_key_pem"], man_bytes, sig_obj["signature_b64"])

    # 3. Cross-implementation AES-256-GCM decrypt (Python cryptography -> Rust aes-gcm 0.11)
    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"bsx:crypto-upgrade-check:v2"
    plaintext = b"SENSITIVE_EVIDENCE_PAYLOAD_AES_GCM_011"
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    assert bsx.decrypt_aes256_gcm(key, nonce, ct, aad) == plaintext
    with pytest.raises(ValueError):
        bsx.decrypt_aes256_gcm(key, os.urandom(12), ct, aad)

    # 4. SHA-256 parity under sha2 0.11 (Merkle tree leaves)
    leaf = hashlib.sha256(b"audit-entry-1").hexdigest()
    assert bsx.compute_merkle_root_hex([leaf]) == leaf
