"""Phase 17A Centralized MFA Secret Encryption & Legacy Key/MFA Migration.

All TOTP MFA secrets are encrypted at rest with AES-256-GCM using a dedicated
`MFA_SECRET_AES_GCM` DEK (itself wrapped by the external KEK provider) and
bound to `(user_id, purpose, key_id)` via AAD to prevent cross-user substitution.
"""

from __future__ import annotations

import base64
import os
import re
import uuid
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.kms import (
    MFA_CIPHERTEXT_PREFIX,
    KmsAccessDeniedError,
    is_wrapped_dek,
    record_key_audit,
    unwrap_dek_material,
    wrap_dek_material,
)
from app.models.enterprise_grc import EncryptionKeyVersion, SecretMetadata

MFA_KEY_PURPOSE = "MFA_SECRET_AES_GCM"
_SAFE_KEY_ID_RE = re.compile(r"^KEY-[A-Z0-9_-]{4,40}$")


def is_encrypted_mfa_secret(value: str | None) -> bool:
    """Return True if the stored MFA secret uses the encrypted envelope format."""
    return bool(value and value.startswith(MFA_CIPHERTEXT_PREFIX))


def _ensure_active_mfa_dek(db: Session) -> EncryptionKeyVersion:
    row = (
        db.execute(
            select(EncryptionKeyVersion)
            .where(
                EncryptionKeyVersion.purpose == MFA_KEY_PURPOSE,
                EncryptionKeyVersion.status == "ACTIVE",
            )
            .order_by(EncryptionKeyVersion.version.desc())
        )
        .scalars()
        .first()
    )
    if row is not None:
        return row

    key_id = f"KEY-MFAS-V1-{uuid.uuid4().hex[:6].upper()}"
    raw_dek = os.urandom(32)
    wrapped = wrap_dek_material(raw_dek, key_id=key_id, purpose=MFA_KEY_PURPOSE, version=1)
    row = EncryptionKeyVersion(
        key_id=key_id,
        purpose=MFA_KEY_PURPOSE,
        algorithm="AES-256-GCM",
        version=1,
        wrapped_key_b64=wrapped,
        status="ACTIVE",
    )
    db.add(row)
    meta_name = "mfa_totp_aes_gcm_key"  # noqa: S105  # nosec B105
    ex_meta = db.execute(
        select(SecretMetadata).where(SecretMetadata.secret_name == meta_name)
    ).scalar_one_or_none()
    if ex_meta is None:
        db.add(
            SecretMetadata(
                secret_name=meta_name,
                storage_backend="KMS_ENVELOPE_WRAPPED",
                rotation_days=90,
            )
        )
    record_key_audit(
        db,
        action="KEY_CREATED",
        key_id=key_id,
        purpose=MFA_KEY_PURPOSE,
        outcome="SUCCESS",
        details={"version": 1},
    )
    db.flush()
    return row


def _build_mfa_aad(*, user_id: str, key_id: str) -> bytes:
    return f"mfa:v1|{user_id}|{MFA_KEY_PURPOSE}|{key_id}".encode()


def encrypt_mfa_secret(
    db: Session,
    *,
    user_id: str,
    plaintext_secret: str,
    actor_user_id: str | None = None,
    actor_email: str = "system",
    correlation_id: str = "system",
) -> str:
    """Encrypt a Base32 TOTP secret with AES-256-GCM bound to user_id and key_id."""
    if not plaintext_secret or is_encrypted_mfa_secret(plaintext_secret):
        raise ValueError("Plaintext TOTP secret required for encryption (no double encryption).")

    key_row = _ensure_active_mfa_dek(db)
    raw_dek = unwrap_dek_material(
        db,
        wrapped_key_b64=key_row.wrapped_key_b64,
        key_id=key_row.key_id,
        purpose=MFA_KEY_PURPOSE,
        version=key_row.version,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        correlation_id=correlation_id,
        audit_access=False,
    )
    nonce = os.urandom(12)
    aad = _build_mfa_aad(user_id=user_id, key_id=key_row.key_id)
    ct = AESGCM(raw_dek).encrypt(nonce, plaintext_secret.encode("utf-8"), aad)
    return (
        f"{MFA_CIPHERTEXT_PREFIX}{key_row.key_id}:"
        f"{base64.b64encode(nonce).decode('ascii')}:"
        f"{base64.b64encode(ct).decode('ascii')}"
    )


def decrypt_mfa_secret(
    db: Session,
    *,
    user_id: str,
    stored_value: str | None,
    actor_user_id: str | None = None,
    actor_email: str = "system",
    correlation_id: str = "system",
) -> str:
    """Decrypt and authenticate an encrypted MFA secret; never falls back to plaintext."""
    resolved_actor_id = actor_user_id
    if resolved_actor_id is None and user_id and user_id != "bootstrap-pending":
        resolved_actor_id = user_id

    if not stored_value or not is_encrypted_mfa_secret(stored_value):
        record_key_audit(
            db,
            action="KEY_ACCESS_DENIED",
            key_id="MFA_PLAINTEXT_REJECTED",
            purpose=MFA_KEY_PURPOSE,
            outcome="DENIED",
            actor_user_id=resolved_actor_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"reason": "plaintext_or_missing_mfa_envelope"},
        )
        raise KmsAccessDeniedError("Unencrypted or missing MFA secret rejected.")

    parts = stored_value.split(":", 4)
    if len(parts) != 5 or not _SAFE_KEY_ID_RE.match(parts[2]):
        record_key_audit(
            db,
            action="KEY_ACCESS_DENIED",
            key_id="MFA_MALFORMED_ENVELOPE",
            purpose=MFA_KEY_PURPOSE,
            outcome="DENIED",
            actor_user_id=resolved_actor_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"reason": "malformed_mfa_envelope"},
        )
        raise KmsAccessDeniedError("Malformed encrypted MFA secret envelope.")
    _, _, parsed_key_id, nonce_b64, ct_b64 = parts
    key_row = db.execute(
        select(EncryptionKeyVersion).where(
            EncryptionKeyVersion.key_id == parsed_key_id,
            EncryptionKeyVersion.purpose == MFA_KEY_PURPOSE,
        )
    ).scalar_one_or_none()
    if key_row is None or key_row.status == "REVOKED":
        safe_key_id = key_row.key_id if key_row is not None else "MFA_KEY_NOT_FOUND"
        record_key_audit(
            db,
            action="KEY_ACCESS_DENIED",
            key_id=safe_key_id,
            purpose=MFA_KEY_PURPOSE,
            outcome="DENIED",
            actor_user_id=resolved_actor_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"reason": "key_missing_or_revoked"},
        )
        raise KmsAccessDeniedError("MFA encryption key unavailable or revoked.")

    db_key_id = key_row.key_id
    raw_dek = unwrap_dek_material(
        db,
        wrapped_key_b64=key_row.wrapped_key_b64,
        key_id=db_key_id,
        purpose=MFA_KEY_PURPOSE,
        version=key_row.version,
        actor_user_id=resolved_actor_id,
        actor_email=actor_email,
        correlation_id=correlation_id,
        audit_access=True,
    )
    try:
        nonce = base64.b64decode(nonce_b64, validate=True)
        ct = base64.b64decode(ct_b64, validate=True)
        aad = _build_mfa_aad(user_id=user_id, key_id=db_key_id)
        pt = AESGCM(raw_dek).decrypt(nonce, ct, aad)
    except (InvalidTag, ValueError) as exc:
        record_key_audit(
            db,
            action="KEY_ACCESS_DENIED",
            key_id=db_key_id,
            purpose=MFA_KEY_PURPOSE,
            outcome="DENIED",
            actor_user_id=resolved_actor_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"reason": "mfa_ciphertext_tampered_or_wrong_user"},
        )
        raise KmsAccessDeniedError("MFA secret decryption or AAD verification failed.") from exc
    return pt.decode("utf-8")


def migrate_legacy_unwrapped_deks(db: Session) -> dict[str, int]:
    """Idempotently wrap any legacy raw base64 DEKs in encryption_key_versions."""
    rows = db.execute(select(EncryptionKeyVersion)).scalars().all()
    migrated = 0
    already_wrapped = 0
    for row in rows:
        if row.purpose == "AUDIT_ED25519":
            continue  # Ed25519 envelope is AES-GCM wrapped by AUDIT_SIGNING
        if is_wrapped_dek(row.wrapped_key_b64):
            already_wrapped += 1
            continue
        raw = base64.b64decode(row.wrapped_key_b64, validate=True)
        row.wrapped_key_b64 = wrap_dek_material(
            raw, key_id=row.key_id, purpose=row.purpose, version=row.version
        )
        record_key_audit(
            db,
            action="KEY_ROTATED",
            key_id=row.key_id,
            purpose=row.purpose,
            outcome="SUCCESS",
            details={"migration": "legacy_unwrapped_dek_wrapped", "version": row.version},
        )
        migrated += 1
    db.flush()
    return {"deks_wrapped": migrated, "deks_already_wrapped": already_wrapped}


def migrate_plaintext_mfa_secrets(db: Session) -> dict[str, Any]:
    """Idempotently encrypt all legacy plaintext User.mfa_secret rows and verify decryption.

    Uses SQLAlchemy Core table columns so this migration helper remains safe across later revisions
    that add columns to `users` (for example 0018).
    """
    from sqlalchemy import column, table

    users_tbl = table("users", column("id"), column("mfa_secret"))
    rows = db.execute(
        select(users_tbl.c.id, users_tbl.c.mfa_secret).where(users_tbl.c.mfa_secret.is_not(None))
    ).all()
    migrated = 0
    already_encrypted = 0
    verified = 0
    for uid, val in rows:
        if not val:
            continue
        if is_encrypted_mfa_secret(val):
            already_encrypted += 1
            # Verify existing encrypted secret can still be decrypted
            decrypt_mfa_secret(db, user_id=uid, stored_value=val, actor_email="migration")
            verified += 1
            continue
        enc = encrypt_mfa_secret(
            db, user_id=uid, plaintext_secret=val, actor_user_id=uid, actor_email="migration"
        )
        dec = decrypt_mfa_secret(
            db, user_id=uid, stored_value=enc, actor_user_id=uid, actor_email="migration"
        )
        if dec != val:
            raise ValueError(f"MFA migration round-trip verification failed for user {uid}.")
        db.execute(users_tbl.update().where(users_tbl.c.id == uid).values(mfa_secret=enc))
        migrated += 1
        verified += 1
    db.flush()
    return {
        "mfa_migrated": migrated,
        "mfa_already_encrypted": already_encrypted,
        "mfa_verified": verified,
    }
