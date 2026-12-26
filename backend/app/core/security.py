"""Cryptographic helpers: Argon2id password hashing, JWT, refresh tokens, TOTP, SHA-256."""

import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import get_settings

_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def utc_now() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(UTC)


def hash_password(plain_password: str) -> str:
    """Hash a password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False


def hash_token(raw_token: str) -> str:
    """Return hex SHA-256 digest of a bearer/refresh token for storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    """Generate a high-entropy URL-safe refresh token."""
    return secrets.token_urlsafe(48)


def create_access_token(
    *,
    subject: str,
    email: str,
    session_id: str,
    roles: list[str],
    permissions: list[str],
    mfa_verified: bool,
    expires_delta: timedelta | None = None,
) -> str:
    """Mint a short-lived signed JWT access token."""
    settings = get_settings()
    now = utc_now()
    expire = now + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))
    payload: dict[str, Any] = {
        "sub": subject,
        "email": email,
        "sid": session_id,
        "roles": roles,
        "perms": permissions,
        "mfa_verified": mfa_verified,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate an access JWT."""
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "iat", "sub", "sid", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type.")
    return payload


def generate_totp_secret() -> str:
    """Generate a Base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_uri(email: str, secret: str) -> str:
    """Return an otpauth:// provisioning URI for authenticator apps."""
    settings = get_settings()
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=settings.mfa_issuer_name)


def verify_totp_code(secret: str, code: str) -> bool:
    """Validate a 6-digit TOTP code with +-1 step drift allowance."""
    sanitized = code.strip().replace(" ", "")
    if not sanitized.isdigit() or len(sanitized) != 6:
        return False
    return bool(pyotp.TOTP(secret).verify(sanitized, valid_window=1))


def canonical_sha256(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
