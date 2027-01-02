"""Cryptographic helpers: Argon2id password hashing, JWT, refresh tokens, TOTP, SHA-256."""

import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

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
    signing_key = (
        settings.jwt_private_key_pem
        if settings.jwt_algorithm == "RS256"
        else settings.jwt_secret_key
    )
    return jwt.encode(payload, signing_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate an access JWT with strict algorithm & key-type separation."""
    settings = get_settings()
    verify_key = (
        settings.jwt_public_key_pem
        if settings.jwt_algorithm == "RS256"
        else settings.jwt_secret_key
    )
    payload = jwt.decode(
        token,
        verify_key,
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
    ok, _ = verify_totp_code_with_step(secret, code)
    return ok


def verify_totp_code_with_step(secret: str, code: str) -> tuple[bool, int | None]:
    """Constant-time 6-digit TOTP validation returning the matched 30s time step."""
    sanitized = code.strip().replace(" ", "")
    if not sanitized.isdigit() or len(sanitized) != 6:
        return False, None
    totp = pyotp.TOTP(secret)
    cur_step = int(time.time() // 30)
    for offset in (0, -1, 1):
        candidate_step = cur_step + offset
        expected = totp.at(candidate_step * 30)
        if hmac.compare_digest(expected, sanitized):
            return True, candidate_step
    return False, None


def verify_and_consume_totp_step(
    db: Session,
    *,
    user_id: str,
    secret: str,
    code: str,
    purpose: str = "SENSITIVE_ACTION",
) -> bool:
    """Atomically verify TOTP and enforce monotonic global single-use (user_id, time_step)."""
    ok, step = verify_totp_code_with_step(secret, code)
    if not ok or step is None:
        return False

    from sqlalchemy import func, select

    from app.models.enterprise_grc import TotpUsedStep

    max_step = db.execute(
        select(func.max(TotpUsedStep.time_step)).where(TotpUsedStep.user_id == user_id)
    ).scalar_one()
    if max_step is not None and step <= int(max_step):
        return False

    try:
        with db.begin_nested():
            db.add(TotpUsedStep(user_id=user_id, time_step=step, purpose=purpose[:48]))
            db.flush()
    except IntegrityError:
        return False
    return True


_WEAK_PASSWORD_MARKERS = frozenset(
    {
        "password",
        "123456",
        "qwerty",
        "admin123",
        "changeme",
        "change_me",
        "letmein",
        "welcome",
        "bankshield",
        "passw0rd",
        "iloveyou",
        "000000",
    }
)


def validate_strong_password(plain_password: str, email: str = "") -> None:
    """Enforce password length, character complexity, and compromised/common-pattern blocking."""
    if len(plain_password) < 12 or len(plain_password) > 128:
        raise ValueError("Password must be between 12 and 128 characters.")
    has_upper = any(c.isupper() for c in plain_password)
    has_lower = any(c.islower() for c in plain_password)
    has_digit = any(c.isdigit() for c in plain_password)
    has_sym = any(not c.isalnum() for c in plain_password)
    if not (has_upper and has_lower and has_digit and has_sym):
        raise ValueError(
            "Password must contain uppercase, lowercase, numeric, and special characters."
        )
    low = plain_password.lower()
    alpha_only = "".join(ch for ch in low if ch.isalpha())
    digit_seq = "".join(ch for ch in low if ch.isdigit())
    if (
        low in _WEAK_PASSWORD_MARKERS
        or alpha_only in _WEAK_PASSWORD_MARKERS
        or digit_seq in {"123456", "12345678", "123456789", "000000"}
        or "changeme" in low
        or "change_me" in low
    ):
        raise ValueError(
            "Password contains a common or breached pattern; choose a stronger passphrase."
        )
    local_part = email.strip().lower().split("@", 1)[0]
    if len(local_part) >= 4 and local_part in low:
        raise ValueError("Password must not contain your email identifier.")
    if len(set(plain_password)) < 6:
        raise ValueError("Password lacks sufficient character diversity.")


def generate_mfa_recovery_codes(user_id: str, count: int = 8) -> tuple[list[str], list[str]]:
    """Generate single-use 64-bit MFA recovery codes and salted SHA-256 digests."""
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(8).upper()
        formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"
        digest = hashlib.sha256(f"{user_id}:{raw}".encode()).hexdigest()
        plain_codes.append(formatted)
        hashed_codes.append(digest)
    return plain_codes, hashed_codes


def consume_mfa_recovery_code(
    user_id: str, candidate_code: str, hashed_codes: list[str]
) -> tuple[bool, list[str]]:
    """Verify and consume one recovery code in constant time across the stored list."""
    normalized = "".join(ch for ch in candidate_code.strip().upper() if ch.isalnum())
    if len(normalized) < 12:
        return False, hashed_codes
    cand_digest = hashlib.sha256(f"{user_id}:{normalized}".encode()).hexdigest()
    matched_idx = -1
    for idx, stored_digest in enumerate(hashed_codes):
        if hmac.compare_digest(cand_digest, stored_digest):
            matched_idx = idx
    if matched_idx < 0:
        return False, hashed_codes
    remaining = [d for i, d in enumerate(hashed_codes) if i != matched_idx]
    return True, remaining


def canonical_sha256(payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
