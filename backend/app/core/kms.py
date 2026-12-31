"""Phase 17A External Key Management (KMS) and Envelope Encryption abstraction.

Supports:
- Profile A (`local`): OS-protected DPAPI master key (Windows) or 0o600 key file
  stored outside SQLite, or explicitly provisioned `MASTER_KEK_B64`. Ephemeral
  in-memory KEK is permitted strictly when `APP_ENV=testing`.
- Profile B (`openbao`): OpenBao Transit engine over HTTPS/TLS using AppRole or
  scoped token authentication, bounded timeouts/retries, and fail-closed outage handling.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import ipaddress
import os
import secrets
import sqlite3
import sys
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.logging import sanitize_exception_message

WRAPPED_DEK_PREFIX = "kek:v1:"
OPENBAO_DEK_PREFIX = "vault:v1:"  # OpenBao transit ciphertext prefix
MFA_CIPHERTEXT_PREFIX = "mfa:v1:"


class KmsError(RuntimeError):
    """Base error for key management failures."""


class KmsConfigurationError(KmsError):
    """Raised when KMS configuration is missing or insecure."""


class ProviderOutageError(KmsError):
    """Raised when the external key provider is unreachable (fail closed)."""


class KmsAccessDeniedError(KmsError):
    """Raised when key decryption or access is unauthorized or tampered."""


def _dpapi_protect(raw: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI (CurrentUser scope). Falls back only on non-Windows."""
    if sys.platform != "win32":
        return raw

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = (ctypes.c_byte * len(raw))(*raw)
    blob_in = _DATA_BLOB(len(raw), in_buf)
    blob_out = _DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "BANKSHIELD_MASTER_KEK",
        None,
        None,
        None,
        0x01,
        ctypes.byref(blob_out),
    ):
        raise KmsError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(protected: bytes) -> bytes:
    """Decrypt bytes using Windows DPAPI (CurrentUser scope)."""
    if sys.platform != "win32":
        return protected

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = (ctypes.c_byte * len(protected))(*protected)
    blob_in = _DATA_BLOB(len(protected), in_buf)
    blob_out = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)
    ):
        raise KmsAccessDeniedError("Windows DPAPI CryptUnprotectData failed.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


class KeyManagementProvider(ABC):
    """Abstract KEK provider for wrapping and unwrapping 256-bit DEKs."""

    provider_name: str = "abstract"

    @abstractmethod
    def wrap_key(self, raw_dek: bytes, *, aad: bytes) -> str:
        """Encrypt a 32-byte DEK with the external KEK and return a versioned envelope."""

    @abstractmethod
    def unwrap_key(self, wrapped: str, *, aad: bytes) -> bytes:
        """Decrypt and authenticate a wrapped DEK envelope."""


class LocalMasterKeyProvider(KeyManagementProvider):
    """Profile A external KEK provider (env var or OS-protected file outside SQLite)."""

    provider_name = "local_os_kek"
    _ephemeral_test_kek: bytes | None = None
    _file_lock = threading.Lock()

    def __init__(self) -> None:
        self._cached_kek: bytes | None = None

    @classmethod
    def reset_cache_for_tests(cls) -> None:
        cls._ephemeral_test_kek = None

    def _load_master_kek(self) -> bytes:
        if self._cached_kek is not None:
            return self._cached_kek

        settings = get_settings()
        env_b64 = (
            os.getenv("BANKSHIELD_MASTER_KEK_B64")
            or settings.master_kek_b64
            or ""
        ).strip()
        if env_b64:
            try:
                raw = base64.b64decode(env_b64, validate=True)
            except Exception as exc:
                raise KmsConfigurationError("Invalid base64 in MASTER_KEK_B64.") from exc
            if len(raw) != 32:
                raise KmsConfigurationError("MASTER_KEK_B64 must decode to exactly 32 bytes.")
            self._cached_kek = raw
            return raw

        app_env = settings.app_env.lower()
        if app_env == "testing":
            if LocalMasterKeyProvider._ephemeral_test_kek is None:
                LocalMasterKeyProvider._ephemeral_test_kek = os.urandom(32)
            return LocalMasterKeyProvider._ephemeral_test_kek

        if (
            app_env in {"production", "staging"}
            or "profile-b" in settings.deployment_profile.lower()
        ):
            raise KmsConfigurationError(
                "Explicit MASTER_KEK_B64 or OpenBao KMS is required in "
                "staging/production/profile-b."
            )

        # Profile A local development: OS-protected key file outside SQLite
        key_path = Path(settings.master_key_file).expanduser().resolve()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        with LocalMasterKeyProvider._file_lock:
            if key_path.exists():
                blob = key_path.read_bytes()
                if blob.startswith(b"DPAPI:"):
                    raw = _dpapi_unprotect(blob[6:])
                elif blob.startswith(b"RAW:"):
                    raw = blob[4:]
                else:
                    raise KmsConfigurationError("Unrecognized local master key file format.")
                if len(raw) != 32:
                    raise KmsConfigurationError("Corrupted local master key length.")
                self._cached_kek = raw
                return raw

            # Refuse to auto-generate a replacement KEK if an existing DB already has wrapped DEKs
            if settings.is_sqlite and settings.database_url != "sqlite:///:memory:":
                raw_db = settings.database_url.replace("sqlite:///", "", 1)
                db_file = Path(raw_db).expanduser().resolve()
                if db_file.exists() and db_file.stat().st_size > 0:
                    try:
                        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
                        cur = conn.execute(
                            "SELECT COUNT(*) FROM encryption_key_versions"
                        )
                        cnt = int(cur.fetchone()[0])
                        conn.close()
                        if cnt > 0:
                            raise KmsConfigurationError(
                                "Master key file missing while encrypted database already exists; "
                                "restore the original master key instead of generating a new one."
                            )
                    except sqlite3.OperationalError:
                        pass

            raw = os.urandom(32)
            if sys.platform == "win32":
                payload = b"DPAPI:" + _dpapi_protect(raw)
            else:
                payload = b"RAW:" + raw
            tmp = key_path.with_suffix(f".{secrets.token_hex(4)}.tmp")
            tmp.write_bytes(payload)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, key_path)
            self._cached_kek = raw
            return raw

    def wrap_key(self, raw_dek: bytes, *, aad: bytes) -> str:
        if len(raw_dek) != 32:
            raise KmsError("DEK must be exactly 32 bytes (AES-256).")
        kek = self._load_master_kek()
        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, raw_dek, aad)
        return (
            f"{WRAPPED_DEK_PREFIX}local:"
            f"{base64.b64encode(nonce).decode('ascii')}:"
            f"{base64.b64encode(ct).decode('ascii')}"
        )

    def unwrap_key(self, wrapped: str, *, aad: bytes) -> bytes:
        if not wrapped.startswith(WRAPPED_DEK_PREFIX):
            raise KmsAccessDeniedError("Invalid wrapped DEK envelope prefix.")
        parts = wrapped.split(":", 4)
        if len(parts) != 5 or parts[2] != "local":
            raise KmsAccessDeniedError("Malformed local wrapped DEK envelope.")
        try:
            nonce = base64.b64decode(parts[3], validate=True)
            ct = base64.b64decode(parts[4], validate=True)
        except Exception as exc:
            raise KmsAccessDeniedError("Corrupted base64 in wrapped DEK.") from exc
        kek = self._load_master_kek()
        try:
            return AESGCM(kek).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise KmsAccessDeniedError(
                "DEK authentication failed (wrong KEK, AAD, or tampered)."
            ) from exc


class OpenBaoTransitProvider(KeyManagementProvider):
    """Profile B OpenBao Transit KEK provider with TLS enforcement & fail-closed outages."""

    provider_name = "openbao_transit"

    def __init__(self) -> None:
        settings = get_settings()
        self.addr = (os.getenv("OPENBAO_ADDR") or settings.openbao_addr or "").rstrip("/")
        self.mount = (
            os.getenv("OPENBAO_TRANSIT_MOUNT") or settings.openbao_transit_mount
        ).strip("/")
        self.key_name = (os.getenv("OPENBAO_TRANSIT_KEY") or settings.openbao_transit_key).strip()
        self.timeout = settings.openbao_timeout_seconds
        self.ca_cert = (os.getenv("OPENBAO_CA_CERT") or settings.openbao_ca_cert or "").strip()
        self._token = (os.getenv("OPENBAO_TOKEN") or settings.openbao_token or "").strip()
        self._role_id = (os.getenv("OPENBAO_ROLE_ID") or settings.openbao_role_id or "").strip()
        self._secret_id = (
            os.getenv("OPENBAO_SECRET_ID") or settings.openbao_secret_id or ""
        ).strip()

        parsed = urlparse(self.addr)
        host = (parsed.hostname or "").lower()
        if not self.addr or not parsed.netloc or not host:
            raise KmsConfigurationError("OPENBAO_ADDR is required when KMS_PROVIDER=openbao.")
        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or "\\" in self.addr
            or "@" in parsed.netloc
        ):
            raise KmsConfigurationError(
                "OPENBAO_ADDR must not contain credentials or query params."
            )
        if host == "metadata.google.internal":
            raise KmsConfigurationError("OPENBAO_ADDR must not target cloud metadata endpoints.")
        try:
            ip_obj = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
            if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                raise KmsConfigurationError(
                    "OPENBAO_ADDR must not target link-local or unspecified addresses."
                )
        except ValueError:
            pass
        if parsed.scheme != "https" and not (
            settings.app_env.lower() == "testing"
            and parsed.scheme == "http"
            and host == "127.0.0.1"
        ):
            raise KmsConfigurationError("OpenBao must use HTTPS (TLS) outside local unit tests.")
        if self._token.startswith("hvs.root") or self._token == "root":  # noqa: S105  # nosec B105
            raise KmsConfigurationError("Root tokens are forbidden for application OpenBao auth.")
        self._token_expires_at: float = 0.0

    def _client(self) -> httpx.Client:
        verify: bool | str = self.ca_cert if self.ca_cert else True
        return httpx.Client(
            base_url=self.addr,
            timeout=self.timeout,
            verify=verify,
            follow_redirects=False,
            trust_env=False,
        )

    def _ensure_token(self, client: httpx.Client) -> str:
        if self._token and (self._token_expires_at == 0.0 or time.time() < self._token_expires_at):
            return self._token
        if self._role_id and self._secret_id:
            resp = client.post(
                "/v1/auth/approle/login",
                json={"role_id": self._role_id, "secret_id": self._secret_id},
            )
            if resp.status_code != 200:
                raise KmsAccessDeniedError(f"OpenBao AppRole login failed: HTTP {resp.status_code}")
            auth_data = resp.json().get("auth", {})
            tok = auth_data.get("client_token", "")
            if not tok:
                raise KmsAccessDeniedError("OpenBao AppRole login returned empty token.")
            lease = int(auth_data.get("lease_duration", 300) or 300)
            self._token = tok
            self._token_expires_at = time.time() + max(10, lease - 15)
            return tok
        raise KmsConfigurationError("OpenBao requires AppRole credentials or scoped OPENBAO_TOKEN.")

    def _request_with_retry(
        self, method: str, path: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        last_exc: Exception | None = None
        for _attempt in range(2):
            try:
                with self._client() as client:
                    token = self._ensure_token(client)
                    resp = client.request(
                        method,
                        path,
                        headers={"X-Vault-Token": token},
                        json=payload,
                    )
                    if resp.status_code in {401, 403}:
                        raise KmsAccessDeniedError(
                            f"OpenBao denied key operation: HTTP {resp.status_code}"
                        )
                    if resp.status_code >= 500:
                        raise ProviderOutageError(f"OpenBao server error: HTTP {resp.status_code}")
                    if resp.status_code != 200:
                        raise KmsError(f"OpenBao unexpected response: HTTP {resp.status_code}")
                    return resp.json()
            except (httpx.TimeoutException, httpx.TransportError, ProviderOutageError) as exc:
                last_exc = exc
        safe_err = sanitize_exception_message(last_exc) if last_exc is not None else "Unknown"
        raise ProviderOutageError(f"OpenBao transit provider unavailable ({safe_err}).")

    def wrap_key(self, raw_dek: bytes, *, aad: bytes) -> str:
        data = self._request_with_retry(
            "POST",
            f"/v1/{self.mount}/encrypt/{self.key_name}",
            {
                "plaintext": base64.b64encode(raw_dek).decode("ascii"),
                "context": base64.b64encode(aad).decode("ascii"),
            },
        )
        ct = data.get("data", {}).get("ciphertext", "")
        if not ct.startswith(OPENBAO_DEK_PREFIX):
            raise KmsError("OpenBao transit encrypt returned invalid ciphertext.")
        return ct

    def unwrap_key(self, wrapped: str, *, aad: bytes) -> bytes:
        if not wrapped.startswith(OPENBAO_DEK_PREFIX):
            raise KmsAccessDeniedError("Invalid OpenBao wrapped DEK prefix.")
        data = self._request_with_retry(
            "POST",
            f"/v1/{self.mount}/decrypt/{self.key_name}",
            {
                "ciphertext": wrapped,
                "context": base64.b64encode(aad).decode("ascii"),
            },
        )
        pt_b64 = data.get("data", {}).get("plaintext", "")
        if not pt_b64:
            raise KmsAccessDeniedError("OpenBao transit decrypt returned empty plaintext.")
        return base64.b64decode(pt_b64, validate=True)


def get_kms_provider() -> KeyManagementProvider:
    """Return the configured KEK provider (Profile A local or Profile B OpenBao)."""
    settings = get_settings()
    provider_name = (os.getenv("KMS_PROVIDER") or settings.kms_provider or "local").strip().lower()
    if provider_name == "openbao":
        return OpenBaoTransitProvider()
    if provider_name in {"local", "local_os_kek"}:
        return LocalMasterKeyProvider()
    raise KmsConfigurationError(f"Unsupported KMS_PROVIDER: {provider_name}")


def build_dek_aad(*, key_id: str, purpose: str, version: int) -> bytes:
    """Build unambiguous versioned AAD binding DEK to its key_id, purpose, and version."""
    return f"dek:v1|{key_id}|{purpose}|{version}".encode()


def is_wrapped_dek(value: str) -> bool:
    """Return True if stored DEK is envelope-wrapped (not legacy raw base64)."""
    return value.startswith(WRAPPED_DEK_PREFIX) or value.startswith(OPENBAO_DEK_PREFIX)


def wrap_dek_material(
    raw_dek: bytes, *, key_id: str, purpose: str, version: int
) -> str:
    provider = get_kms_provider()
    return provider.wrap_key(
        raw_dek, aad=build_dek_aad(key_id=key_id, purpose=purpose, version=version)
    )


def unwrap_dek_material(
    db: Session | None,
    *,
    wrapped_key_b64: str,
    key_id: str,
    purpose: str,
    version: int,
    actor_user_id: str | None = None,
    actor_email: str = "system",
    correlation_id: str = "system",
    audit_access: bool = True,
) -> bytes:
    """Unwrap a DEK via the active KMS provider with fail-closed error & audit logging."""
    if not is_wrapped_dek(wrapped_key_b64):
        if db is not None:
            record_key_audit(
                db,
                action="KEY_ACCESS_DENIED",
                key_id=key_id,
                purpose=purpose,
                outcome="DENIED",
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                correlation_id=correlation_id,
                details={"reason": "unwrapped_legacy_key_rejected"},
            )
        raise KmsAccessDeniedError(
            f"Key {key_id} is not envelope-wrapped; run Phase 17A key migration first."
        )

    provider = get_kms_provider()
    aad = build_dek_aad(key_id=key_id, purpose=purpose, version=version)
    try:
        raw = provider.unwrap_key(wrapped_key_b64, aad=aad)
    except ProviderOutageError:
        if db is not None and audit_access:
            record_key_audit(
                db,
                action="KEY_PROVIDER_UNAVAILABLE",
                key_id=key_id,
                purpose=purpose,
                outcome="FAILED",
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                correlation_id=correlation_id,
                details={"provider": provider.provider_name},
            )
        raise
    except KmsAccessDeniedError:
        if db is not None and audit_access:
            record_key_audit(
                db,
                action="KEY_ACCESS_DENIED",
                key_id=key_id,
                purpose=purpose,
                outcome="DENIED",
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                correlation_id=correlation_id,
                details={"provider": provider.provider_name},
            )
        raise

    if db is not None and audit_access:
        record_key_audit(
            db,
            action="KEY_DECRYPT_ACCESS",
            key_id=key_id,
            purpose=purpose,
            outcome="SUCCESS",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            correlation_id=correlation_id,
            details={"provider": provider.provider_name, "version": version},
        )
    return raw


def record_key_audit(
    db: Session,
    *,
    action: str,
    key_id: str,
    purpose: str,
    outcome: str = "SUCCESS",
    actor_user_id: str | None = None,
    actor_email: str = "system",
    correlation_id: str = "system",
    details: dict[str, Any] | None = None,
) -> None:
    """Append a tamper-evident key-access audit record (never logs key/secret material)."""
    safe_details = {"purpose": purpose, **(details or {})}
    for forbidden in (
        "key",
        "raw_key",
        "secret",
        "mfa_secret",
        "plaintext",
        "kek",
        "dek",
        "token",
    ):
        safe_details.pop(forbidden, None)
    record_audit_log(
        db,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        resource_type="encryption_key",
        resource_id=key_id,
        outcome=outcome,
        correlation_id=correlation_id,
        details=safe_details,
    )
