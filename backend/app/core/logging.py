"""Structured JSON logging with automatic sensitive field and credential redaction."""

import logging
import re
from typing import Any

import structlog

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "mfa_secret",
        "totp_code",
        "secret",
        "secret_id",
        "api_key",
        "private_key",
        "master_kek_b64",
    }
)

_CRED_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:)[^@\s]+(@)")
_AUTH_TOKEN_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|secret_id|api_key|private_key|x-vault-token)"
    r"([=:]\s*)([^\s,;\"']+)"
)


def sanitize_log_text(raw: str, max_len: int = 240) -> str:
    """Scrub embedded credentials/tokens and control characters from log text."""
    cleaned = _CRED_URL_RE.sub(r"\1[REDACTED]\2", raw)
    cleaned = _AUTH_TOKEN_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = re.sub(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]", " ", cleaned).strip()
    return cleaned[:max_len]


def sanitize_exception_message(exc: BaseException, *, include_detail: bool = False) -> str:
    """Return bounded, redacted exception summary without internal stack or secret leaks."""
    cls_name = type(exc).__name__
    if not include_detail:
        return cls_name
    detail = sanitize_log_text(str(exc), max_len=160)
    return f"{cls_name}: {detail}" if detail else cls_name


def _redact_value(val: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[DEPTH_LIMIT]"
    if isinstance(val, dict):
        return {
            k: ("[REDACTED]" if _is_sensitive_key(str(k)) else _redact_value(v, depth + 1))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_redact_value(x, depth + 1) for x in val[:50]]
    if isinstance(val, str):
        return sanitize_log_text(val, max_len=512)
    return val


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return lowered in SENSITIVE_KEYS or any(
        s in lowered
        for s in ("password", "passwd", "secret", "token", "private_key", "api_key", "totp")
    )


def _redact_sensitive(_: Any, __: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    for key in list(event_dict.keys()):
        if _is_sensitive_key(key):
            event_dict[key] = "[REDACTED]"
        else:
            event_dict[key] = _redact_value(event_dict[key], 0)
    return event_dict


def configure_logging(debug: bool = False) -> None:
    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(level=log_level, format="%(message)s")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_sensitive,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str = "bankshield") -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
