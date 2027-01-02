"""Structured SIEM/Wazuh/OpenSearch-compatible banking security event emitter."""

import json
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import utc_now
from app.models.telemetry import SecurityEvent

SENSITIVE_META_KEYS = frozenset(
    {"password", "token", "secret", "mfa_secret", "totp_code", "authorization", "api_key"}
)


def _sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    clean: dict[str, Any] = {}
    for k, v in metadata.items():
        if k.lower() in SENSITIVE_META_KEYS or any(
            s in k.lower() for s in ("password", "secret", "token")
        ):
            clean[k] = "[REDACTED]"
        else:
            clean[k] = v
    return clean


def emit_security_event(
    db: Session,
    *,
    event_type: str,
    category: str,
    severity: str,
    summary: str,
    correlation_id: str = "system",
    actor_user_id: str | None = None,
    customer_id: str | None = None,
    bank_account_id: str | None = None,
    transaction_id: str | None = None,
    device_id: str | None = None,
    ip_address: str = "127.0.0.1",
    metadata: dict[str, Any] | None = None,
    synthetic_label: str | None = None,
    is_synthetic: bool | None = None,
    occurred_at: datetime | None = None,
) -> SecurityEvent:
    """Persist a structured security event with accurate mode provenance."""
    clean_meta = _sanitize_metadata(metadata)
    settings = get_settings()
    is_live = settings.operating_mode.upper() == "LIVE"
    if is_live and is_synthetic:
        raise PermissionError("Synthetic events are strictly forbidden in LIVE operating mode.")
    actual_synth = (
        False
        if is_live
        else (bool(is_synthetic) if is_synthetic is not None else bool(settings.simulation_mode))
    )
    evt = SecurityEvent(
        schema_version="2.0",
        event_type=event_type,
        category=category,
        severity=severity,
        actor_user_id=actor_user_id,
        customer_id=customer_id,
        bank_account_id=bank_account_id,
        transaction_id=transaction_id,
        device_id=device_id,
        ip_address=ip_address,
        correlation_id=correlation_id,
        summary=summary[:255],
        metadata_json=json.dumps(clean_meta, sort_keys=True, separators=(",", ":"), default=str),
        is_synthetic=actual_synth,
        synthetic_label=synthetic_label,
        occurred_at=occurred_at or utc_now(),
    )
    db.add(evt)
    db.flush()
    return evt
