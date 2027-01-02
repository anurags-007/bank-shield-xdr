"""Monitored Python-Rust integration bridge (`bankshield_rust_engine` / `bsx-py`).

Provides versioned, panic-safe, bounded-memory delegation to the native Rust
security engine (ABI v2 / 2.1.0-rust) with an explicit, monitored Python
reference fallback.
"""

from __future__ import annotations

import json
import os
from typing import Any

from app.core.logging import get_logger, sanitize_exception_message

logger = get_logger("bankshield.siem.rust_bridge")

try:
    import bankshield_rust_engine as _rust_ext  # type: ignore[import-not-found]
except Exception:
    _rust_ext = None


def is_rust_engine_active() -> bool:
    """Return True when the native Rust extension is loaded and enabled."""
    flag = os.getenv("USE_RUST_DETECTION_ENGINE", "true").strip().lower()
    return _rust_ext is not None and flag in {"1", "true", "yes", "on"}


def get_rust_engine_info() -> dict[str, Any]:
    if _rust_ext is None:
        return {"available": False, "active": False, "engine_version": None, "abi_version": None}
    return {
        "available": True,
        "active": is_rust_engine_active(),
        "engine_version": _rust_ext.engine_version(),
        "abi_version": _rust_ext.abi_version(),
    }


class RustRuleEvaluator:
    """Compiled Rust rule set wrapper with monitored Python fallback."""

    def __init__(self, rules: list[dict[str, Any]]) -> None:
        self._compiled = None
        if is_rust_engine_active() and _rust_ext is not None:
            try:
                payload = json.dumps(
                    [{"rule_code": r["rule_code"], "conditions": r["conditions"]} for r in rules]
                )
                self._compiled = _rust_ext.compile_rules_json(payload)
            except Exception as exc:
                logger.warning(
                    "rust_rule_compile_fallback_to_python",
                    error=sanitize_exception_message(exc),
                )
                self._compiled = None

    @property
    def using_rust(self) -> bool:
        return self._compiled is not None

    def evaluate_batch(self, events: list[dict[str, Any]]) -> list[list[str]] | None:
        """Evaluate a batch of event dicts in Rust; returns None if fallback is needed."""
        if self._compiled is None:
            return None
        try:
            events_json = json.dumps(events)
            return list(self._compiled.evaluate_batch_json(events_json))
        except Exception as exc:
            logger.warning(
                "rust_rule_eval_fallback_to_python",
                error=sanitize_exception_message(exc),
            )
            return None


def regex_validate_safe_rust(pattern: str) -> bool | None:
    """Validate regex pattern with Rust's linear-time engine; None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    return bool(_rust_ext.regex_validate_safe(pattern))


def regex_is_match_safe_rust(pattern: str, text: str) -> bool | None:
    """Evaluate a regex match using Rust's finite-automaton engine; None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    return bool(_rust_ext.regex_is_match_safe(pattern, text))


def redact_dict_fast(data: dict[str, Any]) -> dict[str, Any] | None:
    """Redact and sanitize an event dict using Rust if active; returns None for fallback."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    try:
        out_json = _rust_ext.redact_and_sanitize_json(json.dumps(data))
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.warning("rust_redact_fallback_to_python", error=sanitize_exception_message(exc))
        return None


def analyze_forensic_bytes_rust(raw_bytes: bytes, filename: str) -> dict[str, Any] | None:
    """Run memory-safe Rust static forensic analysis; returns None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    try:
        out_json = _rust_ext.analyze_forensic_bytes_json(raw_bytes, filename)
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.warning(
            "rust_forensics_fallback_to_python",
            error=sanitize_exception_message(exc),
        )
        return None


def compute_merkle_root_rust(leaves: list[str]) -> str | None:
    """Compute SHA-256 Merkle root in Rust; returns None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    try:
        return str(_rust_ext.compute_merkle_root_hex(leaves))
    except Exception as exc:
        logger.warning("rust_merkle_fallback_to_python", error=sanitize_exception_message(exc))
        return None


def normalize_events_batch_rust(
    events: list[dict[str, Any]], *, default_source_name: str, default_ts_iso: str
) -> list[dict[str, Any]] | None:
    """Normalize a batch of raw events via Rust ECS engine; returns None for fallback."""
    if not is_rust_engine_active() or _rust_ext is None or not hasattr(
        _rust_ext, "normalize_events_batch_json"
    ):
        return None
    try:
        out_json = _rust_ext.normalize_events_batch_json(
            json.dumps(events), default_source_name, default_ts_iso
        )
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, list) else None
    except Exception as exc:
        logger.warning("rust_normalize_fallback_to_python", error=sanitize_exception_message(exc))
        return None


def correlate_events_batch_rust(
    events: list[dict[str, Any]], *, window_seconds: int = 1800
) -> dict[str, Any] | None:
    """Run bounded-memory sliding-window correlation in Rust; returns None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None or not hasattr(
        _rust_ext, "correlate_events_batch_json"
    ):
        return None
    try:
        out_json = _rust_ext.correlate_events_batch_json(json.dumps(events), window_seconds)
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.warning("rust_correlate_fallback_to_python", error=sanitize_exception_message(exc))
        return None


def verify_audit_chain_full_rust(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Verify hash links + full canonical SHA-256 audit payloads in Rust."""
    if not is_rust_engine_active() or _rust_ext is None or not hasattr(
        _rust_ext, "verify_audit_chain_full_json"
    ):
        return None
    try:
        out_json = _rust_ext.verify_audit_chain_full_json(json.dumps(entries))
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.warning("rust_audit_verify_fallback", error=sanitize_exception_message(exc))
        return None


def sha256_file_rust(file_path: str, *, max_bytes: int = 64 * 1024 * 1024) -> str | None:
    """Stream-hash a file via Rust without loading whole contents in Python memory."""
    if not is_rust_engine_active() or _rust_ext is None or not hasattr(
        _rust_ext, "sha256_file_hex"
    ):
        return None
    try:
        return str(_rust_ext.sha256_file_hex(file_path, max_bytes))
    except Exception as exc:
        logger.warning("rust_sha256_file_fallback", error=sanitize_exception_message(exc))
        return None


def verify_ed25519_sig_rust(pub_pem: str, message: bytes, sig_b64: str) -> bool | None:
    """Verify Ed25519 signature in Rust; returns None if unavailable."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    try:
        return bool(_rust_ext.verify_ed25519_sig(pub_pem, message, sig_b64))
    except Exception as exc:
        logger.warning("rust_ed25519_fallback_to_python", error=sanitize_exception_message(exc))
        return None
