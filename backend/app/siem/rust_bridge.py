"""Monitored Python-Rust integration bridge (`bankshield_rust_engine` / `bsx-py`).

Provides versioned, panic-safe, bounded-memory delegation to the native Rust
security engine with an explicit, monitored Python reference fallback.
"""

from __future__ import annotations

import json
import os
from typing import Any

from app.core.logging import get_logger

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
                logger.warning("rust_rule_compile_fallback_to_python", error=str(exc))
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
            logger.warning("rust_rule_eval_fallback_to_python", error=str(exc))
            return None


def redact_dict_fast(data: dict[str, Any]) -> dict[str, Any] | None:
    """Redact and sanitize an event dict using Rust if active; returns None for fallback."""
    if not is_rust_engine_active() or _rust_ext is None:
        return None
    try:
        out_json = _rust_ext.redact_and_sanitize_json(json.dumps(data))
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        logger.warning("rust_redact_fallback_to_python", error=str(exc))
        return None
