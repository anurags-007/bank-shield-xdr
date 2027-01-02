"""OCSF v1.3-aligned Python/Rust normalization helper preserving ECS v2.0 compatibility."""

from __future__ import annotations

import json
from typing import Any

from app.core.logging import get_logger, sanitize_exception_message

logger = get_logger("bankshield.siem.ocsf")

OCSF_VERSION = "1.3.0"

try:
    import bankshield_rust_engine as _rust_ext  # type: ignore[import-not-found]
except Exception:
    _rust_ext = None


def _severity_id(sev: str) -> int:
    return {"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}.get(sev.upper(), 1)


def map_ocsf_classification(
    source_type: str, event_type: str, category: str
) -> tuple[int, str, int, str]:
    st = (source_type or "generic_json").lower()
    et = (event_type or "").lower()
    cat = (category or "").upper()
    if st in {"linux_auth", "auth_log", "identity_provider"}:
        return 3, "Identity & Access Management", 3002, "Authentication"
    if st == "dns_log":
        return 4, "Network Activity", 4003, "DNS Activity"
    if st in {"suricata_eve", "zeek_json", "firewall_log", "network_ids"}:
        if "alert" in et or "intrusion" in et or cat == "IDS":
            return 2, "Findings", 2004, "Detection Finding"
        return 4, "Network Activity", 4001, "Network Activity"
    if st in {"sysmon", "linux_auditd"}:
        if "net" in et or "connect" in et:
            return 4, "Network Activity", 4001, "Network Activity"
        return 1, "System Activity", 1007, "Process Activity"
    if st == "windows_event_log":
        if "logon" in et or "4624" in et or "4625" in et:
            return 3, "Identity & Access Management", 3002, "Authentication"
        return 2, "Findings", 2001, "Security Finding"
    if st == "api_gateway":
        return 6, "Application Activity", 6003, "API Activity"
    if st in {
        "banking_app",
        "transaction_engine",
        "maker_checker",
        "ledger_engine",
        "employee_activity",
        "admin_audit",
        "banking_audit",
    }:
        if "role" in et or "account" in et or "user" in et:
            return 3, "Identity & Access Management", 3005, "Account Change"
        return 6, "Application Activity", 6003, "API Activity"
    return 2, "Findings", 2001, "Security Finding"


def enrich_normalized_with_ocsf(norm: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical OCSF v1.3 fields onto a normalized event dict."""
    if norm.get("ocsf_json"):
        return norm
    cat_uid, cat_name, class_uid, class_name = map_ocsf_classification(
        str(norm.get("source_type", "generic_json")),
        str(norm.get("event_type", "GENERIC_EVENT")),
        str(norm.get("category", "SECURITY")),
    )
    occ = norm.get("occurred_at")
    occ_iso = occ.isoformat() if hasattr(occ, "isoformat") else str(occ or "")
    sev = str(norm.get("severity", "INFO")).upper()
    org_id = str(norm.get("org_id") or "default-org")
    agent_id = norm.get("agent_id")
    ocsf_doc = {
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "BANK-SHIELD XDR",
                "vendor_name": "BANK-SHIELD",
                "feature": {"name": norm.get("source_type", "generic_json")},
            },
            "log_name": norm.get("source_name", "bankshield-core"),
            "uid": norm.get("dedup_hash", ""),
        },
        "category_uid": cat_uid,
        "category_name": cat_name,
        "class_uid": class_uid,
        "class_name": class_name,
        "activity_id": 2 if norm.get("event_outcome") == "FAILURE" else 1,
        "activity_name": norm.get("event_action") or norm.get("event_type", "EVENT"),
        "severity_id": _severity_id(sev),
        "severity": sev,
        "time": occ_iso,
        "status": norm.get("event_outcome", "UNKNOWN"),
        "cloud": {"org_uid": org_id},
        "device": {"uid": agent_id, "hostname": norm.get("hostname")},
        "src_endpoint": {"ip": norm.get("ip_address", "127.0.0.1")},
        "dst_endpoint": {"ip": norm.get("destination_ip")},
        "actor": {"user": {"uid": norm.get("actor_user_id")}},
        "process": {"name": norm.get("process_name")},
    }
    norm["ocsf_class_uid"] = class_uid
    norm["ocsf_category_uid"] = cat_uid
    norm["ocsf_version"] = OCSF_VERSION
    norm["ocsf_json"] = json.dumps(ocsf_doc, separators=(",", ":"), default=str)
    return norm


def normalize_ocsf_batch_rust_or_py(
    raw_events: list[dict[str, Any]],
    *,
    default_source_name: str = "external-collector",
    default_occurred_at_iso: str = "",
) -> list[dict[str, Any]] | None:
    """Delegate OCSF batch normalization to Rust v2.2 when active; returns None for fallback."""
    if _rust_ext is None or not hasattr(_rust_ext, "normalize_ocsf_events_batch_json"):
        return None
    try:
        out_json = _rust_ext.normalize_ocsf_events_batch_json(
            json.dumps(raw_events, default=str),
            default_source_name,
            default_occurred_at_iso,
        )
        parsed = json.loads(out_json)
        return parsed if isinstance(parsed, list) else None
    except Exception as exc:
        logger.warning("rust_ocsf_fallback_to_py", error=sanitize_exception_message(exc))
        return None
