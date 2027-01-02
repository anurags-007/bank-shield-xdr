"""ECS/OCSF-inspired SIEM Event Normalization Engine with sensitive data redaction."""

import json
import re
from datetime import UTC, datetime
from typing import Any

from app.core.security import canonical_sha256, utc_now

SUPPORTED_SOURCE_TYPES = frozenset(
    {
        "banking_app",
        "banking_audit",
        "auth_log",
        "linux_auth",
        "identity_provider",
        "transaction_engine",
        "maker_checker",
        "ledger_engine",
        "employee_activity",
        "admin_audit",
        "api_gateway",
        "linux_auditd",
        "windows_event_log",
        "sysmon",
        "wazuh_json",
        "suricata_eve",
        "zeek_json",
        "syslog",
        "generic_json",
        "network_ids",
        "dns_log",
        "firewall_log",
    }
)

SEVERITY_MAP = {
    "0": "INFO",
    "1": "INFO",
    "2": "INFO",
    "3": "LOW",
    "4": "LOW",
    "5": "MEDIUM",
    "6": "MEDIUM",
    "7": "HIGH",
    "8": "HIGH",
    "9": "CRITICAL",
    "10": "CRITICAL",
    "INFORMATIONAL": "INFO",
    "INFO": "INFO",
    "LOW": "LOW",
    "MEDIUM": "MEDIUM",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "ALERT": "CRITICAL",
}

SENSITIVE_FIELD_PATTERNS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "mfa_secret",
    "totp",
    "pin",
    "cvv",
    "card_number",
    "aadhaar",
)

_CONTROL_CHAR_RE = re.compile(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]")


def sanitize_text(val: str, max_len: int = 255) -> str:
    """Prevent log injection by stripping control characters and bounding length."""
    cleaned = _CONTROL_CHAR_RE.sub(" ", val).strip()
    return cleaned[:max_len]


def redact_sensitive_dict(data: Any, depth: int = 0) -> Any:
    """Recursively redact sensitive keys in event metadata (bounded recursion)."""
    if depth > 6:
        return "[DEPTH_LIMIT]"
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if any(pat in key_lower for pat in SENSITIVE_FIELD_PATTERNS):
                out[str(k)] = "[REDACTED]"
            else:
                out[str(k)] = redact_sensitive_dict(v, depth + 1)
        return out
    if isinstance(data, list):
        return [redact_sensitive_dict(item, depth + 1) for item in data[:100]]
    if isinstance(data, str):
        return sanitize_text(data, max_len=1000)
    return data


def parse_utc_timestamp(raw_ts: Any) -> datetime:
    """Normalize ISO-8601 strings, epoch ints/floats, or datetimes into UTC."""
    if raw_ts is None:
        return utc_now()
    if isinstance(raw_ts, datetime):
        return raw_ts.astimezone(UTC) if raw_ts.tzinfo else raw_ts.replace(tzinfo=UTC)
    if isinstance(raw_ts, int | float):
        return datetime.fromtimestamp(float(raw_ts), tz=UTC)
    if isinstance(raw_ts, str):
        text = raw_ts.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    raise ValueError(f"Unsupported timestamp format: {type(raw_ts).__name__}")


def normalize_severity(raw_sev: Any) -> str:
    if raw_sev is None:
        return "INFO"
    key = str(raw_sev).strip().upper()
    return SEVERITY_MAP.get(key, "MEDIUM")


def _extract_source_specific_fields(source_type: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Map Wazuh JSON, Suricata EVE, Zeek JSON, Linux auditd, Windows Event Log, or Syslog."""
    if source_type == "wazuh_json":
        rule = raw.get("rule") or {}
        agent = raw.get("agent") or {}
        data = raw.get("data") or {}
        groups = rule.get("groups") or []
        return {
            "event_type": sanitize_text(
                str(raw.get("event_type") or f"WAZUH_RULE_{rule.get('id', 'GENERIC')}"), 80
            ),
            "category": sanitize_text(str(groups[0]).upper() if groups else "ENDPOINT", 32),
            "severity": normalize_severity(rule.get("level")),
            "summary": sanitize_text(
                str(rule.get("description") or raw.get("full_log") or "Wazuh alert")
            ),
            "ip_address": sanitize_text(
                str(data.get("srcip") or agent.get("ip") or "127.0.0.1"), 64
            ),
            "destination_ip": sanitize_text(str(data.get("dstip") or ""), 64) or None,
            "hostname": sanitize_text(str(agent.get("name") or ""), 120) or None,
            "rule_id": sanitize_text(str(rule.get("id") or ""), 64) or None,
            "event_action": sanitize_text(str(rule.get("description") or "wazuh_alert"), 80),
            "occurred_at": raw.get("timestamp"),
        }

    if source_type == "suricata_eve":
        alert = raw.get("alert") or {}
        dns = raw.get("dns") or {}
        evt_kind = str(raw.get("event_type") or "network").upper()
        sig = alert.get("signature") or (
            f"DNS query {dns.get('rrname')}" if dns else f"Suricata {evt_kind}"
        )
        sev_num = alert.get("severity")
        sev = "HIGH" if sev_num == 1 else ("MEDIUM" if sev_num == 2 else "LOW")
        return {
            "event_type": sanitize_text(f"SURICATA_{evt_kind}", 80),
            "category": "NETWORK",
            "severity": normalize_severity(raw.get("severity") or sev),
            "summary": sanitize_text(str(sig)),
            "ip_address": sanitize_text(str(raw.get("src_ip") or "127.0.0.1"), 64),
            "destination_ip": sanitize_text(str(raw.get("dest_ip") or ""), 64) or None,
            "event_action": sanitize_text(evt_kind.lower(), 80),
            "rule_id": sanitize_text(str(alert.get("signature_id") or ""), 64) or None,
            "occurred_at": raw.get("timestamp"),
        }

    if source_type == "zeek_json":
        return {
            "event_type": sanitize_text(str(raw.get("event_type") or "ZEEK_CONN"), 80),
            "category": "NETWORK",
            "severity": normalize_severity(raw.get("severity") or "INFO"),
            "summary": sanitize_text(
                str(
                    raw.get("summary")
                    or (
                        f"Zeek {raw.get('proto', 'tcp')} flow "
                        f"{raw.get('id.orig_h', '')} -> {raw.get('id.resp_h', '')}"
                    )
                )
            ),
            "ip_address": sanitize_text(
                str(raw.get("id.orig_h") or raw.get("ip_address") or "127.0.0.1"), 64
            ),
            "destination_ip": sanitize_text(str(raw.get("id.resp_h") or ""), 64) or None,
            "event_action": sanitize_text(str(raw.get("service") or "network_flow"), 80),
            "occurred_at": raw.get("ts") or raw.get("timestamp"),
        }

    if source_type == "windows_event_log":
        eid = raw.get("EventID") or raw.get("event_id") or "0"
        return {
            "event_type": sanitize_text(str(raw.get("event_type") or f"WIN_EVENT_{eid}"), 80),
            "category": sanitize_text(str(raw.get("category") or "ENDPOINT"), 32),
            "severity": normalize_severity(raw.get("Level") or raw.get("severity") or "MEDIUM"),
            "summary": sanitize_text(
                str(raw.get("Message") or raw.get("summary") or f"Windows Event {eid}")
            ),
            "hostname": sanitize_text(str(raw.get("Computer") or raw.get("hostname") or ""), 120)
            or None,
            "process_name": sanitize_text(str(raw.get("ProcessName") or ""), 120) or None,
            "ip_address": sanitize_text(
                str(raw.get("IpAddress") or raw.get("ip_address") or "127.0.0.1"), 64
            ),
            "occurred_at": raw.get("TimeCreated") or raw.get("timestamp"),
        }

    if source_type == "linux_auditd":
        return {
            "event_type": sanitize_text(
                str(raw.get("event_type") or f"AUDITD_{raw.get('type', 'SYSCALL')}"), 80
            ),
            "category": sanitize_text(str(raw.get("category") or "ENDPOINT"), 32),
            "severity": normalize_severity(raw.get("severity") or "MEDIUM"),
            "summary": sanitize_text(
                str(
                    raw.get("summary")
                    or f"auditd {raw.get('syscall', 'exec')} exe={raw.get('exe', '')}"
                )
            ),
            "hostname": sanitize_text(str(raw.get("node") or raw.get("hostname") or ""), 120)
            or None,
            "process_name": sanitize_text(str(raw.get("comm") or raw.get("exe") or ""), 120)
            or None,
            "ip_address": sanitize_text(
                str(raw.get("addr") or raw.get("ip_address") or "127.0.0.1"), 64
            ),
            "occurred_at": raw.get("timestamp"),
        }

    return {}


def normalize_event(
    raw: dict[str, Any], *, default_source_name: str = "external-collector"
) -> dict[str, Any]:
    """Normalize an inbound raw event dict into schema_version 2.0 dictionary."""
    if not isinstance(raw, dict):
        raise ValueError("Event payload must be a JSON object.")

    source_type = sanitize_text(str(raw.get("source_type") or "generic_json").lower(), 48)
    if source_type not in SUPPORTED_SOURCE_TYPES:
        raise ValueError(f"Unsupported source_type '{source_type}'.")

    source_name = sanitize_text(str(raw.get("source_name") or default_source_name), 100)
    mapped = _extract_source_specific_fields(source_type, raw)

    event_type = sanitize_text(str(mapped.get("event_type") or raw.get("event_type") or ""), 80)
    if not event_type:
        raise ValueError("Missing required field: event_type.")

    summary = sanitize_text(str(mapped.get("summary") or raw.get("summary") or event_type), 255)
    category = sanitize_text(
        str(mapped.get("category") or raw.get("category") or "SECURITY").upper(), 32
    )
    severity = normalize_severity(mapped.get("severity") or raw.get("severity") or "INFO")

    raw_ts = (
        mapped.get("occurred_at")
        or raw.get("occurred_at")
        or raw.get("event_timestamp")
        or raw.get("timestamp")
    )
    occurred_at = parse_utc_timestamp(raw_ts)
    ingestion_ts = utc_now()

    ip_address = sanitize_text(
        str(
            mapped.get("ip_address") or raw.get("source_ip") or raw.get("ip_address") or "127.0.0.1"
        ),
        64,
    )
    destination_ip = mapped.get("destination_ip") or raw.get("destination_ip")
    if destination_ip:
        destination_ip = sanitize_text(str(destination_ip), 64)

    outcome = sanitize_text(
        str(raw.get("event_outcome") or raw.get("outcome") or "UNKNOWN").upper(), 24
    )
    action = sanitize_text(
        str(mapped.get("event_action") or raw.get("event_action") or event_type.lower()), 80
    )
    correlation_id = sanitize_text(str(raw.get("correlation_id") or "ingested"), 64)

    metadata_raw = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    # Preserve extra top-level attributes in sanitized metadata
    extra_meta = {
        k: v
        for k, v in raw.items()
        if k
        not in {
            "event_type",
            "category",
            "severity",
            "summary",
            "occurred_at",
            "event_timestamp",
            "timestamp",
            "source_type",
            "source_name",
            "ip_address",
            "source_ip",
            "destination_ip",
            "correlation_id",
            "metadata",
        }
    }
    merged_meta = redact_sensitive_dict({**extra_meta, **metadata_raw})

    org_id = sanitize_text(str(raw.get("org_id") or "default-org"), 64) or "default-org"
    agent_id = (
        sanitize_text(str(raw["agent_id"]), 64) if raw.get("agent_id") else None
    )
    raw_hash = canonical_sha256(raw)
    dedup_hash = canonical_sha256(
        {
            "org_id": org_id,
            "source_type": source_type,
            "source_name": source_name,
            "event_type": event_type,
            "occurred_at": occurred_at.isoformat(),
            "ip_address": ip_address,
            "actor_user_id": raw.get("actor_user_id") or raw.get("user_id"),
            "transaction_id": raw.get("transaction_id"),
            "summary": summary,
            "correlation_id": correlation_id,
        }
    )

    from app.siem.ocsf import enrich_normalized_with_ocsf

    base_out = {
        "schema_version": "2.2-ocsf",
        "org_id": org_id,
        "agent_id": agent_id,
        "event_type": event_type,
        "category": category,
        "severity": severity,
        "actor_user_id": raw.get("actor_user_id") or raw.get("user_id"),
        "customer_id": raw.get("customer_id"),
        "bank_account_id": raw.get("bank_account_id") or raw.get("account_id"),
        "transaction_id": raw.get("transaction_id"),
        "device_id": raw.get("device_id"),
        "ip_address": ip_address,
        "destination_ip": destination_ip,
        "employee_id": raw.get("employee_id"),
        "session_id": raw.get("session_id"),
        "hostname": mapped.get("hostname") or raw.get("hostname"),
        "process_name": mapped.get("process_name") or raw.get("process_name"),
        "rule_id": mapped.get("rule_id") or raw.get("rule_id"),
        "correlation_id": correlation_id,
        "summary": summary,
        "metadata": merged_meta,
        "metadata_json": json.dumps(
            merged_meta, sort_keys=True, separators=(",", ":"), default=str
        ),
        "source_type": source_type,
        "source_name": source_name,
        "event_action": action,
        "event_outcome": outcome,
        "ingestion_timestamp": ingestion_ts,
        "occurred_at": occurred_at,
        "is_synthetic": bool(raw.get("is_synthetic", True)),
        "synthetic_label": raw.get("synthetic_label"),
        "dedup_hash": dedup_hash,
        "raw_event_reference": f"sha256:{raw_hash}",
    }
    return enrich_normalized_with_ocsf(base_out)
