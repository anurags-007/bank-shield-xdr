#![forbid(unsafe_code)]
//! OCSF v1.3-aligned telemetry normalization preserving v2.0/v2.1 ECS fields,
//! source provenance, timestamps, agent identity, and organization isolation.

use serde_json::{json, Value};

use crate::{normalization::normalize_event_value, sanitize_text, BsxError};

pub const OCSF_VERSION: &str = "1.3.0";

fn severity_to_ocsf_id(sev: &str) -> u8 {
    match sev {
        "INFO" => 1,
        "LOW" => 2,
        "MEDIUM" => 3,
        "HIGH" => 4,
        "CRITICAL" => 5,
        _ => 1,
    }
}

fn map_ocsf_class(
    source_type: &str,
    event_type: &str,
    category: &str,
) -> (u32, &'static str, u32, &'static str) {
    let et_low = event_type.to_lowercase();
    match source_type {
        "linux_auth" | "auth_log" | "identity_provider" => {
            (3, "Identity & Access Management", 3002, "Authentication")
        }
        "dns_log" => (4, "Network Activity", 4003, "DNS Activity"),
        "suricata_eve" | "zeek_json" | "firewall_log" | "network_ids" => {
            if et_low.contains("alert") || et_low.contains("intrusion") || category == "IDS" {
                (2, "Findings", 2004, "Detection Finding")
            } else {
                (4, "Network Activity", 4001, "Network Activity")
            }
        }
        "sysmon" | "linux_auditd" => {
            if et_low.contains("net") || et_low.contains("connect") {
                (4, "Network Activity", 4001, "Network Activity")
            } else {
                (1, "System Activity", 1007, "Process Activity")
            }
        }
        "windows_event_log" => {
            if et_low.contains("logon") || et_low.contains("4624") || et_low.contains("4625") {
                (3, "Identity & Access Management", 3002, "Authentication")
            } else {
                (2, "Findings", 2001, "Security Finding")
            }
        }
        "wazuh_json" => (2, "Findings", 2001, "Security Finding"),
        "api_gateway" => (6, "Application Activity", 6003, "API Activity"),
        "banking_app" | "transaction_engine" | "maker_checker" | "ledger_engine"
        | "employee_activity" | "admin_audit" | "banking_audit" => {
            if et_low.contains("role") || et_low.contains("account") || et_low.contains("user") {
                (3, "Identity & Access Management", 3005, "Account Change")
            } else {
                (6, "Application Activity", 6003, "API Activity")
            }
        }
        _ => (2, "Findings", 2001, "Security Finding"),
    }
}

/// Normalize a raw event JSON value into an OCSF v1.3-aligned record while retaining full backward compatibility.
pub fn normalize_ocsf_event_value(
    raw: &Value,
    default_source_name: &str,
    default_occurred_at_iso: &str,
) -> Result<Value, BsxError> {
    let base = normalize_event_value(raw, default_source_name, default_occurred_at_iso)?;
    let obj = base
        .as_object()
        .ok_or_else(|| BsxError::RuleParse("Normalized payload is not a JSON object".into()))?;

    let source_type = obj
        .get("source_type")
        .and_then(|v| v.as_str())
        .unwrap_or("generic_json");
    let source_name = obj
        .get("source_name")
        .and_then(|v| v.as_str())
        .unwrap_or(default_source_name);
    let event_type = obj
        .get("event_type")
        .and_then(|v| v.as_str())
        .unwrap_or("GENERIC_EVENT");
    let category = obj
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("SECURITY");
    let severity = obj
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or("INFO");
    let org_id = obj
        .get("org_id")
        .and_then(|v| v.as_str())
        .unwrap_or("default-org");
    let agent_id = obj.get("agent_id").and_then(|v| v.as_str());
    let ip_address = obj
        .get("ip_address")
        .and_then(|v| v.as_str())
        .unwrap_or("127.0.0.1");
    let dst_ip = obj.get("destination_ip").and_then(|v| v.as_str());
    let hostname = obj.get("hostname").and_then(|v| v.as_str());
    let proc_name = obj.get("process_name").and_then(|v| v.as_str());
    let occurred_at = obj
        .get("occurred_at")
        .and_then(|v| v.as_str())
        .unwrap_or(default_occurred_at_iso);
    let actor_uid = raw
        .get("actor_user_id")
        .or_else(|| raw.get("user"))
        .and_then(|v| v.as_str())
        .map(|s| sanitize_text(s, 64));

    let (cat_uid, cat_name, class_uid, class_name) =
        map_ocsf_class(source_type, event_type, category);
    let severity_id = severity_to_ocsf_id(severity);
    let status_code = obj
        .get("event_outcome")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN");
    let activity_id = if status_code == "FAILURE" { 2 } else { 1 };

    let mut out = base.clone();
    if let Some(m) = out.as_object_mut() {
        m.insert("schema_version".into(), json!("2.2-ocsf"));
        m.insert(
            "ocsf".into(),
            json!({
                "metadata": {
                    "version": OCSF_VERSION,
                    "product": {
                        "name": "BANK-SHIELD XDR",
                        "vendor_name": "BANK-SHIELD",
                        "feature": { "name": source_type }
                    },
                    "log_name": source_name,
                    "uid": obj.get("dedup_hash").cloned().unwrap_or(json!(""))
                },
                "category_uid": cat_uid,
                "category_name": cat_name,
                "class_uid": class_uid,
                "class_name": class_name,
                "activity_id": activity_id,
                "activity_name": obj.get("event_action").cloned().unwrap_or(json!(event_type)),
                "severity_id": severity_id,
                "severity": severity,
                "time": occurred_at,
                "status": status_code,
                "cloud": { "org_uid": org_id },
                "device": {
                    "uid": agent_id,
                    "hostname": hostname
                },
                "src_endpoint": { "ip": ip_address },
                "dst_endpoint": { "ip": dst_ip },
                "actor": { "user": { "uid": actor_uid } },
                "process": { "name": proc_name }
            }),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_required_sources_to_ocsf_and_preserves_legacy_fields() {
        let sources = [
            ("windows_event_log", 2001u64),
            ("sysmon", 1007u64),
            ("linux_auth", 3002u64),
            ("linux_auditd", 1007u64),
            ("wazuh_json", 2001u64),
            ("suricata_eve", 4001u64),
            ("zeek_json", 4001u64),
            ("firewall_log", 4001u64),
            ("dns_log", 4003u64),
            ("identity_provider", 3002u64),
            ("banking_audit", 6003u64),
        ];
        for (src, expected_class) in sources {
            let raw = json!({
                "org_id": "org-bank-1",
                "agent_id": "ag-01",
                "source_type": src,
                "source_name": "unit-src",
                "event_type": "TEST_EVT",
                "severity": "HIGH",
                "summary": "OCSF coverage check",
                "metadata": {"password": "must_redact_secret"}
            });
            let norm = normalize_ocsf_event_value(&raw, "fallback", "2027-01-02T00:00:00Z")
                .expect("normalize");
            assert_eq!(norm["schema_version"], "2.2-ocsf");
            assert_eq!(norm["org_id"], "org-bank-1");
            assert_eq!(norm["agent_id"], "ag-01");
            assert_eq!(norm["ocsf"]["metadata"]["version"], "1.3.0");
            assert_eq!(norm["ocsf"]["class_uid"], expected_class);
            assert_eq!(norm["ocsf"]["cloud"]["org_uid"], "org-bank-1");
            assert_eq!(norm["metadata"]["password"], "[REDACTED]");
        }
    }
}
