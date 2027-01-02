use serde_json::{json, Map, Value};
use std::collections::HashSet;

use crate::{redact_sensitive_value, sanitize_text, sha256_hex, BsxError};

pub fn supported_source_types() -> HashSet<&'static str> {
    [
        "banking_app",
        "auth_log",
        "transaction_engine",
        "maker_checker",
        "ledger_engine",
        "employee_activity",
        "admin_audit",
        "api_gateway",
        "linux_auth",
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
        "identity_provider",
        "banking_audit",
    ]
    .into_iter()
    .collect()
}

pub fn normalize_severity_str(raw: Option<&Value>) -> &'static str {
    let Some(v) = raw else { return "INFO" };
    let key = match v {
        Value::String(s) => s.trim().to_uppercase(),
        Value::Number(n) => n.to_string(),
        _ => v.to_string().trim().to_uppercase(),
    };
    match key.as_str() {
        "0" | "1" | "2" | "INFORMATIONAL" | "INFO" => "INFO",
        "3" | "4" | "LOW" => "LOW",
        "5" | "6" | "MEDIUM" | "WARN" | "WARNING" => "MEDIUM",
        "7" | "8" | "HIGH" | "ERROR" => "HIGH",
        "9" | "10" | "CRITICAL" | "CRIT" | "ALERT" => "CRITICAL",
        _ => "MEDIUM",
    }
}

fn val_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(|v| v.as_str())
}

/// Normalize a single raw event JSON object into ECS-aligned schema v2.0 with redaction and SHA-256 dedupe hash.
pub fn normalize_event_value(
    raw: &Value,
    default_source_name: &str,
    default_occurred_at_iso: &str,
) -> Result<Value, BsxError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| BsxError::RuleParse("Event payload must be a JSON object.".into()))?;
    let source_type_raw = val_str(obj, "source_type")
        .unwrap_or("generic_json")
        .to_lowercase();
    let source_type = sanitize_text(&source_type_raw, 48);
    let supported = supported_source_types();
    if !supported.contains(source_type.as_str()) {
        return Err(BsxError::RuleParse(format!(
            "Unsupported source_type '{source_type}'."
        )));
    }

    let source_name = sanitize_text(
        val_str(obj, "source_name").unwrap_or(default_source_name),
        100,
    );

    let mut mapped_evt_type: Option<String> = None;
    let mut mapped_cat: Option<String> = None;
    let mut mapped_sev: Option<String> = None;
    let mut mapped_sum: Option<String> = None;
    let mut mapped_ip: Option<String> = None;
    let mut mapped_dst_ip: Option<String> = None;
    let mut mapped_host: Option<String> = None;
    let mut mapped_proc: Option<String> = None;
    let mut mapped_rule: Option<String> = None;
    let mut mapped_action: Option<String> = None;
    let mut mapped_ts: Option<String> = None;

    match source_type.as_str() {
        "windows_event_log" => {
            let eid = obj
                .get("EventID")
                .or_else(|| obj.get("event_id"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    _ => v.to_string(),
                })
                .unwrap_or_else(|| "0".into());
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or(&format!("WIN_EVENT_{eid}")),
                80,
            ));
            mapped_cat = Some(sanitize_text(
                &val_str(obj, "category")
                    .unwrap_or("ENDPOINT")
                    .to_uppercase(),
                32,
            ));
            mapped_sev = Some(
                normalize_severity_str(
                    obj.get("Level")
                        .or_else(|| obj.get("severity"))
                        .or(Some(&Value::String("MEDIUM".into()))),
                )
                .to_string(),
            );
            mapped_sum = Some(sanitize_text(
                val_str(obj, "Message")
                    .or_else(|| val_str(obj, "summary"))
                    .unwrap_or(&format!("Windows Event {eid}")),
                255,
            ));
            mapped_host = val_str(obj, "Computer")
                .or_else(|| val_str(obj, "hostname"))
                .map(|s| sanitize_text(s, 120))
                .filter(|s| !s.is_empty());
            mapped_proc = val_str(obj, "ProcessName")
                .map(|s| sanitize_text(s, 120))
                .filter(|s| !s.is_empty());
            mapped_ip = Some(sanitize_text(
                val_str(obj, "IpAddress")
                    .or_else(|| val_str(obj, "ip_address"))
                    .unwrap_or("127.0.0.1"),
                64,
            ));
            mapped_ts = val_str(obj, "TimeCreated")
                .or_else(|| val_str(obj, "timestamp"))
                .map(|s| s.to_string());
        }
        "linux_auditd" => {
            let typ = val_str(obj, "type").unwrap_or("SYSCALL");
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or(&format!("AUDITD_{typ}")),
                80,
            ));
            mapped_cat = Some(sanitize_text(
                &val_str(obj, "category")
                    .unwrap_or("ENDPOINT")
                    .to_uppercase(),
                32,
            ));
            mapped_sev = Some(
                normalize_severity_str(
                    obj.get("severity")
                        .or(Some(&Value::String("MEDIUM".into()))),
                )
                .to_string(),
            );
            let sys_name = val_str(obj, "syscall").unwrap_or("exec");
            let exe = val_str(obj, "exe").unwrap_or("");
            mapped_sum = Some(sanitize_text(
                val_str(obj, "summary").unwrap_or(&format!("auditd {sys_name} exe={exe}")),
                255,
            ));
            mapped_host = val_str(obj, "node")
                .or_else(|| val_str(obj, "hostname"))
                .map(|s| sanitize_text(s, 120))
                .filter(|s| !s.is_empty());
            mapped_proc = val_str(obj, "comm")
                .or_else(|| val_str(obj, "exe"))
                .map(|s| sanitize_text(s, 120))
                .filter(|s| !s.is_empty());
            mapped_ip = Some(sanitize_text(
                val_str(obj, "addr")
                    .or_else(|| val_str(obj, "ip_address"))
                    .unwrap_or("127.0.0.1"),
                64,
            ));
        }
        "suricata_eve" => {
            let alert = obj.get("alert").and_then(|v| v.as_object());
            let dns = obj.get("dns").and_then(|v| v.as_object());
            let kind = val_str(obj, "event_type")
                .unwrap_or("network")
                .to_uppercase();
            mapped_evt_type = Some(sanitize_text(&format!("SURICATA_{kind}"), 80));
            mapped_cat = Some("NETWORK".into());
            let sig = alert
                .and_then(|a| val_str(a, "signature"))
                .map(|s| s.to_string())
                .or_else(|| {
                    dns.and_then(|d| val_str(d, "rrname"))
                        .map(|r| format!("DNS query {r}"))
                })
                .unwrap_or_else(|| format!("Suricata {kind}"));
            mapped_sum = Some(sanitize_text(&sig, 255));
            let sev_num = alert
                .and_then(|a| a.get("severity"))
                .and_then(|v| v.as_i64());
            let fallback_sev = match sev_num {
                Some(1) => "HIGH",
                Some(2) => "MEDIUM",
                _ => "LOW",
            };
            mapped_sev = Some(
                obj.get("severity")
                    .map(|v| normalize_severity_str(Some(v)))
                    .unwrap_or(fallback_sev)
                    .to_string(),
            );
            mapped_ip = Some(sanitize_text(
                val_str(obj, "src_ip").unwrap_or("127.0.0.1"),
                64,
            ));
            mapped_dst_ip = val_str(obj, "dest_ip")
                .map(|s| sanitize_text(s, 64))
                .filter(|s| !s.is_empty());
            mapped_rule = alert
                .and_then(|a| a.get("signature_id"))
                .map(|v| sanitize_text(&v.to_string(), 64))
                .filter(|s| !s.is_empty());
            mapped_action = Some(sanitize_text(&kind.to_lowercase(), 80));
        }
        "zeek_json" => {
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or("ZEEK_CONN"),
                80,
            ));
            mapped_cat = Some("NETWORK".into());
            mapped_sev = Some(
                normalize_severity_str(obj.get("severity").or(Some(&Value::String("INFO".into()))))
                    .to_string(),
            );
            let proto = val_str(obj, "proto").unwrap_or("tcp");
            let orig = val_str(obj, "id.orig_h").unwrap_or("");
            let resp = val_str(obj, "id.resp_h").unwrap_or("");
            mapped_sum = Some(sanitize_text(
                val_str(obj, "summary").unwrap_or(&format!("Zeek {proto} flow {orig} -> {resp}")),
                255,
            ));
            mapped_ip = Some(sanitize_text(
                val_str(obj, "id.orig_h")
                    .or_else(|| val_str(obj, "ip_address"))
                    .unwrap_or("127.0.0.1"),
                64,
            ));
            mapped_dst_ip = val_str(obj, "id.resp_h")
                .map(|s| sanitize_text(s, 64))
                .filter(|s| !s.is_empty());
            mapped_action = Some(sanitize_text(
                val_str(obj, "service").unwrap_or("network_flow"),
                80,
            ));
        }
        "wazuh_json" => {
            let rule = obj.get("rule").and_then(|v| v.as_object());
            let agent = obj.get("agent").and_then(|v| v.as_object());
            let data = obj.get("data").and_then(|v| v.as_object());
            let rid = rule
                .and_then(|r| r.get("id"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    _ => v.to_string(),
                })
                .unwrap_or_else(|| "GENERIC".into());
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or(&format!("WAZUH_RULE_{rid}")),
                80,
            ));
            let grp = rule
                .and_then(|r| r.get("groups"))
                .and_then(|g| g.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("ENDPOINT")
                .to_uppercase();
            mapped_cat = Some(sanitize_text(&grp, 32));
            mapped_sev = Some(
                normalize_severity_str(
                    rule.and_then(|r| r.get("level"))
                        .or_else(|| obj.get("severity")),
                )
                .to_string(),
            );
            mapped_sum = Some(sanitize_text(
                rule.and_then(|r| val_str(r, "description"))
                    .or_else(|| val_str(obj, "full_log"))
                    .unwrap_or("Wazuh alert"),
                255,
            ));
            mapped_ip = Some(sanitize_text(
                data.and_then(|d| val_str(d, "srcip"))
                    .or_else(|| agent.and_then(|a| val_str(a, "ip")))
                    .unwrap_or("127.0.0.1"),
                64,
            ));
            mapped_dst_ip = data
                .and_then(|d| val_str(d, "dstip"))
                .map(|s| sanitize_text(s, 64))
                .filter(|s| !s.is_empty());
            mapped_host = agent
                .and_then(|a| val_str(a, "name"))
                .map(|s| sanitize_text(s, 120))
                .filter(|s| !s.is_empty());
            mapped_rule = Some(sanitize_text(&rid, 64));
        }
        "sysmon" => {
            let eid = obj
                .get("EventID")
                .or_else(|| obj.get("event_id"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    _ => v.to_string(),
                })
                .unwrap_or_else(|| "1".into());
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or(&format!("SYSMON_EVENT_{eid}")),
                80,
            ));
            mapped_cat = Some(sanitize_text(
                &val_str(obj, "category")
                    .unwrap_or("ENDPOINT")
                    .to_uppercase(),
                32,
            ));
            mapped_proc = val_str(obj, "Image")
                .or_else(|| val_str(obj, "process_name"))
                .map(|s| sanitize_text(s, 120));
            mapped_host = val_str(obj, "Computer")
                .or_else(|| val_str(obj, "hostname"))
                .map(|s| sanitize_text(s, 120));
            mapped_sum = Some(sanitize_text(
                val_str(obj, "summary").unwrap_or(&format!("Sysmon EventID {eid}")),
                255,
            ));
        }
        "linux_auth" | "identity_provider" => {
            mapped_cat = Some("AUTH".into());
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or(if source_type == "identity_provider" {
                    "IDP_AUTH_EVENT"
                } else {
                    "LINUX_AUTH_EVENT"
                }),
                80,
            ));
            mapped_sum = Some(sanitize_text(
                val_str(obj, "summary").unwrap_or("Authentication telemetry event"),
                255,
            ));
        }
        "banking_audit" => {
            mapped_cat = Some("BANKING_AUDIT".into());
            mapped_evt_type = Some(sanitize_text(
                val_str(obj, "event_type").unwrap_or("BANKING_AUDIT_EVENT"),
                80,
            ));
            mapped_sum = Some(sanitize_text(
                val_str(obj, "summary").unwrap_or("Banking audit log event"),
                255,
            ));
        }
        _ => {}
    }

    let event_type = mapped_evt_type
        .unwrap_or_else(|| sanitize_text(val_str(obj, "event_type").unwrap_or(""), 80));
    if event_type.is_empty() {
        return Err(BsxError::RuleParse(
            "Missing required field: event_type.".into(),
        ));
    }
    let summary = mapped_sum
        .unwrap_or_else(|| sanitize_text(val_str(obj, "summary").unwrap_or(&event_type), 255));
    let category = mapped_cat.unwrap_or_else(|| {
        sanitize_text(
            &val_str(obj, "category")
                .unwrap_or("SECURITY")
                .to_uppercase(),
            32,
        )
    });
    let severity =
        mapped_sev.unwrap_or_else(|| normalize_severity_str(obj.get("severity")).to_string());
    let occurred_at = mapped_ts
        .or_else(|| {
            val_str(obj, "occurred_at")
                .or_else(|| val_str(obj, "timestamp_utc"))
                .or_else(|| val_str(obj, "timestamp"))
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| default_occurred_at_iso.to_string());
    let ip_address = mapped_ip.unwrap_or_else(|| {
        sanitize_text(
            val_str(obj, "source_ip")
                .or_else(|| val_str(obj, "ip_address"))
                .unwrap_or("127.0.0.1"),
            64,
        )
    });
    let destination_ip = mapped_dst_ip.or_else(|| {
        val_str(obj, "destination_ip")
            .map(|s| sanitize_text(s, 64))
            .filter(|s| !s.is_empty())
    });
    let hostname = mapped_host.or_else(|| {
        val_str(obj, "hostname")
            .map(|s| sanitize_text(s, 120))
            .filter(|s| !s.is_empty())
    });
    let process_name = mapped_proc.or_else(|| {
        val_str(obj, "process_name")
            .map(|s| sanitize_text(s, 120))
            .filter(|s| !s.is_empty())
    });
    let outcome = sanitize_text(
        &val_str(obj, "event_outcome")
            .or_else(|| val_str(obj, "outcome"))
            .unwrap_or("UNKNOWN")
            .to_uppercase(),
        24,
    );
    let action = mapped_action.unwrap_or_else(|| {
        sanitize_text(
            val_str(obj, "event_action").unwrap_or(&event_type.to_lowercase()),
            80,
        )
    });
    let correlation_id = sanitize_text(val_str(obj, "correlation_id").unwrap_or("ingested"), 64);

    let org_id = sanitize_text(val_str(obj, "org_id").unwrap_or("default-org"), 64);
    let agent_id = val_str(obj, "agent_id")
        .map(|s| sanitize_text(s, 64))
        .filter(|s| !s.is_empty());

    let meta_in = obj.get("metadata").cloned().unwrap_or_else(|| json!({}));
    let metadata = redact_sensitive_value(&meta_in, 0);

    let dedup_input = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        org_id,
        source_type,
        event_type,
        ip_address,
        occurred_at,
        summary,
        val_str(obj, "event_id").unwrap_or("")
    );
    let dedup_hash = sha256_hex(dedup_input.as_bytes());

    Ok(json!({
        "schema_version": "2.0",
        "org_id": org_id,
        "agent_id": agent_id,
        "source_type": source_type,
        "source_name": source_name,
        "event_type": event_type,
        "category": category,
        "severity": severity,
        "ip_address": ip_address,
        "destination_ip": destination_ip,
        "hostname": hostname,
        "process_name": process_name,
        "rule_id": mapped_rule,
        "event_action": action,
        "event_outcome": outcome,
        "correlation_id": correlation_id,
        "occurred_at": occurred_at,
        "summary": summary,
        "metadata": metadata,
        "dedup_hash": dedup_hash,
    }))
}
