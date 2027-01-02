use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};

use crate::sha256_hex;

pub const MAX_TRACKED_KEYS: usize = 10_000;
pub const MAX_ITEMS_PER_BUCKET: usize = 128;

#[derive(Debug, Clone, Deserialize)]
pub struct CorrInputEvent {
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default)]
    pub destination_ip: Option<String>,
    #[serde(default)]
    pub destination_port: Option<u16>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub timestamp_epoch_s: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelatedDetection {
    pub rule_code: String,
    pub title: String,
    pub severity: String,
    pub entity_key: String,
    pub fingerprint: String,
    pub matched_event_ids: Vec<String>,
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatefulBatchResult {
    pub processed: usize,
    pub detections: Vec<CorrelatedDetection>,
    pub tracked_buckets: usize,
}

/// Deterministic alert fingerprint for bounded alert deduplication across Rust and Python.
pub fn compute_alert_fingerprint(
    rule_code: &str,
    entity_key: &str,
    severity: &str,
    window_bucket: i64,
) -> String {
    let raw = format!(
        "{}|{}|{}|{}",
        rule_code.trim().to_uppercase(),
        entity_key.trim().to_lowercase(),
        severity.trim().to_uppercase(),
        window_bucket
    );
    sha256_hex(raw.as_bytes())
}

/// Bounded-memory sliding-window stateful correlator covering brute force, spraying, port scans, ATO chain, and C2 beaconing.
pub struct StatefulCorrelator {
    pub window_seconds: i64,
    ip_order: VecDeque<String>,
    ip_failures: HashMap<String, VecDeque<(i64, String, String)>>,
    ip_port_order: VecDeque<String>,
    ip_ports: HashMap<String, VecDeque<(i64, u16, String)>>,
    cust_order: VecDeque<String>,
    cust_stages: HashMap<String, VecDeque<(i64, String, String)>>,
    beacon_buckets: HashMap<String, VecDeque<(i64, String)>>,
    beacon_order: VecDeque<String>,
    seen_fingerprints: HashSet<String>,
    fp_order: VecDeque<String>,
}

impl StatefulCorrelator {
    pub fn new(window_seconds: i64) -> Self {
        Self {
            window_seconds: window_seconds.clamp(10, 86_400),
            ip_order: VecDeque::new(),
            ip_failures: HashMap::new(),
            ip_port_order: VecDeque::new(),
            ip_ports: HashMap::new(),
            cust_order: VecDeque::new(),
            cust_stages: HashMap::new(),
            beacon_buckets: HashMap::new(),
            beacon_order: VecDeque::new(),
            seen_fingerprints: HashSet::new(),
            fp_order: VecDeque::new(),
        }
    }

    fn bound_map<V>(
        map: &mut HashMap<String, VecDeque<V>>,
        order: &mut VecDeque<String>,
        key: &str,
    ) {
        if !map.contains_key(key) {
            if map.len() >= MAX_TRACKED_KEYS {
                if let Some(evicted) = order.pop_front() {
                    map.remove(&evicted);
                }
            }
            order.push_back(key.to_string());
            map.insert(key.to_string(), VecDeque::new());
        }
    }

    fn record_unique_detection(
        &mut self,
        out: &mut Vec<CorrelatedDetection>,
        spec: (&str, &str, &str, &str),
        ts: i64,
        ids: Vec<String>,
    ) {
        let (rule_code, title, severity, entity_key) = spec;
        let bucket = ts.div_euclid(self.window_seconds);
        let fp = compute_alert_fingerprint(rule_code, entity_key, severity, bucket);
        if self.seen_fingerprints.contains(&fp) {
            return;
        }
        if self.seen_fingerprints.len() >= MAX_TRACKED_KEYS {
            if let Some(old_fp) = self.fp_order.pop_front() {
                self.seen_fingerprints.remove(&old_fp);
            }
        }
        self.seen_fingerprints.insert(fp.clone());
        self.fp_order.push_back(fp.clone());
        let cnt = ids.len();
        out.push(CorrelatedDetection {
            rule_code: rule_code.into(),
            title: title.into(),
            severity: severity.into(),
            entity_key: entity_key.into(),
            fingerprint: fp,
            matched_event_ids: ids,
            evidence_count: cnt,
        });
    }

    pub fn evaluate_batch(&mut self, events: &[CorrInputEvent]) -> StatefulBatchResult {
        let mut detections = Vec::new();
        for ev in events {
            let cutoff = ev.timestamp_epoch_s - self.window_seconds;

            if ev.event_type == "AUTH_LOGIN_FAILED" || ev.event_type == "AUTH_MFA_FAILED" {
                let ip = if ev.ip_address.is_empty() {
                    "127.0.0.1"
                } else {
                    ev.ip_address.as_str()
                };
                let (fail_len, distinct_actor_len, ids) = {
                    Self::bound_map(&mut self.ip_failures, &mut self.ip_order, ip);
                    let dq = self.ip_failures.get_mut(ip).unwrap();
                    while dq.front().is_some_and(|x| x.0 < cutoff)
                        || dq.len() >= MAX_ITEMS_PER_BUCKET
                    {
                        dq.pop_front();
                    }
                    let actor = ev
                        .actor_user_id
                        .as_deref()
                        .or(ev.customer_id.as_deref())
                        .unwrap_or("unknown")
                        .to_string();
                    dq.push_back((ev.timestamp_epoch_s, actor, ev.event_id.clone()));

                    let distinct_actors: HashSet<&str> = dq.iter().map(|x| x.1.as_str()).collect();
                    let ids: Vec<String> = dq.iter().map(|x| x.2.clone()).collect();
                    (dq.len(), distinct_actors.len(), ids)
                };
                if fail_len >= 5 {
                    self.record_unique_detection(
                        &mut detections,
                        (
                            "CORR-RUST-BRUTE-FORCE",
                            "High-Frequency Auth Brute Force Burst",
                            "HIGH",
                            ip,
                        ),
                        ev.timestamp_epoch_s,
                        ids.clone(),
                    );
                }
                if distinct_actor_len >= 4 {
                    self.record_unique_detection(
                        &mut detections,
                        (
                            "CORR-RUST-PASSWORD-SPRAY",
                            "Multi-Account Password Spraying Indicator",
                            "CRITICAL",
                            ip,
                        ),
                        ev.timestamp_epoch_s,
                        ids,
                    );
                }
            }

            if let Some(cid) = ev.customer_id.as_deref().filter(|s| !s.is_empty()) {
                let stage = match ev.event_type.as_str() {
                    "AUTH_LOGIN_FAILED" | "AUTH_MFA_FAILED" => Some("AUTH_FAIL"),
                    "DEVICE_REGISTERED" | "BENEFICIARY_ADDED" => Some("ACCOUNT_CHANGE"),
                    "ATO_SUSPICIOUS_TRANSFER"
                    | "TRANSACTION_LIMIT_VIOLATION"
                    | "TRANSACTION_HELD_COOLING_BENEFICIARY"
                    | "TRANSACTION_CREATED" => Some("TRANSFER"),
                    _ => None,
                };
                if let Some(st_label) = stage {
                    let ato_ids_opt = {
                        Self::bound_map(&mut self.cust_stages, &mut self.cust_order, cid);
                        let dq = self.cust_stages.get_mut(cid).unwrap();
                        while dq.front().is_some_and(|x| x.0 < cutoff)
                            || dq.len() >= MAX_ITEMS_PER_BUCKET
                        {
                            dq.pop_front();
                        }
                        dq.push_back((ev.timestamp_epoch_s, st_label.into(), ev.event_id.clone()));
                        let stages_present: HashSet<&str> =
                            dq.iter().map(|x| x.1.as_str()).collect();
                        if stages_present.contains("AUTH_FAIL")
                            && stages_present.contains("ACCOUNT_CHANGE")
                            && stages_present.contains("TRANSFER")
                        {
                            Some(dq.iter().map(|x| x.2.clone()).collect::<Vec<String>>())
                        } else {
                            None
                        }
                    };
                    if let Some(ids) = ato_ids_opt {
                        self.record_unique_detection(
                            &mut detections,
                            (
                                "CORR-RUST-ATO-CHAIN",
                                "Correlated Account Takeover Sequence",
                                "CRITICAL",
                                cid,
                            ),
                            ev.timestamp_epoch_s,
                            ids,
                        );
                    }
                }
            }

            if let Some(dst) = ev.destination_ip.as_deref().filter(|s| !s.is_empty()) {
                let src = if ev.ip_address.is_empty() {
                    "unknown"
                } else {
                    ev.ip_address.as_str()
                };
                if ev.category == "NETWORK"
                    || ev.event_type.starts_with("NET_")
                    || ev.event_type.starts_with("SURICATA_")
                {
                    let bkey = format!("{src}->{dst}");
                    let beacon_ids_opt = {
                        Self::bound_map(&mut self.beacon_buckets, &mut self.beacon_order, &bkey);
                        let dq = self.beacon_buckets.get_mut(&bkey).unwrap();
                        while dq.front().is_some_and(|x| x.0 < cutoff)
                            || dq.len() >= MAX_ITEMS_PER_BUCKET
                        {
                            dq.pop_front();
                        }
                        dq.push_back((ev.timestamp_epoch_s, ev.event_id.clone()));
                        if dq.len() >= 6 {
                            Some(dq.iter().map(|x| x.1.clone()).collect::<Vec<String>>())
                        } else {
                            None
                        }
                    };
                    if let Some(ids) = beacon_ids_opt {
                        self.record_unique_detection(
                            &mut detections,
                            (
                                "CORR-RUST-BEACON-BURST",
                                "Repeated Periodic Outbound Connection Burst",
                                "HIGH",
                                &bkey,
                            ),
                            ev.timestamp_epoch_s,
                            ids,
                        );
                    }
                }
            }

            if let Some(dport) = ev.destination_port.filter(|&p| p > 0) {
                let src = if ev.ip_address.is_empty() {
                    "unknown"
                } else {
                    ev.ip_address.as_str()
                };
                let scan_ids_opt = {
                    Self::bound_map(&mut self.ip_ports, &mut self.ip_port_order, src);
                    let dq = self.ip_ports.get_mut(src).unwrap();
                    while dq.front().is_some_and(|x| x.0 < cutoff)
                        || dq.len() >= MAX_ITEMS_PER_BUCKET
                    {
                        dq.pop_front();
                    }
                    dq.push_back((ev.timestamp_epoch_s, dport, ev.event_id.clone()));
                    let distinct_ports: HashSet<u16> = dq.iter().map(|x| x.1).collect();
                    if distinct_ports.len() >= 10 {
                        Some(dq.iter().map(|x| x.2.clone()).collect::<Vec<String>>())
                    } else {
                        None
                    }
                };
                if let Some(ids) = scan_ids_opt {
                    self.record_unique_detection(
                        &mut detections,
                        (
                            "CORR-RUST-PORT-SCAN",
                            "Rapid Multi-Port Network Reconnaissance",
                            "HIGH",
                            src,
                        ),
                        ev.timestamp_epoch_s,
                        ids,
                    );
                }
            }
        }
        StatefulBatchResult {
            processed: events.len(),
            detections,
            tracked_buckets: self.ip_failures.len()
                + self.cust_stages.len()
                + self.beacon_buckets.len(),
        }
    }
}

/// Deduplicate an arbitrary JSON array of candidate alerts using canonical fingerprints.
pub fn deduplicate_alerts_json(alerts: &[Value], window_seconds: i64) -> Vec<Value> {
    let win = window_seconds.clamp(10, 86_400);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for a in alerts {
        let rc = a
            .get("rule_code")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");
        let ek = a.get("entity_key").and_then(|v| v.as_str()).unwrap_or("-");
        let sev = a.get("severity").and_then(|v| v.as_str()).unwrap_or("INFO");
        let ts = a
            .get("timestamp_epoch_s")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let fp = compute_alert_fingerprint(rc, ek, sev, ts.div_euclid(win));
        if seen.insert(fp.clone()) {
            let mut item = a.clone();
            if let Some(obj) = item.as_object_mut() {
                obj.insert("fingerprint".into(), Value::String(fp));
            }
            out.push(item);
        }
    }
    out
}
