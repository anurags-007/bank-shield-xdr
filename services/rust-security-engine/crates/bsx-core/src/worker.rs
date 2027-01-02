#![forbid(unsafe_code)]
//! Bounded-memory parallel detection worker pool with event-time watermarking,
//! late-arriving event support, tenant-isolated stateful correlation, alert deduplication,
//! checkpoint persistence, and hot-reloadable compiled rules.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::correlation::{
    compute_alert_fingerprint, CorrInputEvent, CorrelatedDetection, StatefulCorrelator,
};
use crate::{compile_rules, evaluate_rules_for_event, BsxError, CompiledRule, RuleDefinition};

const MAX_CHECKPOINT_FINGERPRINTS: usize = 8192;
const MAX_ACTIVE_ORG_CORRELATORS: usize = 512;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WorkerEventInput {
    #[serde(default = "default_org")]
    pub org_id: String,
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_ip")]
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
    #[serde(default)]
    pub metadata: Value,
}

fn default_org() -> String {
    "default-org".into()
}
fn default_severity() -> String {
    "INFO".into()
}
fn default_ip() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct EmittedAlert {
    pub org_id: String,
    pub rule_code: String,
    pub title: String,
    pub severity: String,
    pub fingerprint: String,
    pub matched_event_ids: Vec<String>,
    pub event_time_epoch_s: i64,
    pub is_late_arrival: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkerBatchOutcome {
    pub accepted_events: usize,
    pub late_events_accepted: usize,
    pub late_events_dropped: usize,
    pub alerts_emitted: Vec<EmittedAlert>,
    pub dedup_suppressed: usize,
    pub watermark_epoch_s: i64,
    pub checkpoint_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCheckpoint {
    pub worker_id: String,
    pub watermark_epoch_s: i64,
    pub checkpoint_seq: u64,
    pub events_processed: u64,
    pub alerts_emitted: u64,
    pub dedup_suppressed: u64,
    pub seen_fingerprints: Vec<String>,
    pub updated_at_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkerHealthMetrics {
    pub worker_id: String,
    pub status: String,
    pub rule_cache_version: u64,
    pub rule_count: usize,
    pub allowed_lateness_secs: i64,
    pub window_seconds: i64,
    pub watermark_epoch_s: i64,
    pub events_processed: u64,
    pub alerts_emitted: u64,
    pub dedup_suppressed: u64,
    pub late_events_accepted: u64,
    pub late_events_dropped: u64,
    pub active_orgs: usize,
    pub checkpoint_seq: u64,
}

struct RuleCacheSnapshot {
    version: u64,
    rules: Vec<CompiledRule>,
    rule_severities: HashMap<String, String>,
}

struct WorkerRuntimeState {
    window_seconds: i64,
    allowed_lateness_secs: i64,
    watermark_epoch_s: i64,
    org_correlators: HashMap<String, StatefulCorrelator>,
    org_order: VecDeque<String>,
    seen_fingerprints: HashSet<String>,
    fp_order: VecDeque<String>,
}

pub struct DetectionWorkerPool {
    worker_id: String,
    rule_cache: Arc<RwLock<Arc<RuleCacheSnapshot>>>,
    runtime: Mutex<WorkerRuntimeState>,
    events_processed: AtomicU64,
    alerts_emitted: AtomicU64,
    dedup_suppressed: AtomicU64,
    late_accepted: AtomicU64,
    late_dropped: AtomicU64,
    checkpoint_seq: AtomicU64,
    shutting_down: AtomicBool,
}

impl DetectionWorkerPool {
    pub fn new(
        worker_id: impl Into<String>,
        rules_json: &str,
        window_seconds: i64,
        allowed_lateness_secs: i64,
    ) -> Result<Self, BsxError> {
        let snap = Self::compile_snapshot(1, rules_json)?;
        Ok(Self {
            worker_id: worker_id.into(),
            rule_cache: Arc::new(RwLock::new(Arc::new(snap))),
            runtime: Mutex::new(WorkerRuntimeState {
                window_seconds: window_seconds.clamp(10, 86_400),
                allowed_lateness_secs: allowed_lateness_secs.clamp(0, 86_400),
                watermark_epoch_s: 0,
                org_correlators: HashMap::new(),
                org_order: VecDeque::new(),
                seen_fingerprints: HashSet::new(),
                fp_order: VecDeque::new(),
            }),
            events_processed: AtomicU64::new(0),
            alerts_emitted: AtomicU64::new(0),
            dedup_suppressed: AtomicU64::new(0),
            late_accepted: AtomicU64::new(0),
            late_dropped: AtomicU64::new(0),
            checkpoint_seq: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
        })
    }

    fn compile_snapshot(version: u64, rules_json: &str) -> Result<RuleCacheSnapshot, BsxError> {
        let defs: Vec<RuleDefinition> = serde_json::from_str(rules_json)?;
        let rules = compile_rules(&defs)?;
        let mut rule_severities = HashMap::with_capacity(rules.len());
        for d in &defs {
            let sev = d
                .conditions
                .get("severity")
                .and_then(|v| v.as_str())
                .unwrap_or("MEDIUM")
                .to_uppercase();
            rule_severities.insert(d.rule_code.clone(), sev);
        }
        Ok(RuleCacheSnapshot {
            version,
            rules,
            rule_severities,
        })
    }

    /// Atomically swap compiled rules without restarting workers.
    pub fn reload_rules(&self, rules_json: &str) -> Result<u64, BsxError> {
        let mut guard = self
            .rule_cache
            .write()
            .map_err(|_| BsxError::RuleParse("Rule cache lock poisoned".into()))?;
        let next_ver = guard.version + 1;
        let snap = Self::compile_snapshot(next_ver, rules_json)?;
        *guard = Arc::new(snap);
        Ok(next_ver)
    }

    pub fn initiate_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    /// Process a batch of events in parallel for static rule evaluation, then run event-time
    /// watermark checks and per-org stateful correlation + deduplication.
    pub fn process_batch_json(&self, events_json: &str) -> Result<WorkerBatchOutcome, BsxError> {
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(BsxError::RuleParse("Worker pool is shutting down.".into()));
        }
        let events: Vec<WorkerEventInput> = serde_json::from_str(events_json)?;
        let snap = {
            let r = self
                .rule_cache
                .read()
                .map_err(|_| BsxError::RuleParse("Rule cache lock poisoned".into()))?;
            Arc::clone(&*r)
        };

        // Pre-serialize event values cleanly and run parallel static rule matching across Rayon workers
        let eval_values: Vec<Value> = events
            .iter()
            .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
            .collect();
        let rule_hits: Vec<Vec<String>> = eval_values
            .par_iter()
            .map(|val| evaluate_rules_for_event(&snap.rules, val))
            .collect();

        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| BsxError::RuleParse("Worker runtime lock poisoned".into()))?;

        let mut accepted_events = 0usize;
        let mut batch_late_acc = 0usize;
        let mut batch_late_drop = 0usize;
        let mut batch_suppressed = 0usize;
        let mut emitted: Vec<EmittedAlert> = Vec::new();
        let mut corr_by_org: HashMap<String, Vec<CorrInputEvent>> = HashMap::new();

        for (idx, ev) in events.iter().enumerate() {
            let ts = if ev.timestamp_epoch_s > 0 {
                ev.timestamp_epoch_s
            } else {
                rt.watermark_epoch_s.max(1)
            };
            let is_late = ts < rt.watermark_epoch_s;
            if is_late && ts < (rt.watermark_epoch_s - rt.allowed_lateness_secs) {
                batch_late_drop += 1;
                self.late_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if is_late {
                batch_late_acc += 1;
                self.late_accepted.fetch_add(1, Ordering::Relaxed);
            }
            if ts > rt.watermark_epoch_s {
                rt.watermark_epoch_s = ts;
            }
            accepted_events += 1;
            self.events_processed.fetch_add(1, Ordering::Relaxed);

            // Emit deduplicated static rule alerts bound strictly to ev.org_id
            for rcode in &rule_hits[idx] {
                let sev = snap
                    .rule_severities
                    .get(rcode)
                    .cloned()
                    .unwrap_or_else(|| ev.severity.clone());
                let window_bucket = ts / rt.window_seconds;
                let fp = compute_alert_fingerprint(
                    rcode,
                    &format!("{}:{}", ev.org_id, ev.ip_address),
                    &sev,
                    window_bucket,
                );
                if rt.seen_fingerprints.contains(&fp) {
                    batch_suppressed += 1;
                    self.dedup_suppressed.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Self::record_fingerprint(&mut rt, fp.clone());
                self.alerts_emitted.fetch_add(1, Ordering::Relaxed);
                emitted.push(EmittedAlert {
                    org_id: ev.org_id.clone(),
                    rule_code: rcode.clone(),
                    title: format!("Rule {rcode} matched in {}", ev.org_id),
                    severity: sev,
                    fingerprint: fp,
                    matched_event_ids: vec![ev.event_id.clone()],
                    event_time_epoch_s: ts,
                    is_late_arrival: is_late,
                });
            }

            corr_by_org
                .entry(ev.org_id.clone())
                .or_default()
                .push(CorrInputEvent {
                    event_id: ev.event_id.clone(),
                    event_type: ev.event_type.clone(),
                    category: ev.category.clone(),
                    ip_address: ev.ip_address.clone(),
                    destination_ip: ev.destination_ip.clone(),
                    destination_port: ev.destination_port,
                    actor_user_id: ev.actor_user_id.clone(),
                    customer_id: ev.customer_id.clone(),
                    timestamp_epoch_s: ts,
                });
        }

        // Per-org stateful correlation so multi-tenant event windows never cross-contaminate
        let win_secs = rt.window_seconds;
        let wm_now = rt.watermark_epoch_s;
        for (org_id, org_evs) in corr_by_org {
            if !rt.org_correlators.contains_key(&org_id) {
                if rt.org_correlators.len() >= MAX_ACTIVE_ORG_CORRELATORS {
                    if let Some(evict) = rt.org_order.pop_front() {
                        rt.org_correlators.remove(&evict);
                    }
                }
                rt.org_order.push_back(org_id.clone());
                rt.org_correlators
                    .insert(org_id.clone(), StatefulCorrelator::new(win_secs));
            }
            let corr = rt
                .org_correlators
                .get_mut(&org_id)
                .expect("correlator inserted");
            let res = corr.evaluate_batch(&org_evs);
            for det in res.detections {
                let ScopedDet { det, org_fp } = Self::scope_detection(&org_id, det);
                if rt.seen_fingerprints.contains(&org_fp) {
                    batch_suppressed += 1;
                    self.dedup_suppressed.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Self::record_fingerprint(&mut rt, org_fp.clone());
                self.alerts_emitted.fetch_add(1, Ordering::Relaxed);
                emitted.push(EmittedAlert {
                    org_id: org_id.clone(),
                    rule_code: det.rule_code,
                    title: det.title,
                    severity: det.severity,
                    fingerprint: org_fp,
                    matched_event_ids: det.matched_event_ids,
                    event_time_epoch_s: wm_now,
                    is_late_arrival: false,
                });
            }
        }

        let seq = self.checkpoint_seq.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(WorkerBatchOutcome {
            accepted_events,
            late_events_accepted: batch_late_acc,
            late_events_dropped: batch_late_drop,
            alerts_emitted: emitted,
            dedup_suppressed: batch_suppressed,
            watermark_epoch_s: rt.watermark_epoch_s,
            checkpoint_seq: seq,
        })
    }

    fn record_fingerprint(rt: &mut WorkerRuntimeState, fp: String) {
        if rt.seen_fingerprints.len() >= MAX_CHECKPOINT_FINGERPRINTS {
            if let Some(old) = rt.fp_order.pop_front() {
                rt.seen_fingerprints.remove(&old);
            }
        }
        rt.fp_order.push_back(fp.clone());
        rt.seen_fingerprints.insert(fp);
    }

    fn scope_detection(org_id: &str, det: CorrelatedDetection) -> ScopedDet {
        let org_fp = compute_alert_fingerprint(
            &det.rule_code,
            &format!("{}:{}", org_id, det.entity_key),
            &det.severity,
            0,
        );
        ScopedDet { det, org_fp }
    }

    pub fn export_checkpoint(&self) -> Result<WorkerCheckpoint, BsxError> {
        let rt = self
            .runtime
            .lock()
            .map_err(|_| BsxError::RuleParse("Worker runtime lock poisoned".into()))?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(WorkerCheckpoint {
            worker_id: self.worker_id.clone(),
            watermark_epoch_s: rt.watermark_epoch_s,
            checkpoint_seq: self.checkpoint_seq.load(Ordering::SeqCst),
            events_processed: self.events_processed.load(Ordering::Relaxed),
            alerts_emitted: self.alerts_emitted.load(Ordering::Relaxed),
            dedup_suppressed: self.dedup_suppressed.load(Ordering::Relaxed),
            seen_fingerprints: rt.fp_order.iter().cloned().collect(),
            updated_at_epoch_s: now_s,
        })
    }

    pub fn restore_checkpoint(&self, chk: &WorkerCheckpoint) -> Result<(), BsxError> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| BsxError::RuleParse("Worker runtime lock poisoned".into()))?;
        rt.watermark_epoch_s = chk.watermark_epoch_s;
        rt.seen_fingerprints.clear();
        rt.fp_order.clear();
        for fp in &chk.seen_fingerprints {
            Self::record_fingerprint(&mut rt, fp.clone());
        }
        self.checkpoint_seq
            .store(chk.checkpoint_seq, Ordering::SeqCst);
        self.events_processed
            .store(chk.events_processed, Ordering::Relaxed);
        self.alerts_emitted
            .store(chk.alerts_emitted, Ordering::Relaxed);
        self.dedup_suppressed
            .store(chk.dedup_suppressed, Ordering::Relaxed);
        Ok(())
    }

    pub fn save_checkpoint_atomic(&self, path: &Path) -> Result<(), BsxError> {
        let chk = self.export_checkpoint()?;
        let data = serde_json::to_vec_pretty(&chk)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| BsxError::RuleParse(e.to_string()))?;
        }
        let tmp = path.with_extension("chk.tmp");
        fs::write(&tmp, &data).map_err(|e| BsxError::RuleParse(e.to_string()))?;
        fs::rename(&tmp, path).map_err(|e| BsxError::RuleParse(e.to_string()))?;
        Ok(())
    }

    pub fn load_checkpoint_file(&self, path: &Path) -> Result<(), BsxError> {
        let raw = fs::read_to_string(path).map_err(|e| BsxError::RuleParse(e.to_string()))?;
        let chk: WorkerCheckpoint = serde_json::from_str(&raw)?;
        self.restore_checkpoint(&chk)
    }

    pub fn health_metrics(&self) -> WorkerHealthMetrics {
        let snap = self.rule_cache.read().ok().map(|g| Arc::clone(&*g));
        let (ver, count) = snap.map(|s| (s.version, s.rules.len())).unwrap_or((0, 0));
        let (wm, win, late_s, orgs) = self
            .runtime
            .lock()
            .map(|rt| {
                (
                    rt.watermark_epoch_s,
                    rt.window_seconds,
                    rt.allowed_lateness_secs,
                    rt.org_correlators.len(),
                )
            })
            .unwrap_or((0, 300, 60, 0));
        let status = if self.shutting_down.load(Ordering::SeqCst) {
            "DRAINING".into()
        } else {
            "LIVE".into()
        };
        WorkerHealthMetrics {
            worker_id: self.worker_id.clone(),
            status,
            rule_cache_version: ver,
            rule_count: count,
            allowed_lateness_secs: late_s,
            window_seconds: win,
            watermark_epoch_s: wm,
            events_processed: self.events_processed.load(Ordering::Relaxed),
            alerts_emitted: self.alerts_emitted.load(Ordering::Relaxed),
            dedup_suppressed: self.dedup_suppressed.load(Ordering::Relaxed),
            late_events_accepted: self.late_accepted.load(Ordering::Relaxed),
            late_events_dropped: self.late_dropped.load(Ordering::Relaxed),
            active_orgs: orgs,
            checkpoint_seq: self.checkpoint_seq.load(Ordering::SeqCst),
        }
    }
}

struct ScopedDet {
    det: CorrelatedDetection,
    org_fp: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn worker_handles_late_arrivals_tenant_isolation_hot_reload_and_checkpoint() {
        let rules = json!([
            {"rule_code": "R-TEST-CRIT", "conditions": {"field": "severity", "op": "equals", "value": "CRITICAL"}}
        ]);
        let pool = DetectionWorkerPool::new("w-1", &rules.to_string(), 300, 30).unwrap();

        // Batch 1 sets watermark to t=1000
        let batch1 = json!([
            {"org_id": "org-a", "event_id": "e1", "event_type": "AUTH_FAIL", "severity": "CRITICAL", "ip_address": "10.0.0.1", "timestamp_epoch_s": 1000}
        ]);
        let r1 = pool.process_batch_json(&batch1.to_string()).unwrap();
        assert_eq!(r1.watermark_epoch_s, 1000);
        assert_eq!(r1.alerts_emitted.len(), 1);

        // Batch 2: one late event within allowed lateness (985 >= 970) and one too-old dropped (900 < 970),
        // plus duplicate of e1 fingerprint suppressed across checkpoint!
        let batch2 = json!([
            {"org_id": "org-a", "event_id": "e1-dup", "event_type": "AUTH_FAIL", "severity": "CRITICAL", "ip_address": "10.0.0.1", "timestamp_epoch_s": 985},
            {"org_id": "e-too-old", "event_type": "AUTH_FAIL", "event_id": "e-old", "severity": "CRITICAL", "ip_address": "10.0.0.2", "timestamp_epoch_s": 900},
            {"org_id": "org-b", "event_id": "eb-1", "event_type": "AUTH_FAIL", "severity": "CRITICAL", "ip_address": "10.0.0.1", "timestamp_epoch_s": 990}
        ]);
        let r2 = pool.process_batch_json(&batch2.to_string()).unwrap();
        assert_eq!(r2.late_events_accepted, 2);
        assert_eq!(r2.late_events_dropped, 1);
        assert_eq!(r2.dedup_suppressed, 1); // org-a suppressed
        assert_eq!(r2.alerts_emitted.len(), 1); // org-b isolated -> emitted!
        assert_eq!(r2.alerts_emitted[0].org_id, "org-b");

        // Checkpoint recovery into fresh worker instance prevents re-emitting org-b alert
        let chk = pool.export_checkpoint().unwrap();
        let pool2 = DetectionWorkerPool::new("w-2", &rules.to_string(), 300, 30).unwrap();
        pool2.restore_checkpoint(&chk).unwrap();
        let r3 = pool2.process_batch_json(&json!([
            {"org_id": "org-b", "event_id": "eb-dup", "event_type": "AUTH_FAIL", "severity": "CRITICAL", "ip_address": "10.0.0.1", "timestamp_epoch_s": 995}
        ]).to_string()).unwrap();
        assert_eq!(r3.dedup_suppressed, 1);
        assert_eq!(r3.alerts_emitted.len(), 0);

        // Hot-reload rules increments version safely
        let new_ver = pool2.reload_rules(&json!([
            {"rule_code": "R-NEW", "conditions": {"field": "event_type", "op": "equals", "value": "SUDO_ABUSE"}}
        ]).to_string()).unwrap();
        assert_eq!(new_ver, 2);
        assert_eq!(pool2.health_metrics().rule_cache_version, 2);
    }
}
