#![forbid(unsafe_code)]
//! PyO3 Python bindings for `bsx-core` and `bsx-forensics` with panic containment,
//! bounded allocations, GIL release, and zeroized secret buffers.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use bsx_core::{
    compile_rules, compute_merkle_root, constant_time_eq,
    correlation::{
        compute_alert_fingerprint, deduplicate_alerts_json, CorrInputEvent, StatefulCorrelator,
    },
    decrypt_aes256_gcm_zeroized, evaluate_rules_for_batch, evaluate_rules_for_event,
    match_iocs_batch,
    normalization::normalize_event_value,
    ocsf::normalize_ocsf_event_value,
    parse_syslog_line, redact_sensitive_value, regex_is_match_bounded, safe_compile_regex,
    sha256_hex as core_sha256_hex, verify_audit_chain_full, verify_audit_chain_links,
    verify_ed25519_pem_b64,
    worker::{DetectionWorkerPool, WorkerCheckpoint},
    AuditChainEntry, AuditChainFullEntry, CompiledRule, RuleDefinition, ENGINE_VERSION,
};
use bsx_forensics::{
    analyze_bytes, analyze_bytes_with_iocs, analyze_file_streaming, sha256_file_streaming,
    DEFAULT_MAX_EVIDENCE_BYTES,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::Value;

const ABI_VERSION: u32 = 3;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024; // 16 MiB bound

fn map_panic<T, F: FnOnce() -> PyResult<T>>(f: F) -> PyResult<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(PyValueError::new_err(
            "Native Rust security engine panic contained cleanly.",
        )),
    }
}

#[pyclass(frozen)]
pub struct CompiledRuleSet {
    rules: Vec<CompiledRule>,
}

#[pymethods]
impl CompiledRuleSet {
    #[getter]
    fn rule_count(&self) -> usize {
        self.rules.len()
    }

    fn evaluate_event_json(&self, py: Python<'_>, event_json: &str) -> PyResult<Vec<String>> {
        if event_json.len() > MAX_PAYLOAD_BYTES {
            return Err(PyValueError::new_err("Event JSON exceeds 16 MiB bound."));
        }
        map_panic(|| {
            py.detach(|| {
                let ev: Value = serde_json::from_str(event_json)
                    .map_err(|e| PyValueError::new_err(format!("Invalid event JSON: {e}")))?;
                Ok(evaluate_rules_for_event(&self.rules, &ev))
            })
        })
    }

    fn evaluate_batch_json(&self, py: Python<'_>, events_json: &str) -> PyResult<Vec<Vec<String>>> {
        if events_json.len() > MAX_PAYLOAD_BYTES {
            return Err(PyValueError::new_err("Batch JSON exceeds 16 MiB bound."));
        }
        map_panic(|| {
            py.detach(|| {
                let events: Vec<Value> = serde_json::from_str(events_json)
                    .map_err(|e| PyValueError::new_err(format!("Invalid events JSON: {e}")))?;
                Ok(evaluate_rules_for_batch(&self.rules, &events))
            })
        })
    }
}

#[pyfunction]
fn engine_version() -> &'static str {
    ENGINE_VERSION
}

#[pyfunction]
fn abi_version() -> u32 {
    ABI_VERSION
}

#[pyfunction]
fn compile_rules_json(rules_json: &str) -> PyResult<CompiledRuleSet> {
    if rules_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Rules JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        let defs: Vec<RuleDefinition> = serde_json::from_str(rules_json)
            .map_err(|e| PyValueError::new_err(format!("Invalid rules JSON: {e}")))?;
        let rules = compile_rules(&defs).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(CompiledRuleSet { rules })
    })
}

#[pyfunction]
fn regex_validate_safe(pattern: &str) -> PyResult<bool> {
    map_panic(|| {
        safe_compile_regex(pattern).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(true)
    })
}

#[pyfunction]
fn regex_is_match_safe(py: Python<'_>, pattern: &str, text: &str) -> PyResult<bool> {
    map_panic(|| {
        py.detach(|| {
            regex_is_match_bounded(pattern, text).map_err(|e| PyValueError::new_err(e.to_string()))
        })
    })
}

#[pyfunction]
fn redact_and_sanitize_json(py: Python<'_>, payload_json: &str) -> PyResult<String> {
    if payload_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Payload JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let val: Value = serde_json::from_str(payload_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid JSON: {e}")))?;
            let red = redact_sensitive_value(&val, 0);
            serde_json::to_string(&red)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn parse_syslog_line_json(py: Python<'_>, line: &str) -> PyResult<String> {
    map_panic(|| {
        py.detach(|| {
            let val = parse_syslog_line(line).map_err(|e| PyValueError::new_err(e.to_string()))?;
            serde_json::to_string(&val)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn match_iocs_json(
    py: Python<'_>,
    patterns: Vec<String>,
    texts: Vec<String>,
) -> PyResult<Vec<Vec<usize>>> {
    map_panic(|| {
        py.detach(|| {
            match_iocs_batch(&patterns, &texts).map_err(|e| PyValueError::new_err(e.to_string()))
        })
    })
}

#[pyfunction]
fn analyze_forensic_bytes_json(
    py: Python<'_>,
    raw_bytes: &[u8],
    filename: &str,
) -> PyResult<String> {
    map_panic(|| {
        py.detach(|| {
            let rep = analyze_bytes(raw_bytes, filename, DEFAULT_MAX_EVIDENCE_BYTES)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            serde_json::to_string(&rep)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn analyze_forensic_file_json(
    py: Python<'_>,
    file_path: &str,
    max_bytes: usize,
) -> PyResult<String> {
    map_panic(|| {
        py.detach(|| {
            let cap = max_bytes.min(MAX_PAYLOAD_BYTES);
            let rep = analyze_file_streaming(Path::new(file_path), cap)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            serde_json::to_string(&rep)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn compute_merkle_root_hex(leaves: Vec<String>) -> String {
    compute_merkle_root(&leaves)
}

#[pyfunction]
fn verify_ed25519_sig(
    py: Python<'_>,
    pub_pem: &str,
    message: &[u8],
    sig_b64: &str,
) -> PyResult<bool> {
    map_panic(|| {
        py.detach(|| {
            verify_ed25519_pem_b64(pub_pem, message, sig_b64)
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    })
}

#[pyfunction]
fn verify_audit_chain_links_json(py: Python<'_>, entries_json: &str) -> PyResult<String> {
    if entries_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err(
            "Audit entries JSON exceeds 16 MiB bound.",
        ));
    }
    map_panic(|| {
        py.detach(|| {
            let entries: Vec<AuditChainEntry> = serde_json::from_str(entries_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid audit JSON: {e}")))?;
            let res = verify_audit_chain_links(&entries);
            serde_json::to_string(&res)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn decrypt_aes256_gcm<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    if ciphertext.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Ciphertext exceeds 16 MiB bound."));
    }
    let pt = map_panic(|| {
        py.detach(|| {
            decrypt_aes256_gcm_zeroized(key, nonce, ciphertext, aad)
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    })?;
    Ok(PyBytes::new(py, &pt))
}

#[pyfunction]
fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

#[pyfunction]
fn sha256_hex(data: &[u8]) -> String {
    core_sha256_hex(data)
}

#[pyfunction]
fn sha256_file_hex(py: Python<'_>, file_path: &str, max_bytes: usize) -> PyResult<String> {
    map_panic(|| {
        py.detach(|| {
            sha256_file_streaming(Path::new(file_path), max_bytes.min(64 * 1024 * 1024))
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    })
}

#[pyfunction]
fn normalize_events_batch_json(
    py: Python<'_>,
    events_json: &str,
    default_source_name: &str,
    default_ts_iso: &str,
) -> PyResult<String> {
    if events_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Events JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let items: Vec<Value> = serde_json::from_str(events_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid events JSON: {e}")))?;
            let mut out = Vec::with_capacity(items.len());
            for item in &items {
                let norm = normalize_event_value(item, default_source_name, default_ts_iso)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                out.push(norm);
            }
            serde_json::to_string(&out)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn correlate_events_batch_json(
    py: Python<'_>,
    events_json: &str,
    window_seconds: i64,
) -> PyResult<String> {
    if events_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Events JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let evs: Vec<CorrInputEvent> = serde_json::from_str(events_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid events JSON: {e}")))?;
            let mut engine = StatefulCorrelator::new(window_seconds);
            let res = engine.evaluate_batch(&evs);
            serde_json::to_string(&res)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn deduplicate_alerts_batch_json(
    py: Python<'_>,
    alerts_json: &str,
    window_seconds: i64,
) -> PyResult<String> {
    if alerts_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Alerts JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let arr: Vec<Value> = serde_json::from_str(alerts_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid alerts JSON: {e}")))?;
            let out = deduplicate_alerts_json(&arr, window_seconds);
            serde_json::to_string(&out)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn compute_alert_fingerprint_hex(
    rule_code: &str,
    entity_key: &str,
    severity: &str,
    window_bucket: i64,
) -> String {
    compute_alert_fingerprint(rule_code, entity_key, severity, window_bucket)
}

#[pyfunction]
fn verify_audit_chain_full_json(py: Python<'_>, entries_json: &str) -> PyResult<String> {
    if entries_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Audit JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let entries: Vec<AuditChainFullEntry> = serde_json::from_str(entries_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid audit JSON: {e}")))?;
            let res = verify_audit_chain_full(&entries);
            serde_json::to_string(&res)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyfunction]
fn analyze_forensic_bytes_with_iocs_json(
    py: Python<'_>,
    raw_bytes: &[u8],
    filename: &str,
    custom_iocs: Vec<String>,
) -> PyResult<String> {
    map_panic(|| {
        py.detach(|| {
            let rep = analyze_bytes_with_iocs(
                raw_bytes,
                filename,
                DEFAULT_MAX_EVIDENCE_BYTES,
                &custom_iocs,
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
            serde_json::to_string(&rep)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pyclass(frozen)]
pub struct DetectionWorkerHandle {
    inner: DetectionWorkerPool,
}

#[pymethods]
impl DetectionWorkerHandle {
    #[new]
    #[pyo3(signature = (worker_id, rules_json, window_seconds=300, allowed_lateness_secs=60))]
    fn new(
        worker_id: &str,
        rules_json: &str,
        window_seconds: i64,
        allowed_lateness_secs: i64,
    ) -> PyResult<Self> {
        if rules_json.len() > MAX_PAYLOAD_BYTES {
            return Err(PyValueError::new_err("Rules JSON exceeds 16 MiB bound."));
        }
        map_panic(|| {
            let inner = DetectionWorkerPool::new(
                worker_id,
                rules_json,
                window_seconds,
                allowed_lateness_secs,
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self { inner })
        })
    }

    fn reload_rules_json(&self, rules_json: &str) -> PyResult<u64> {
        if rules_json.len() > MAX_PAYLOAD_BYTES {
            return Err(PyValueError::new_err("Rules JSON exceeds 16 MiB bound."));
        }
        map_panic(|| {
            self.inner
                .reload_rules(rules_json)
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    fn evaluate_batch_json(&self, py: Python<'_>, events_json: &str) -> PyResult<String> {
        if events_json.len() > MAX_PAYLOAD_BYTES {
            return Err(PyValueError::new_err("Events JSON exceeds 16 MiB bound."));
        }
        map_panic(|| {
            py.detach(|| {
                let res = self
                    .inner
                    .process_batch_json(events_json)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                serde_json::to_string(&res)
                    .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
            })
        })
    }

    fn export_checkpoint_json(&self) -> PyResult<String> {
        map_panic(|| {
            let chk = self
                .inner
                .export_checkpoint()
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            serde_json::to_string(&chk)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    }

    fn restore_checkpoint_json(&self, checkpoint_json: &str) -> PyResult<()> {
        map_panic(|| {
            let chk: WorkerCheckpoint = serde_json::from_str(checkpoint_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid checkpoint JSON: {e}")))?;
            self.inner
                .restore_checkpoint(&chk)
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    fn health_metrics_json(&self) -> PyResult<String> {
        map_panic(|| {
            let h = self.inner.health_metrics();
            serde_json::to_string(&h)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    }

    fn shutdown(&self) {
        self.inner.initiate_shutdown();
    }
}

#[pyfunction]
fn normalize_ocsf_events_batch_json(
    py: Python<'_>,
    events_json: &str,
    default_source_name: &str,
    default_occurred_at_iso: &str,
) -> PyResult<String> {
    if events_json.len() > MAX_PAYLOAD_BYTES {
        return Err(PyValueError::new_err("Events JSON exceeds 16 MiB bound."));
    }
    map_panic(|| {
        py.detach(|| {
            let items: Vec<Value> = serde_json::from_str(events_json)
                .map_err(|e| PyValueError::new_err(format!("Invalid JSON array: {e}")))?;
            let mut out = Vec::with_capacity(items.len());
            for item in &items {
                out.push(
                    normalize_ocsf_event_value(item, default_source_name, default_occurred_at_iso)
                        .map_err(|e| PyValueError::new_err(e.to_string()))?,
                );
            }
            serde_json::to_string(&out)
                .map_err(|e| PyValueError::new_err(format!("Serialization failed: {e}")))
        })
    })
}

#[pymodule]
fn bankshield_rust_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CompiledRuleSet>()?;
    m.add_class::<DetectionWorkerHandle>()?;
    m.add_function(wrap_pyfunction!(engine_version, m)?)?;
    m.add_function(wrap_pyfunction!(abi_version, m)?)?;
    m.add_function(wrap_pyfunction!(compile_rules_json, m)?)?;
    m.add_function(wrap_pyfunction!(regex_validate_safe, m)?)?;
    m.add_function(wrap_pyfunction!(regex_is_match_safe, m)?)?;
    m.add_function(wrap_pyfunction!(redact_and_sanitize_json, m)?)?;
    m.add_function(wrap_pyfunction!(parse_syslog_line_json, m)?)?;
    m.add_function(wrap_pyfunction!(match_iocs_json, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_forensic_bytes_json, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_forensic_bytes_with_iocs_json, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_forensic_file_json, m)?)?;
    m.add_function(wrap_pyfunction!(compute_merkle_root_hex, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ed25519_sig, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_chain_links_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_chain_full_json, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_aes256_gcm, m)?)?;
    m.add_function(wrap_pyfunction!(constant_time_eq_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_file_hex, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_events_batch_json, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_ocsf_events_batch_json, m)?)?;
    m.add_function(wrap_pyfunction!(correlate_events_batch_json, m)?)?;
    m.add_function(wrap_pyfunction!(deduplicate_alerts_batch_json, m)?)?;
    m.add_function(wrap_pyfunction!(compute_alert_fingerprint_hex, m)?)?;
    Ok(())
}
