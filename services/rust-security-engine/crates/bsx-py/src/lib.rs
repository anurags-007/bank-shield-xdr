#![forbid(unsafe_code)]
//! PyO3 Python bindings for `bsx-core` and `bsx-forensics` with panic containment,
//! bounded allocations, GIL release, and zeroized secret buffers.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use bsx_core::{
    compile_rules, compute_merkle_root, constant_time_eq, decrypt_aes256_gcm_zeroized,
    evaluate_rules_for_batch, evaluate_rules_for_event, match_iocs_batch, parse_syslog_line,
    redact_sensitive_value, regex_is_match_bounded, safe_compile_regex,
    sha256_hex as core_sha256_hex, verify_audit_chain_links, verify_ed25519_pem_b64,
    AuditChainEntry, CompiledRule, RuleDefinition, ENGINE_VERSION,
};
use bsx_forensics::{analyze_bytes, analyze_file_streaming, DEFAULT_MAX_EVIDENCE_BYTES};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::Value;

const ABI_VERSION: u32 = 2;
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
            py.allow_threads(|| {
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
            py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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
        py.allow_threads(|| {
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

#[pymodule]
fn bankshield_rust_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CompiledRuleSet>()?;
    m.add_function(wrap_pyfunction!(engine_version, m)?)?;
    m.add_function(wrap_pyfunction!(abi_version, m)?)?;
    m.add_function(wrap_pyfunction!(compile_rules_json, m)?)?;
    m.add_function(wrap_pyfunction!(regex_validate_safe, m)?)?;
    m.add_function(wrap_pyfunction!(regex_is_match_safe, m)?)?;
    m.add_function(wrap_pyfunction!(redact_and_sanitize_json, m)?)?;
    m.add_function(wrap_pyfunction!(parse_syslog_line_json, m)?)?;
    m.add_function(wrap_pyfunction!(match_iocs_json, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_forensic_bytes_json, m)?)?;
    m.add_function(wrap_pyfunction!(analyze_forensic_file_json, m)?)?;
    m.add_function(wrap_pyfunction!(compute_merkle_root_hex, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ed25519_sig, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_chain_links_json, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_aes256_gcm, m)?)?;
    m.add_function(wrap_pyfunction!(constant_time_eq_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    Ok(())
}
