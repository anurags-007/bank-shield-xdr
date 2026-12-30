#![forbid(unsafe_code)]
//! PyO3 Python bindings for `bsx-core` with panic containment and GIL release.

use std::panic::{catch_unwind, AssertUnwindSafe};

use bsx_core::{
    compile_rules, evaluate_rules_for_batch, evaluate_rules_for_event, match_iocs_batch,
    parse_syslog_line, redact_sensitive_value, sha256_hex as core_sha256_hex, CompiledRule,
    RuleDefinition, ENGINE_VERSION,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde_json::Value;

const ABI_VERSION: u32 = 1;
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
fn sha256_hex(data: &[u8]) -> String {
    core_sha256_hex(data)
}

#[pymodule]
fn bankshield_rust_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CompiledRuleSet>()?;
    m.add_function(wrap_pyfunction!(engine_version, m)?)?;
    m.add_function(wrap_pyfunction!(abi_version, m)?)?;
    m.add_function(wrap_pyfunction!(compile_rules_json, m)?)?;
    m.add_function(wrap_pyfunction!(redact_and_sanitize_json, m)?)?;
    m.add_function(wrap_pyfunction!(parse_syslog_line_json, m)?)?;
    m.add_function(wrap_pyfunction!(match_iocs_json, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    Ok(())
}
