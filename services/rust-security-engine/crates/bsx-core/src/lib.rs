#![forbid(unsafe_code)]
//! BANK-SHIELD XDR 2.0 — Core Safe Rust Security Engine (`bsx-core`).
//!
//! Provides linear-time SIEM rule evaluation, ReDoS-guarded regex compilation,
//! Aho-Corasick multi-pattern IOC matching, bounded JSON/Syslog normalization
//! with sensitive-field redaction, and SHA-256 evidence hashing.

use aho_corasick::AhoCorasickBuilder;
use rayon::prelude::*;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod correlation;
pub mod normalization;
pub mod ocsf;
pub mod worker;

pub const ENGINE_VERSION: &str = "2.2.0-rust";
pub const MAX_REGEX_LEN: usize = 128;
pub const MAX_REGEX_INPUT_LEN: usize = 1024;
pub const MAX_REGEX_CACHE_SIZE: usize = 512;
pub const MAX_CONDITION_DEPTH: usize = 8;
pub const MAX_REDACT_DEPTH: usize = 6;
pub const MAX_LIST_ITEMS: usize = 100;

const SENSITIVE_FIELD_PATTERNS: &[&str] = &[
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
];

#[derive(Debug, Error)]
pub enum BsxError {
    #[error("Rule parse error: {0}")]
    RuleParse(String),
    #[error("Invalid JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("Input size limit exceeded: {0}")]
    InputTooLarge(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleDefinition {
    pub rule_code: String,
    pub conditions: Value,
}

#[derive(Debug, Clone)]
pub enum CompiledCondition {
    AllOf(Vec<CompiledCondition>),
    AnyOf(Vec<CompiledCondition>),
    Not(Box<CompiledCondition>),
    Predicate {
        field_parts: Vec<String>,
        is_metadata: bool,
        op: PredicateOp,
    },
}

#[derive(Debug, Clone)]
pub enum PredicateOp {
    Exists,
    Equals(Value),
    NotEquals(Value),
    In(Vec<Value>),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Regex(Regex),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule_code: String,
    pub condition: CompiledCondition,
}

/// Structural ReDoS & extension guard matching Python `rule_engine.py`.
pub fn check_regex_safety(pattern: &str) -> Result<(), BsxError> {
    if pattern.chars().count() > MAX_REGEX_LEN {
        return Err(BsxError::RuleParse(format!(
            "Regex pattern exceeds {MAX_REGEX_LEN} characters."
        )));
    }
    #[derive(Clone, Copy)]
    struct Frame {
        has_quant: bool,
        has_alt: bool,
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    let mut escaped = false;
    let mut in_char_class = false;
    let mut unbounded_quants = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            if ch.is_ascii_digit() && ch != '0' {
                return Err(BsxError::RuleParse(
                    "Regex backreferences (\\1-\\9) rejected (ReDoS guard).".into(),
                ));
            }
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '[' && !in_char_class {
            in_char_class = true;
            i += 1;
            continue;
        }
        if ch == ']' && in_char_class {
            in_char_class = false;
            i += 1;
            continue;
        }
        if in_char_class {
            i += 1;
            continue;
        }
        if ch == '(' {
            if i + 1 < chars.len()
                && chars[i + 1] == '?'
                && !(i + 2 < chars.len() && chars[i + 2] == ':')
            {
                return Err(BsxError::RuleParse(
                    "Regex lookarounds and extension groups rejected (ReDoS guard).".into(),
                ));
            }
            stack.push(Frame {
                has_quant: false,
                has_alt: false,
            });
            i += 1;
            continue;
        }
        if ch == '|' {
            if let Some(top) = stack.last_mut() {
                top.has_alt = true;
            }
            i += 1;
            continue;
        }
        if ch == ')' {
            let group = stack.pop().unwrap_or(Frame {
                has_quant: false,
                has_alt: false,
            });
            let is_rep = i + 1 < chars.len() && matches!(chars[i + 1], '+' | '*' | '{' | '?');
            if is_rep && (group.has_quant || group.has_alt) {
                return Err(BsxError::RuleParse(
                    "Nested quantifier or quantified alternation rejected (ReDoS guard).".into(),
                ));
            }
            if let Some(top) = stack.last_mut() {
                if group.has_quant || is_rep {
                    top.has_quant = true;
                }
                if group.has_alt {
                    top.has_alt = true;
                }
            }
            i += 1;
            continue;
        }
        if ch == '+' || ch == '*' {
            unbounded_quants += 1;
            if unbounded_quants > 1 {
                return Err(BsxError::RuleParse(
                    "Excessive unbounded quantifiers rejected (ReDoS guard).".into(),
                ));
            }
            if let Some(top) = stack.last_mut() {
                top.has_quant = true;
            }
        } else if ch == '?' {
            if let Some(top) = stack.last_mut() {
                top.has_quant = true;
            }
        } else if ch == '{' {
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == '}') {
                if chars[i + 1..i + 1 + rel_close]
                    .iter()
                    .any(|c| c.is_ascii_digit())
                {
                    if let Some(top) = stack.last_mut() {
                        top.has_quant = true;
                    }
                }
            }
        }
        i += 1;
    }
    Ok(())
}

pub fn safe_compile_regex(pattern: &str) -> Result<Regex, BsxError> {
    check_regex_safety(pattern)?;
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| BsxError::RuleParse(format!("Invalid regex pattern: {e}")))
}

fn value_to_string_lossy(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn value_to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

pub fn compile_condition(node: &Value, depth: usize) -> Result<CompiledCondition, BsxError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(BsxError::RuleParse(
            "Condition tree exceeds max nesting depth (8).".into(),
        ));
    }
    let obj = node
        .as_object()
        .ok_or_else(|| BsxError::RuleParse("Condition node must be an object.".into()))?;

    if let Some(children) = obj.get("all_of") {
        let arr = children
            .as_array()
            .ok_or_else(|| BsxError::RuleParse("'all_of' must be an array.".into()))?;
        let mut compiled = Vec::with_capacity(arr.len());
        for c in arr {
            compiled.push(compile_condition(c, depth + 1)?);
        }
        return Ok(CompiledCondition::AllOf(compiled));
    }
    if let Some(children) = obj.get("any_of") {
        let arr = children
            .as_array()
            .ok_or_else(|| BsxError::RuleParse("'any_of' must be an array.".into()))?;
        let mut compiled = Vec::with_capacity(arr.len());
        for c in arr {
            compiled.push(compile_condition(c, depth + 1)?);
        }
        return Ok(CompiledCondition::AnyOf(compiled));
    }
    if let Some(child) = obj.get("not") {
        return Ok(CompiledCondition::Not(Box::new(compile_condition(
            child,
            depth + 1,
        )?)));
    }

    let op_str = obj
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BsxError::RuleParse("Unsupported or missing rule operator.".into()))?;
    let field = obj.get("field").and_then(|v| v.as_str()).unwrap_or("");
    let expected = obj.get("value").cloned().unwrap_or(Value::Null);

    let (is_metadata, field_parts) = if let Some(rest) = field.strip_prefix("metadata.") {
        (
            true,
            rest.split('.').map(ToString::to_string).collect::<Vec<_>>(),
        )
    } else {
        (false, vec![field.to_string()])
    };

    let op = match op_str {
        "exists" => PredicateOp::Exists,
        "equals" => PredicateOp::Equals(expected),
        "not_equals" => PredicateOp::NotEquals(expected),
        "in" => {
            let list = expected.as_array().cloned().unwrap_or_default();
            PredicateOp::In(list)
        }
        "contains" => PredicateOp::Contains(value_to_string_lossy(&expected).to_lowercase()),
        "startswith" => PredicateOp::StartsWith(value_to_string_lossy(&expected).to_lowercase()),
        "endswith" => PredicateOp::EndsWith(value_to_string_lossy(&expected).to_lowercase()),
        "regex" => {
            let pat = value_to_string_lossy(&expected);
            PredicateOp::Regex(safe_compile_regex(&pat)?)
        }
        "gt" | "gte" | "lt" | "lte" => {
            let num = value_to_f64(&expected).unwrap_or(f64::NAN);
            match op_str {
                "gt" => PredicateOp::Gt(num),
                "gte" => PredicateOp::Gte(num),
                "lt" => PredicateOp::Lt(num),
                _ => PredicateOp::Lte(num),
            }
        }
        other => {
            return Err(BsxError::RuleParse(format!(
                "Unsupported rule operator: {other}"
            )))
        }
    };

    Ok(CompiledCondition::Predicate {
        field_parts,
        is_metadata,
        op,
    })
}

pub fn compile_rules(defs: &[RuleDefinition]) -> Result<Vec<CompiledRule>, BsxError> {
    let mut out = Vec::with_capacity(defs.len());
    for d in defs {
        out.push(CompiledRule {
            rule_code: d.rule_code.clone(),
            condition: compile_condition(&d.conditions, 0)?,
        });
    }
    Ok(out)
}

fn resolve_field<'a>(event: &'a Value, is_metadata: bool, parts: &[String]) -> Option<&'a Value> {
    let obj = event.as_object()?;
    if is_metadata {
        let mut cur = obj.get("metadata")?;
        for part in parts {
            cur = cur.as_object()?.get(part.as_str())?;
        }
        Some(cur)
    } else {
        obj.get(parts.first()?.as_str())
    }
}

fn values_equal_ci(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(a), Value::String(e)) => a.to_lowercase() == e.to_lowercase(),
        (Value::Number(a), Value::Number(e)) => {
            if let (Some(ai), Some(ei)) = (a.as_i64(), e.as_i64()) {
                ai == ei
            } else if let (Some(af), Some(ef)) = (a.as_f64(), e.as_f64()) {
                af == ef
            } else {
                false
            }
        }
        _ => actual == expected,
    }
}

pub fn evaluate_condition(event: &Value, cond: &CompiledCondition) -> bool {
    match cond {
        CompiledCondition::AllOf(children) => children.iter().all(|c| evaluate_condition(event, c)),
        CompiledCondition::AnyOf(children) => children.iter().any(|c| evaluate_condition(event, c)),
        CompiledCondition::Not(child) => !evaluate_condition(event, child),
        CompiledCondition::Predicate {
            field_parts,
            is_metadata,
            op,
        } => {
            let actual_opt = resolve_field(event, *is_metadata, field_parts);
            if matches!(op, PredicateOp::Exists) {
                return matches!(actual_opt, Some(v) if !v.is_null());
            }
            let Some(actual) = actual_opt else {
                return false;
            };
            if actual.is_null() {
                return false;
            }
            match op {
                PredicateOp::Exists => true,
                PredicateOp::Equals(exp) => values_equal_ci(actual, exp),
                PredicateOp::NotEquals(exp) => actual != exp,
                PredicateOp::In(list) => {
                    if let Some(a_str) = actual.as_str() {
                        let a_low = a_str.to_lowercase();
                        list.iter()
                            .any(|item| value_to_string_lossy(item).to_lowercase() == a_low)
                    } else {
                        list.iter().any(|item| actual == item)
                    }
                }
                PredicateOp::Contains(exp_low) => value_to_string_lossy(actual)
                    .to_lowercase()
                    .contains(exp_low),
                PredicateOp::StartsWith(exp_low) => value_to_string_lossy(actual)
                    .to_lowercase()
                    .starts_with(exp_low),
                PredicateOp::EndsWith(exp_low) => value_to_string_lossy(actual)
                    .to_lowercase()
                    .ends_with(exp_low),
                PredicateOp::Regex(re) => {
                    let s = value_to_string_lossy(actual);
                    let bounded: String = s.chars().take(MAX_REGEX_INPUT_LEN).collect();
                    re.is_match(&bounded)
                }
                PredicateOp::Gt(e)
                | PredicateOp::Gte(e)
                | PredicateOp::Lt(e)
                | PredicateOp::Lte(e) => {
                    if e.is_nan() {
                        return false;
                    }
                    let Some(a) = value_to_f64(actual) else {
                        return false;
                    };
                    match op {
                        PredicateOp::Gt(_) => a > *e,
                        PredicateOp::Gte(_) => a >= *e,
                        PredicateOp::Lt(_) => a < *e,
                        PredicateOp::Lte(_) => a <= *e,
                        _ => false,
                    }
                }
            }
        }
    }
}

pub fn evaluate_rules_for_event(rules: &[CompiledRule], event: &Value) -> Vec<String> {
    rules
        .iter()
        .filter(|r| evaluate_condition(event, &r.condition))
        .map(|r| r.rule_code.clone())
        .collect()
}

pub fn evaluate_rules_for_batch(rules: &[CompiledRule], events: &[Value]) -> Vec<Vec<String>> {
    if events.len() >= 256 {
        events
            .par_iter()
            .map(|ev| evaluate_rules_for_event(rules, ev))
            .collect()
    } else {
        events
            .iter()
            .map(|ev| evaluate_rules_for_event(rules, ev))
            .collect()
    }
}

pub fn match_iocs_batch(
    patterns: &[String],
    texts: &[String],
) -> Result<Vec<Vec<usize>>, BsxError> {
    let ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(patterns)
        .map_err(|e| BsxError::RuleParse(format!("Failed to build IOC matcher: {e}")))?;

    Ok(texts
        .par_iter()
        .map(|t| {
            let mut ids: Vec<usize> = ac.find_iter(t).map(|m| m.pattern().as_usize()).collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        })
        .collect())
}

pub fn sanitize_text(val: &str, max_len: usize) -> String {
    let cleaned: String = val
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\x00'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f') {
                ' '
            } else {
                c
            }
        })
        .collect();
    cleaned.trim().chars().take(max_len).collect()
}

pub fn redact_sensitive_value(val: &Value, depth: usize) -> Value {
    if depth > MAX_REDACT_DEPTH {
        return Value::String("[DEPTH_LIMIT]".into());
    }
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let low = k.to_lowercase();
                if SENSITIVE_FIELD_PATTERNS.iter().any(|p| low.contains(p)) {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), redact_sensitive_value(v, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .take(MAX_LIST_ITEMS)
                .map(|item| redact_sensitive_value(item, depth + 1))
                .collect(),
        ),
        Value::String(s) => Value::String(sanitize_text(s, 1000)),
        other => other.clone(),
    }
}

pub fn parse_syslog_line(line: &str) -> Result<Value, BsxError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(BsxError::RuleParse("Empty syslog line.".into()));
    }
    if trimmed.len() > 16_384 {
        return Err(BsxError::InputTooLarge(
            "Syslog line exceeds 16 KiB.".into(),
        ));
    }
    let (pri, rest) = if let Some(after_lt) = trimmed.strip_prefix('<') {
        if let Some(gt_idx) = after_lt.find('>') {
            let pri_val = after_lt[..gt_idx].parse::<u16>().ok();
            (pri_val, after_lt[gt_idx + 1..].trim_start())
        } else {
            (None, trimmed)
        }
    } else {
        (None, trimmed)
    };
    let severity = match pri.map(|p| p % 8) {
        Some(0..=2) => "CRITICAL",
        Some(3) => "HIGH",
        Some(4) => "MEDIUM",
        Some(5..=6) => "LOW",
        _ => "INFO",
    };
    Ok(serde_json::json!({
        "source_type": "syslog",
        "severity": severity,
        "syslog_pri": pri,
        "summary": sanitize_text(rest, 255),
        "raw_sanitized": sanitize_text(rest, 1000),
    }))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// ---- Phase R2: Bounded Regex Cache & Single-Event / Threat-Hunt Safe Matcher ----

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

type RegexCacheState = (Vec<String>, HashMap<String, Regex>);
static REGEX_CACHE: OnceLock<Mutex<RegexCacheState>> = OnceLock::new();

pub fn regex_is_match_bounded(pattern: &str, text: &str) -> Result<bool, BsxError> {
    let cache = REGEX_CACHE.get_or_init(|| Mutex::new((Vec::new(), HashMap::new())));
    let compiled = {
        let mut guard = cache
            .lock()
            .map_err(|_| BsxError::RuleParse("Regex cache lock poisoned.".into()))?;
        if let Some(re) = guard.1.get(pattern) {
            re.clone()
        } else {
            let re = safe_compile_regex(pattern)?;
            if guard.0.len() >= MAX_REGEX_CACHE_SIZE {
                if let Some(oldest) = guard.0.first().cloned() {
                    guard.0.remove(0);
                    guard.1.remove(&oldest);
                }
            }
            guard.0.push(pattern.to_string());
            guard.1.insert(pattern.to_string(), re.clone());
            re
        }
    };
    let bounded: String = text.chars().take(MAX_REGEX_INPUT_LEN).collect();
    Ok(compiled.is_match(&bounded))
}

// ---- Phase R5: Zeroized Sensitive Memory & Constant-Time Helpers ----

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn decrypt_aes256_gcm_zeroized(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BsxError> {
    if key.len() != 32 || nonce.len() != 12 {
        return Err(BsxError::RuleParse(
            "AES-256-GCM requires 32-byte key and 12-byte nonce.".into(),
        ));
    }
    let key_z = Zeroizing::new(key.to_vec());
    let cipher = Aes256Gcm::new_from_slice(&key_z)
        .map_err(|_| BsxError::RuleParse("Invalid AES-256-GCM key.".into()))?;
    let nonce_arr = Nonce::try_from(nonce)
        .map_err(|_| BsxError::RuleParse("AES-256-GCM requires a 12-byte nonce.".into()))?;
    let pt = cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| BsxError::RuleParse("AES-256-GCM authentication failed.".into()))?;
    Ok(Zeroizing::new(pt))
}

// ---- Phase R6: Merkle Tree, Ed25519 Signature & Audit Chain Verification ----

use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub fn compute_merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"EMPTY_MERKLE_TREE");
    }
    let mut cur: Vec<String> = leaves.to_vec();
    while cur.len() > 1 {
        if cur.len() % 2 == 1 {
            if let Some(last) = cur.last().cloned() {
                cur.push(last);
            }
        }
        let mut next = Vec::with_capacity(cur.len() / 2);
        for [left, right] in cur.as_chunks::<2>().0 {
            let combined = format!("{left}{right}");
            next.push(sha256_hex(combined.as_bytes()));
        }
        cur = next;
    }
    cur.into_iter()
        .next()
        .unwrap_or_else(|| sha256_hex(b"EMPTY_MERKLE_TREE"))
}

pub fn verify_ed25519_pem_b64(
    pub_pem: &str,
    message: &[u8],
    sig_b64: &str,
) -> Result<bool, BsxError> {
    let vk = VerifyingKey::from_public_key_pem(pub_pem)
        .map_err(|e| BsxError::RuleParse(format!("Invalid Ed25519 PEM: {e}")))?;
    let sig_bytes = B64
        .decode(sig_b64.trim())
        .map_err(|e| B64ErrorWrap(e.to_string()).into_bsx())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| BsxError::RuleParse(format!("Invalid Ed25519 signature length: {e}")))?;
    Ok(vk.verify(message, &sig).is_ok())
}

struct B64ErrorWrap(String);
impl B64ErrorWrap {
    fn into_bsx(self) -> BsxError {
        BsxError::RuleParse(format!("Invalid base64 signature: {}", self.0))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditChainEntry {
    pub sequence_no: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditChainFullEntry {
    pub sequence_no: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub actor_user_id: Option<String>,
    pub actor_email: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub outcome: String,
    pub ip_address: String,
    pub correlation_id: String,
    pub details_json: String,
    pub created_at_iso: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub total_checked: usize,
    pub broken_at_sequence: Option<u64>,
    pub reason: String,
}

/// Verify audit hash chain links AND full canonical SHA-256 entry hashes in constant time.
pub fn verify_audit_chain_full(entries: &[AuditChainFullEntry]) -> AuditChainVerification {
    if entries.is_empty() {
        return AuditChainVerification {
            valid: true,
            total_checked: 0,
            broken_at_sequence: None,
            reason: "No audit entries recorded yet.".into(),
        };
    }
    let mut expected_prev = "0".repeat(64);
    for (expected_seq, row) in (1u64..).zip(entries.iter()) {
        if row.sequence_no != expected_seq {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: format!(
                    "Sequence gap detected: expected {expected_seq}, found {}.",
                    row.sequence_no
                ),
            };
        }
        if !constant_time_eq(row.prev_hash.as_bytes(), expected_prev.as_bytes()) {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: "Previous hash link mismatch.".into(),
            };
        }
        let canonical_obj = json!({
            "action": row.action,
            "actor_email": row.actor_email,
            "actor_user_id": row.actor_user_id,
            "correlation_id": row.correlation_id,
            "created_at_iso": row.created_at_iso,
            "details_json": row.details_json,
            "ip_address": row.ip_address,
            "outcome": row.outcome,
            "prev_hash": row.prev_hash,
            "resource_id": row.resource_id,
            "resource_type": row.resource_type,
            "sequence_no": row.sequence_no,
        });
        let Ok(serialized) = serde_json::to_string(&canonical_obj) else {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: "Audit serialization error.".into(),
            };
        };
        let recomputed = sha256_hex(serialized.as_bytes());
        if !constant_time_eq(recomputed.as_bytes(), row.entry_hash.as_bytes()) {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: "Entry hash verification mismatch (payload tampered).".into(),
            };
        }
        expected_prev = row.entry_hash.clone();
    }
    AuditChainVerification {
        valid: true,
        total_checked: entries.len(),
        broken_at_sequence: None,
        reason: "Full audit payload & hash chain verified in Rust.".into(),
    }
}

pub fn verify_audit_chain_links(entries: &[AuditChainEntry]) -> AuditChainVerification {
    if entries.is_empty() {
        return AuditChainVerification {
            valid: true,
            total_checked: 0,
            broken_at_sequence: None,
            reason: "No audit entries recorded yet.".into(),
        };
    }
    let mut expected_prev = "0".repeat(64);
    for (expected_seq, row) in (1u64..).zip(entries.iter()) {
        if row.sequence_no != expected_seq {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: format!(
                    "Sequence gap detected: expected {expected_seq}, found {}.",
                    row.sequence_no
                ),
            };
        }
        if !constant_time_eq(row.prev_hash.as_bytes(), expected_prev.as_bytes()) {
            return AuditChainVerification {
                valid: false,
                total_checked: (expected_seq - 1) as usize,
                broken_at_sequence: Some(row.sequence_no),
                reason: "Previous hash link mismatch.".into(),
            };
        }
        expected_prev = row.entry_hash.clone();
    }
    AuditChainVerification {
        valid: true,
        total_checked: entries.len(),
        broken_at_sequence: None,
        reason: "Full audit chain verified (Rust constant-time link check).".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn redos_patterns_rejected() {
        assert!(safe_compile_regex("(a+)+").is_err());
        assert!(safe_compile_regex("(a|aa)+").is_err());
        assert!(safe_compile_regex(r"(a)\1").is_err());
        assert!(safe_compile_regex("(?=abc)a").is_err());
        assert!(safe_compile_regex(r"(?:failed|denied).*(?:login|token)").is_ok());
    }

    #[test]
    fn rule_eval_and_metadata_path() {
        let defs = vec![RuleDefinition {
            rule_code: "R-AUTH-1".into(),
            conditions: json!({
                "all_of": [
                    {"field": "category", "op": "equals", "value": "auth"},
                    {"field": "metadata.src_ip", "op": "startswith", "value": "10.0."},
                    {"field": "summary", "op": "regex", "value": "(?:failed|denied).*login"}
                ]
            }),
        }];
        let compiled = compile_rules(&defs).unwrap();
        let ev = json!({
            "category": "AUTH",
            "summary": "Failed Login from 10.0.0.5",
            "metadata": {"src_ip": "10.0.0.5"}
        });
        assert_eq!(evaluate_rules_for_event(&compiled, &ev), vec!["R-AUTH-1"]);
    }

    #[test]
    fn redaction_and_syslog() {
        let raw = json!({"user": "alice", "mfa_secret": "JBSWY3DPEHPK3PXP", "nested": {"api_key": "xyz"}});
        let red = redact_sensitive_value(&raw, 0);
        assert_eq!(red["mfa_secret"], "[REDACTED]");
        assert_eq!(red["nested"]["api_key"], "[REDACTED]");
        let sys = parse_syslog_line("<34>Dec 30 12:00:00 host app: failed login\n").unwrap();
        assert_eq!(sys["severity"], "CRITICAL");
    }

    #[test]
    fn merkle_and_zeroize_and_audit_links() {
        assert_eq!(compute_merkle_root(&[]), sha256_hex(b"EMPTY_MERKLE_TREE"));
        let r = compute_merkle_root(&["a".into(), "b".into(), "c".into()]);
        assert_eq!(r.len(), 64);

        let sec = SecretBytes::new(vec![1, 2, 3, 4]);
        assert_eq!(format!("{sec:?}"), "SecretBytes([REDACTED])");
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));

        let chain = vec![
            AuditChainEntry {
                sequence_no: 1,
                prev_hash: "0".repeat(64),
                entry_hash: "h1".into(),
            },
            AuditChainEntry {
                sequence_no: 2,
                prev_hash: "h1".into(),
                entry_hash: "h2".into(),
            },
        ];
        assert!(verify_audit_chain_links(&chain).valid);
    }

    proptest! {
        #[test]
        fn prop_parse_syslog_never_panics(s in ".*") {
            let _ = parse_syslog_line(&s);
        }

        #[test]
        fn prop_safe_compile_regex_never_panics(pat in ".*") {
            let _ = safe_compile_regex(&pat);
        }

        #[test]
        fn prop_redact_and_merkle_never_panic(
            k in "[a-z_]{1,20}",
            v in ".*",
            leaves in proptest::collection::vec("[0-9a-f]{64}", 0..16),
        ) {
            let val = json!({ k: v });
            let _ = redact_sensitive_value(&val, 0);
            let root = compute_merkle_root(&leaves);
            prop_assert_eq!(root.len(), 64);
        }

        #[test]
        fn prop_normalize_and_correlate_never_panic(
            src in prop::sample::select(vec!["syslog", "windows_event_log", "linux_auditd", "suricata_eve", "zeek_json", "unknown"]),
            evt in "[A-Za-z0-9_]{0,30}",
            msg in ".*",
            ts in 1700000000i64..1800000000i64,
        ) {
            let raw = json!({"source_type": src, "event_type": evt, "summary": msg, "metadata": {"password": msg}});
            if let Ok(norm) = normalization::normalize_event_value(&raw, "prop-src", "2026-12-31T00:00:00Z") {
                prop_assert_eq!(norm["metadata"]["password"].as_str(), Some("[REDACTED]"));
            }
            let mut corr = correlation::StatefulCorrelator::new(300);
            let res = corr.evaluate_batch(&[correlation::CorrInputEvent {
                event_id: "e1".into(),
                event_type: evt,
                category: "AUTH".into(),
                ip_address: "198.51.100.1".into(),
                destination_ip: Some("203.0.113.5".into()),
                destination_port: Some(443),
                actor_user_id: Some("u1".into()),
                customer_id: Some("c1".into()),
                timestamp_epoch_s: ts,
            }]);
            prop_assert_eq!(res.processed, 1);
        }
    }

    #[test]
    fn stateful_correlation_and_fingerprint_dedup() {
        let mut corr = correlation::StatefulCorrelator::new(300);
        let mut evs = Vec::new();
        for i in 0..6 {
            evs.push(correlation::CorrInputEvent {
                event_id: format!("ev-{i}"),
                event_type: "AUTH_LOGIN_FAILED".into(),
                category: "AUTH".into(),
                ip_address: "198.51.100.88".into(),
                destination_ip: None,
                destination_port: None,
                actor_user_id: Some(format!("user-{i}")),
                customer_id: None,
                timestamp_epoch_s: 1767200000 + i * 5,
            });
        }
        let res = corr.evaluate_batch(&evs);
        let codes: Vec<&str> = res
            .detections
            .iter()
            .map(|d| d.rule_code.as_str())
            .collect();
        assert!(codes.contains(&"CORR-RUST-BRUTE-FORCE"));
        assert!(codes.contains(&"CORR-RUST-PASSWORD-SPRAY"));

        // Repeating same bucket triggers bounded dedupe
        let res2 = corr.evaluate_batch(&evs);
        assert!(res2.detections.is_empty());
    }
}
