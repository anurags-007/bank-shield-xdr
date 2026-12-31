# BANK-SHIELD XDR 2.1 — Comprehensive Rust Security Hardening Report

**Document ID:** `DOC-42`  
**Branch:** `feat/v2.0-polyglot-rust-prototype`  
**Engine Version:** `2.1.0-rust` (`ABI_VERSION = 2`, `#![forbid(unsafe_code)]` across `bsx-core`, `bsx-forensics`, `bsx-py`)

---

## 1. Regex Attack Surface Inventory & ReDoS Remediation
- **Trusted Constant Regexes (Retained in Python):** `auth/schemas.py` (`_EMAIL_RE`), `core/middleware.py` (`_SAFE_CORR_RE`), `graph/neo4j_adapter.py` (`_SAFE_IDENT_RE`), `siem/normalizer.py` (`_CONTROL_CHAR_RE`), `correlation/investigations_engine.py` (`_CLAUSE_RE`, `\s+OR\s+`, `\s+AND\s+`).
- **Untrusted / Dynamic Regexes (Migrated to Rust):**
  - `siem/rule_engine.py`: Both batch rule evaluation (`RustRuleEvaluator`) and single-event `evaluate_condition()` (`regex_is_match_safe_rust`) now execute on Rust's finite-automaton `regex` crate (bounded `size_limit = 1 MiB`, `MAX_REGEX_LEN = 128`, `MAX_REGEX_INPUT_LEN = 1024`, bounded 512-entry cache) rather than Python's backtracking `re`.
  - Structural ReDoS guards reject backreferences (`\1`–`\9`), lookarounds (`(?=...)`), nested quantifiers (`(a+)+`), and quantified alternations (`(a|aa)+`).

---

## 2. Memory-Safe Forensic Static Analyzer (`bsx-forensics`)
- Implemented in `services/rust-security-engine/crates/bsx-forensics/` (`#![forbid(unsafe_code)]`) and wired into `backend/app/forensics/vault_engine.py` (`run_safe_static_analysis`).
- **Capabilities:** Streaming SHA-256 (`64 KiB` chunks), magic-byte identification (`PE_EXECUTABLE`, `ELF_EXECUTABLE`, `PDF_DOCUMENT`, `ZIP_ARCHIVE`, `GZIP_ARCHIVE`, `PNG_IMAGE`, `ASCII_TEXT`, `BINARY_BLOB`), Shannon entropy (`0.0`–`8.0`), `aho-corasick` signature scanning, bounded string extraction (`64` strings max), symlink/path-traversal rejection, and `5 MiB` default size cap.
- **Boundary Note:** Memory-safe Rust is not an OS sandbox and `bsx-forensics` is a bounded static analyzer, not a full YARA/antivirus engine; uploaded artifacts are never executed or auto-extracted.

---

## 3. Sensitive Memory & Secret Zeroization (`zeroize`)
- `bsx-core` implements `SecretBytes` (`#[derive(Zeroize, ZeroizeOnDrop)]` with redacted `Debug`) and `decrypt_aes256_gcm_zeroized()` using `Zeroizing<Vec<u8>>` + `aes-gcm` + `subtle::ConstantTimeEq`.
- **Residual Boundary Note:** `zeroize` wipes Rust-owned heap buffers on drop, but cannot erase copies already held in Python's managed heap, OS swap, crash dumps, or CPU registers.

---

## 4. Merkle, Ed25519 & Audit Chain Verification
- `bsx-core` implements `compute_merkle_root()` (exact parity with Python `_merkle_root`), `verify_ed25519_pem_b64()` (`ed25519-dalek` + `pkcs8`), and `verify_audit_chain_links()` (`sha2` + `subtle::ConstantTimeEq`).
- Faster verification in Rust does not convert local filesystem/SQLite storage into immutable WORM storage.

---

## 5. Property-Based Testing, Supply Chain & Verification Results
- **`proptest` Suites:** `prop_parse_syslog_never_panics`, `prop_safe_compile_regex_never_panics`, `prop_redact_and_merkle_never_panic` (`bsx-core`: `7/7` passed), `prop_analyze_bytes_never_panics` (`bsx-forensics`: `2/2` passed). *(Finite property testing improves confidence but does not mathematically prove absence of all bugs.)*
- **Supply Chain (`deny.toml`):** Enforces approved OSS licenses (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Unicode-3.0`, `Zlib`), crates.io-only sources, and vulnerability/yanked-crate denial. `cargo-audit` / `cargo-deny` are configured in CI (`NOT_FOUND` locally on Windows host).
- **Regression & Flagship:** `ruff` (`0`), `bandit` (`0`), `pytest` targeted security/polyglot/forensics (`22 passed`), `vitest` (`10/10`), `vite build` (pass), `run_flagship_scenarios.py` (`SCENARIOS_A_G_OK`, `DELTA_PAISE = 0`).
