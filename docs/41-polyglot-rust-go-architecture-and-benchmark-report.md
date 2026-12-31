# BANK-SHIELD XDR 2.0 — Polyglot Architecture, Security & Benchmark Report

**Document ID:** `DOC-41`  
**Branch:** `feat/v2.0-polyglot-rust-prototype` (Base: `d6f2c81`)  
**Scope:** Rust Security Engine (`bsx-core` / `bsx-py`), Go Telemetry Collector (`services/go-telemetry`), Python Control Plane Integration, Differential Testing, & 10k/100k Benchmarks

---

## 1. Polyglot Architecture & Language Responsibility Matrix

```mermaid
flowchart LR
    GO["Go Telemetry Collector<br/>(services/go-telemetry)<br/>HTTP/Syslog Ingest, Rate Limit,<br/>Durable JSONL WAL + DLQ, SSRF Guard"] -->|Authenticated HTTP POST| PY["FastAPI Control Plane (Python 3.12)<br/>Auth, MFA/KMS, Double-Entry Ledger,<br/>Fraud ML/SHAP, UEBA, Graph, SOAR, GRC"]
    PY -->|PyO3 FFI (GIL Released)| RUST["Rust Security Engine (bsx-core / bsx-py)<br/>Linear-Time Regex, Pre-Compiled Rule AST,<br/>Aho-Corasick IOC, Redaction, SHA-256"]
    RUST -->|Matched Rule Codes| PY
    UI["React 18 + TypeScript UI"] -->|HTTPS / REST / SSE| PY
```

| Language | Responsibility | Preserved / Migrated |
|---|---|---|
| **Rust (`bsx-core`, `bsx-py`)** | Pre-compiled SIEM rule AST, linear-time `regex`, `aho-corasick` IOC matching, JSON/Syslog redaction & parsing, SHA-256 hashing | `#![forbid(unsafe_code)]`, panic-contained PyO3 FFI, monitored Python fallback |
| **Go (`services/go-telemetry`)** | Concurrent HTTP telemetry ingest, bearer auth, per-IP rate limiting, bounded worker pool, durable JSONL WAL + DLQ, atomic checkpoints, Prometheus `/metrics` | Pure Go stdlib (zero third-party Go dependencies), SSRF-guarded forwarder |
| **Python 3.12 (FastAPI)** | Authoritative double-entry ledger, Maker-Checker, Auth/MFA/KMS (`Phase 17A`), Fraud ML/XAI, UEBA, Graph, SOAR, GRC, Alembic migrations | 100% preserved; `rule_engine.py` delegates batch rule evaluation to `bsx-py` |
| **TypeScript (React 18)** | Wazuh/Splunk-inspired SOC Command Center (38 views, dark/light themes) | 100% preserved (`10/10` Vitest, `vite build` pass) |

---

## 2. Toolchain Verification Report (Windows 11 Lab)
- **Rust:** `rustup 1.29.3`, `rustc 1.101.0`, `cargo 1.101.0` (`Rustlang.Rustup`)
- **MSVC Linker:** `Microsoft.VisualStudio.2022.BuildTools` (`17.14.47`, `VCTools` workload)
- **PyO3 / Maturin:** `maturin 1.17.3`, `pyo3 0.23.5` (`bankshield-rust-engine 2.0.0` built in `--release`)
- **Go:** `go1.27.5 windows/amd64` (`GoLang.Go`)
- **Python & Node:** `Python 3.12.10` (`.venv`), `Node v24.22.1`, `npm 11.19.1`

---

## 3. Detection Compatibility & Differential Testing
- **Evaluated Corpus:** All 42+ seeded SIEM rules (`ensure_default_rules`), Sigma YAML rule (`sample_banking_brute_force.yml`), all 12 operators (`equals`, `not_equals`, `in`, `contains`, `startswith`, `endswith`, `regex`, `gt`, `gte`, `lt`, `lte`, `exists`), nested `all_of`/`any_of`/`not`, missing fields, Unicode (`₹`), numeric bounds, and `metadata.*` paths.
- **ReDoS Parity:** Both Python `safe_compile_regex()` and Rust `bsx_core::safe_compile_regex()` reject backreferences (`\1`), lookarounds (`(?=...)`), nested quantifiers (`(a+)+`), quantified alternations (`(a|aa)+`), and patterns `> 128` chars. Rust additionally executes matching on a linear-time finite automaton (`regex` crate).
- **Result:** `tests/test_polyglot_rust_go.py` (`4/4` passed) verified **100% detection equivalence** (`0` false positives, `0` false negatives) and monitored fallback on simulated native errors.

---

## 4. Measured Performance Benchmarks (`benchmarks/polyglot-rust-vs-python.json`)
**Hardware:** Windows 11 (`Intel64 Family 6 Model 170 Stepping 4`, 22 logical CPUs, 15.43 GB RAM), 84 rules (regex + numeric + string predicates), 1,000-event chunks (Rust timings **include** `json.dumps` FFI serialization overhead).

| Workload | Python EPS | Rust EPS (incl. JSON) | Speedup | Rust 1k-Chunk p50 / p95 / p99 | Equivalence |
|---|---|---|---|---|---|
| **10,000 events** (840k evals) | `760.7 EPS` (`13.145 s`) | **`20,329.6 EPS`** (`0.4919 s`) | **`26.72x`** | `47.10` / `57.68` / `60.33 ms` | **100%** (`112,000 == 112,000`) |
| **100,000 events** (8.4M evals) | `783.2 EPS` (`783.2` on 10k sample) | **`17,447.2 EPS`** (`5.7316 s`) | **`22.28x`** | `56.63` / `63.35` / `70.07 ms` | **100%** (`1,120,000 == 1,120,000`) |

*Note:* Faster rule matching accelerates CPU-bound SIEM rule evaluation; end-to-end ingestion throughput remains bounded by SQLite WAL / database persistence in Profile A.

---

## 5. Cross-Language Security, Regression & Blocked Checks
- **Rust (`services/rust-security-engine`):** `cargo fmt --check`, `cargo clippy -- -D warnings` (`0` warnings), `cargo test -p bsx-core` (`3/3` passed). `cargo-audit` / `cargo-deny` not installed locally (`BLOCKED` on host).
- **Go (`services/go-telemetry`):** `gofmt -l .` (clean), `go vet ./...` (`0` issues), `go test -v ./...` (`2/2` suites passed), `go build ./cmd/collector` (clean). `go test -race` (requires CGO/GCC on Windows; configured for Linux CI), `govulncheck` / `gosec` / `staticcheck` not installed locally (`BLOCKED` on host).
- **Python & Frontend:** `ruff check app tests` (`0` errors), `bandit -r app -q` (`0` issues), `pip check` (`0` broken), `pip-audit` (`0` CVEs), `vitest` (`10/10`), `vite build` (pass), `npm audit` (`0` vulns), Flagship Scenarios `A`–`G` (`SCENARIOS_A_G_OK`, `DELTA_PAISE = 0`).

---

## 6. Migration & Rollback Guide
- **Enable/Disable Native Rust Engine:** Controlled via `USE_RUST_DETECTION_ENGINE=true|false` (defaults to `true` when `bankshield_rust_engine` is installed; falls back automatically to Python `evaluate_condition()` with structured warning logs on any error).
- **Rollback:** Set `USE_RUST_DETECTION_ENGINE=false` or uninstall `bankshield-rust-engine` from `.venv`—no database schema changes were introduced in this phase.
