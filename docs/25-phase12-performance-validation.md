# BANK-SHIELD XDR — Phase 12 Performance Engineering & Sustained Soak Validation

**Document ID:** `DOC-25`  
**Phase:** 12 — Real TCP HTTP Optimization, Pure ASGI Middleware, Composite SIEM Drain & Soak Metrics  
**Raw Evidence:** [`benchmarks/phase12-http-performance.json`](../benchmarks/phase12-http-performance.json), [`benchmarks/phase12-soak-results.json`](../benchmarks/phase12-soak-results.json), [`benchmarks/run_phase12_benchmarks.py`](../benchmarks/run_phase12_benchmarks.py)

---

## 1. Optimization Focus: Real TCP Stack vs ASGI Overhead

Phase 11 established fast in-process ASGI throughput but observed much higher tail latency over real TCP sockets (`15`-concurrent TCP Locust baseline: **`p95 = 2428.93 ms`**, **`p50 = 227.24 ms`**). Inspection identified `Starlette BaseHTTPMiddleware` inside [`backend/app/core/middleware.py`](../backend/app/core/middleware.py), which allocates an extra `anyio` task group and response streaming channel per HTTP request.

### Engineering Changes Implemented in Phase 12
1. **Pure ASGI Middleware Rewrite ([`backend/app/core/middleware.py`](../backend/app/core/middleware.py)):** Replaced `BaseHTTPMiddleware` with direct ASGI `__call__(scope, receive, send)` interception preserving `X-Correlation-ID`, `Content-Length` / `413` body limits (`1 MiB`), `429` in-memory sliding-window rate limiting, OWASP response headers, and non-blocking `enqueue_api_telemetry()`.
2. **Bounded Telemetry Buffer High-Watermark Telemetry ([`backend/app/core/telemetry_buffer.py`](../backend/app/core/telemetry_buffer.py)):** Added `high_watermark_hits` (`>= 90%` capacity counter) and live `buffer_utilization_pct` visibility.
3. **RBAC Lock/Unlock Cache Invalidation ([`backend/app/api/v1/users.py`](../backend/app/api/v1/users.py)):** Added immediate `invalidate_rbac_cache(user.id)` on account lock and unlock mutations alongside existing permission mutations.
4. **Deterministic Composite SIEM Drain ([`backend/app/siem/rule_engine.py`](../backend/app/siem/rule_engine.py)):** Keyset pagination over `(coalesce(ingestion_timestamp, occurred_at), id)` avoids skipped equal-timestamp batches and eliminates late-event blind spots.

---

## 2. Measured Real TCP Concurrency Tiers (Uvicorn + SQLite WAL)

Executed via [`benchmarks/run_phase12_benchmarks.py`](../benchmarks/run_phase12_benchmarks.py) against live `uvicorn` over `127.0.0.1` TCP sockets creating a fresh `httpx.Client` per worker request across `/api/v1/system/health`, `/api/v1/compliance/overview`, `/api/v1/command-center/enterprise-summary`, `/api/v1/accounts?page=1&page_size=25`, and `/api/v1/alerts?page=1&page_size=25`:

| Concurrency | Requests | HTTP 200 | HTTP 429 / Errors | Wall Time | RPS | p50 (ms) | p95 (ms) | p99 (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **5** | 100 | 100 | 0 / 0 | 12.060 s | 8.29 | 593.09 | **664.47** | 736.30 |
| **15** | 150 | 150 | 0 / 0 | 9.695 s | 15.47 | 892.88 | **1425.45** | 1494.17 |
| **30** | 240 | 240 | 0 / 0 | 14.829 s | 16.18 | 1852.63 | **2195.77** | 2273.08 |
| **50** | 300 | 300 | 0 / 0 | 19.168 s | 15.65 | 3044.29 | **4391.05** | 4831.83 |

Comparison against prior baselines:
- `15`-concurrent TCP `p95` improved from `2428.93 ms` (Phase 11 Locust TCP baseline) to **`1425.45 ms`** (`1.70x` reduction) with `0` failed requests.
- `50`-concurrent `p95` improved from `7875.45 ms` (Phase 10 SQLite baseline) to **`4391.05 ms`** (`1.79x` reduction) with `0` pool exhaustion errors.

---

## 3. 10,000-Event Same-Timestamp SIEM Composite Cursor Drain Benchmark

All `10,000` events were injected with an **identical** `occurred_at` timestamp (`2026-12-26T12:00:00+00:00`) in 20 batches of 500 events and drained via `run_detection_pipeline(..., batch_limit=2500)`:

- **10k Event Ingest:** `10,000` accepted in `2.127 s` (**`4,701.39 EPS`**)
- **10k Detection Drain (`4` Batches):** `10,000` evaluated in `0.695 s` (**`14,387.20 EPS`**)
- **Skipped Events (`zero_skipped_equal_timestamp`):** `true` (`10,000 / 10,000` drained with zero skipped records)

---

## 4. Sustained Representative Real-HTTP Soak (`90.06 s`)

Mixed persistent-client TCP soak combining `90%` read endpoints and `10%` `POST /api/v1/threat-hunting/search` queries (`"severity=HIGH OR source=FRAUD"`):

- **Duration:** `90.06 s` (bounded Windows session budget; 30m/60m CI soak documented as future Linux runner target)
- **Completed Requests:** `1,519` (`16.87 RPS`, `0` rate-limit 429s, `0` unexpected errors)
- **Latency:** `p50 = 8.75 ms`, `p95 = 13.23 ms`, `p99 = 15.19 ms`
- **Process Memory (RSS):** `457.73 MB` start -> `424.88 MB` end (`rss_delta_mb = -32.85 MB`, no unbounded leak)
- **Financial Ledger Parity:** `ledger_balanced = true`, `ledger_delta_paise = 0`
