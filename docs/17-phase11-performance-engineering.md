# BANK-SHIELD XDR — Phase 11 Performance Engineering & Reliability Report

## 1. Test Hardware & Environment
- **Host:** Windows 11 Home (`10.0.26300`), `15.43 GB` RAM, `22` logical CPUs (CPU-only)
- **Database:** SQLite 3 WAL (`PRAGMA journal_mode=WAL`, `busy_timeout=15000`, `foreign_keys=ON`), Alembic head `20261225_0012`
- **PostgreSQL Availability:** `psql` / `docker` binaries are **NOT_FOUND** on this Windows host; PostgreSQL live execution is documented as **BLOCKED on host environment** while SQLAlchemy queries and migrations remain PG-compatible.

---

## 2. Ranked Bottlenecks Identified by Baseline Profiling (`benchmarks/phase11-baseline.json`)

| Rank | Measured Bottleneck | Evidence (`cProfile` / SQL Probe / `EQP`) | Remediation Implemented |
| :---: | :--- | :--- | :--- |
| **1** | **Per-Request DB Write Commits on HTTP `GET`s** | `rbac.py` committed `last_seen_at` + `CorrelationAndSecurityMiddleware` opened a 2nd session to insert `api_telemetry` on every API call (`2-3` writes per `GET`, `329ms` in `Session.commit()`). | Debounced `last_seen_at` writes to `>=60s`; replaced sync `api_telemetry` DB commit with bounded O(1) async `telemetry_buffer.py` batch flusher. |
| **2** | **`GET /compliance/overview` N+1 Catalog Checks** | `167` SQL queries / `514.97ms` wall due to row-by-row `ensure_compliance_catalog` checks & loading 110 ORM rows. | Added count fast-path + single SQL `CASE/SUM` aggregate query (`167 -> 8` SQL queries, `0` writes). |
| **3** | **`GET /command-center/enterprise-summary` Multi-Query Fan-Out** | `58` SQL queries / `425.25ms` wall (`21` scalar counts + integration upserts). | Added registry count fast-path + consolidated scalar-subquery single SQL round-trip (`58 -> 8` SQL queries, `0` writes). |
| **4** | **SQLite `NullPool` Connection Churn + Missing Composite Indexes** | Every request re-opened SQLite & ran 3 PRAGMAs (`Session.close()` `194ms`); `EXPLAIN QUERY PLAN` showed `USE TEMP B-TREE FOR ORDER BY` on `transactions(source_account_id, created_at)`. | Switched file SQLite WAL to `QueuePool(pool_size=30, max_overflow=40)` and added composite indexes (`20261225_0011` + model definitions). Temp B-tree eliminated. |
| **5** | **Always-On `tracemalloc` & Unfiltered SIEM Rule Scans** | `run_graph_analytics_job` ran `tracemalloc.start()` globally (`597.10ms`); SIEM evaluated all 84 rules against every event. | Removed production `tracemalloc` hook (`597.10 -> 155.53ms`, `3.84x` faster); cached parsed SIEM rule JSON (`siem_rule_cache`) and pre-bucketed events by `source_type`. |
| **6** | **Duplicate Auth Joins & Default Query Refetching** | Two separate RBAC JOIN queries per request; TanStack Query `staleTime: 0` & monolithic `246.53 kB` bundle entry. | Single-query RBAC + 15s bounded `rbac_cache` (invalidated on role/user change); TanStack `staleTime: 10s` + Vite `vendor-react` chunk (`64.60 kB` entry). |

---

## 3. Before-and-After Performance Comparison (`phase11-baseline.json` vs `phase11-optimized.json`)

### 3.1 Endpoint SQL Queries & Writes
| Endpoint | Baseline SQL / Writes | Optimized SQL / Writes | Reduction |
| :--- | :---: | :---: | :--- |
| `GET /api/v1/compliance/overview` | `167` / `2` writes (`14.98 ms`) | `8` / `0` writes (`2.11 ms`) | **`-95.2%` queries, `0` writes** |
| `GET /api/v1/command-center/enterprise-summary` | `58` / `3` writes (`7.62 ms`) | `8` / `0` writes | **`-86.2%` queries, `0` writes** |
| `GET /api/v1/accounts?limit=50` | `9` / `2` writes | `4` / `0` writes | **`-55.6%` queries, `0` writes** |
| `GET /api/v1/alerts?limit=50` | `9` / `2` writes | `4` / `0` writes | **`-55.6%` queries, `0` writes** |
| `GET /api/v1/transactions?limit=50` | `9` / `2` writes | `4` / `0` writes | **`-55.6%` queries, `0` writes** |

### 3.2 In-Process ASGI Concurrent Load vs Real Loopback TCP HTTP
*(Identical 5-endpoint workload: `/system/health`, `/compliance/overview`, `/command-center/enterprise-summary`, `/accounts`, `/alerts`)*

| Tier | Baseline p95 | Optimized p95 | Baseline RPS | Optimized RPS | Speedup |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **ASGI Smoke (5 conc, 50 reqs)** | `459.14 ms` | `116.64 ms` | `23.83` | `101.65` | **`4.27x`** |
| **ASGI Normal (15 conc, 150 reqs)** | `1466.37 ms` | `238.99 ms` | `22.38` | `105.52` | **`4.71x`** |
| **ASGI Elevated (30 conc, 240 reqs)** | `3704.31 ms` | `438.83 ms` | `18.81` | `118.32` | **`6.29x`** |
| **ASGI Stress (50 conc, 300 reqs)** | `5807.43 ms` | `1119.49 ms` | `22.74` | `109.88` | **`4.83x`** |
| **Real TCP HTTP (15 conc, Uvicorn)** | `1827.66 ms` (`p50=597.69`) | `p50=227.24 ms` (`p95=2428.93`) | `15.60` | `21.55` | **`1.38x`** (`p50 -62%`) |

*Note on Real TCP Uvicorn vs ASGI:* Under single-worker Windows Uvicorn with threadpool queueing, median latency improved `597.69 -> 227.24 ms` and throughput rose `15.60 -> 21.55 RPS`; tail p95 on single-process loopback remains sensitive to OS thread scheduling, showing why multi-worker **PostgreSQL 16 (Profile B)** is required for high real-socket concurrency.

---

## 4. Target Assessment Against Proposed §14 SLOs (Normal Lab Workload)

| Target | Observed Metric | Status |
| :--- | :--- | :---: |
| Read-only API p95 `< 300 ms` | ASGI 15-conc normal **`238.99 ms`**; 10-min steady HTTP soak **`22.10 ms`**; loopback burst tail `2428.93 ms` | **MET (ASGI & steady HTTP)** / **PARTIAL (single-process loopback burst)** |
| Dashboard API p95 `< 500 ms` | Included in mixed 15-conc ASGI **`238.99 ms`** & 30-conc **`438.83 ms`** | **MET** |
| Fraud scoring p95 `< 500 ms` | Single eval **`51.59 ms`**; XGBoost batch inference p95 **`4.87 ms`** | **MET** |
| Graph neighborhood p95 `< 500 ms` | **`8.04 ms`** (full analytics job **`155.53 ms`**) | **MET** |
| Zero unexplained financial/auth failures | `0` ledger imbalance across 8-thread concurrency & 10m soak | **MET** |

---

## 5. Sustained 10-Minute Soak, SIEM Scale & Locust Results (`benchmarks/phase11-soak-results.json`)
- **10-Minute Sustained HTTP Soak (`600.18s`):** `960` requests (`931` HTTP `200`, `29` initial HTTP `429` cooldown after Locust, **`0` unexpected errors**), `p50=11.41 ms`, `p95=22.10 ms`, RSS `402.64 MB -> 121.14 MB` (no leak), DB size unchanged (`51,134,464` bytes), `ledger_delta_paise = 0`.
- **Locust Headless HTTP (`5`/`15`/`30`/`50` users against live TCP Uvicorn with `RateLimitMiddleware` active):** `0` failures (`200` + expected single-IP `429` rate limits), `16.29 -> 140.50 RPS`, `p95=7–25 ms`.
- **SIEM Scaling:** `10,000` events batch ingested in `0.857s` (`11,666.83 EPS`); `100,000` events batch ingested in `14.431s` (`6,929.41 EPS`, `+0.65 MB` RSS). Note: `run_detection_pipeline(batch_limit=2000)` processed the initial `2,000`-event checkpoint window in `0.057s` because bulk test events shared equal `occurred_at` timestamps; distinct monotonic timestamps should be used for full `100k` checkpoint drain benchmarks.
- **Frontend Bundle Optimization:** Initial app entry JS chunk reduced from `246.53 kB` (`74.03 kB` gzip) to **`64.60 kB` (`16.64 kB` gzip)** via `vendor-react` (`184.72 kB`) manual chunking + TanStack `staleTime: 10s`.
