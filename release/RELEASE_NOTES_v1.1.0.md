# BANK-SHIELD XDR v1.1.0-profile-a-lab Release Notes

**Release Date:** 2026-12-26  
**Baseline:** `v1.0.0-profile-a-lab` (`9c285d2`)

## Key Engineering Improvements (Phase 11)
1. **Measured Performance Gains (Profiled First):**
   - Eliminated per-request synchronous HTTP `GET` DB commits (`rbac.py` `last_seen_at` 60s debounce + non-blocking bounded async `telemetry_buffer.py` batch flusher).
   - Eliminated N+1 catalog seeding (`167 -> 8` SQL queries on `/compliance/overview`; `58 -> 8` on `/command-center/enterprise-summary`), added SQLite WAL `QueuePool(30, 40)`, and added composite indexes (`20261225_0011`) eliminating `TEMP B-TREE` transaction history sorts.
   - ASGI 15-concurrent load p95 improved from `1466.37 ms` (`22.38 RPS`) to **`238.99 ms` (`105.52 RPS`)** (`4.71x`); 30-concurrent improved `6.29x` (`118.32 RPS`).
   - Graph analytics job reduced `597.10 -> 155.53 ms` (`3.84x`), neighborhood query `8.04 ms`.
   - Frontend entry bundle reduced `246.53 -> 64.60 kB` via `vendor-react` chunking and TanStack `staleTime: 10s`.
2. **Durable Background Worker Queue:** Added `async_background_jobs` (`app/core/job_worker.py`) with idempotency keys, leases, crash recovery, exponential backoff retries, cancellation, and dead-letter handling (`/api/v1/system/jobs/*`).
3. **Independent Security Remediation (`FIND-P11-001`, `FIND-P11-002`):**
   - Closed cross-purpose and non-monotonic TOTP step replay (`20261225_0012` + `verify_and_consume_totp_step`).
   - Fixed fresh-from-empty Alembic upgrade collisions (`20261225_0010`–`0012` idempotent guards) verified end-to-end by `scripts/verify_clean_install.py`.
4. **Extended Soak, Concurrency & Browser Automation:**
   - Verified 10-minute (`600.18s`) sustained HTTP soak (`0` unexpected errors, `p95=22.10 ms`, `0` memory leak, `0` ledger drift), 8-thread concurrent transfers + holds + reversals, Locust headless load tiers, and Playwright Chrome E2E across 9 views + MFA + RBAC.

## Blocked / Pending Multi-Profile Items
- Live `PostgreSQL 16`, `Docker`, `OWASP ZAP`, `Semgrep`, `Gitleaks`, `Trivy`, and `Grype` remain **BLOCKED** on this local Windows host (`NOT_FOUND`); Bandit, Ruff, `pip-audit`, `npm audit`, and regex secret scans all ran cleanly with `0` findings.
