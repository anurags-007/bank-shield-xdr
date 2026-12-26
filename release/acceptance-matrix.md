# BANK-SHIELD XDR v1.1 — Release Acceptance Matrix

**Release Version:** `v1.1.0-profile-a-lab` (Profile A Performance & Security Validation Release; Profile B/C & External CLI Tools Marked Honestly as `BLOCKED` on Windows Host)

> **Non-Certification Notice:** No regulatory certification (RBI, CERT-In, DPDP, PCI DSS, ISO/IEC 27001) or production banking readiness is claimed. All banking data and telemetry are synthetic.

| Area | Scope | Honest Status | Observed Evidence |
| :--- | :--- | :---: | :--- |
| Global Monotonic TOTP Replay Lock (`FIND-P11-001`) | Profile A | `LIVE_LAB_VERIFIED` | Cross-purpose + old-step replay blocked (`20261225_0012`) |
| DB Pooling, Indexes & Zero-Write GETs | Profile A | `LIVE_LAB_VERIFIED` | `167 -> 8` SQL (`/compliance`), ASGI 15c `1466 -> 239 ms` (`4.71x`) |
| Durable Async Jobs & Telemetry Buffer | Profile A | `LIVE_LAB_VERIFIED` | Leases, retries, backoff, DLQ, crash lease recovery |
| SIEM (`84` Rules & `100k` Ingest) | Profile A | `LIVE_LAB_VERIFIED` | `10k` `0.857s` (`11,667 EPS`), `100k` `14.43s` (`6,929 EPS`) |
| Graph Optimization (`run_graph_analytics_job`) | Profile A | `LIVE_LAB_VERIFIED` | `597.10 -> 155.53 ms` (`3.84x`), neighborhood `8.04 ms` |
| 10-Minute Sustained Soak & Concurrency | Profile A | `LIVE_LAB_VERIFIED` | `600.18s`, `0` unexpected errs, `p95=22.10 ms`, `8`-thread race `delta=0` |
| Playwright Chrome E2E + Vite Chunk Split | Profile A | `LIVE_LAB_VERIFIED` | `9` views + MFA + RBAC + backup + trace; `64.6 kB` app entry |
| Independent Clean Install (`0001 -> 0012`) | Profile A | `LIVE_LAB_VERIFIED` | `verify_clean_install.py` (`0.376s` DR RTO, `delta=0`) |
| PostgreSQL 16 Live Benchmark & Docker Lab | Profile B | `BLOCKED` | `psql` & `docker` binaries unavailable on Windows host |
| OWASP ZAP / Semgrep / Gitleaks / Trivy / Grype | Tooling | `BLOCKED` | External CLIs unavailable on host (`Bandit`/`Ruff`/`pip-audit`/`npm audit` passed) |
