# BANK-SHIELD XDR v1.2 — Release Acceptance Matrix

**Release Version:** `v1.2.0-profile-a-lab` (Enterprise SOC UI Redesign, Pure ASGI Optimization & Infrastructure Blueprint; Profile B Containers & External CLIs Marked Honestly as `BLOCKED` on Windows Host)

> **Non-Certification Notice:** No regulatory certification (RBI, CERT-In, DPDP, PCI DSS, ISO/IEC 27001) or production banking readiness is claimed. All banking data and telemetry are synthetic.

| Area | Scope | Honest Status | Observed Evidence |
| :--- | :--- | :---: | :--- |
| Enterprise UI Redesign (Dark/Light + 30+ Views) | Profile A | `LIVE_LAB_VERIFIED` | `24` Chrome screenshots, `5` viewports, `0` errors/overflow, Vitest `10/10` |
| Pure ASGI Middleware & Telemetry High-Watermark | Profile A | `LIVE_LAB_VERIFIED` | `15`c TCP `p95`: `2428.93 -> 1425.45 ms`, `0` 429s/errors |
| Composite Keyset SIEM Cursor (`10k` Equal-TS Drain) | Profile A | `LIVE_LAB_VERIFIED` | `(coalesce(ingestion_ts, occurred_at), id)` drained `10k` in `0.695s` (`14,387 EPS`) |
| Restricted Threat Hunting Grammar + RBAC Lock Flush | Profile A | `LIVE_LAB_VERIFIED` | HTTP `400` on unsafe hunt tokens (`FIND-P12-001`), instant lock cache clear (`FIND-P12-002`) |
| Representative Real-HTTP Soak (`90.06s`) | Profile A | `LIVE_LAB_VERIFIED` | `1,519` reqs (`90%` reads + `10%` hunting), `p95=13.23 ms`, `0` errors, `delta=0` |
| Independent Clean Install (`0001 -> 0012`) & Ledger | Profile A | `LIVE_LAB_VERIFIED` | `verify_clean_install.py` + Ed25519 signature check + `DELTA_PAISE=0` |
| Wazuh / OpenSearch / Suricata / Zeek / Keycloak / MISP | Profile B | `FIXTURE_VERIFIED` | Schemas, parsers, RS256 JWKS & SSRF DNS-pinning verified in `pytest`; live daemons `BLOCKED` |
| PostgreSQL 16 / Valkey / Neo4j / Docker 7-Group Stack | Profile B | `BLOCKED` | `docker`, `psql`, `wsl` unavailable on Windows host; `docker-compose.enterprise-lab.yml` ready |
| OWASP ZAP / Semgrep / Gitleaks / Trivy / Grype | Tooling | `BLOCKED` | External CLIs unavailable on host (`Bandit`/`Ruff`/`pip-audit`/`npm audit` passed) |
