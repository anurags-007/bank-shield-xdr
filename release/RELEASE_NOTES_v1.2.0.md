# BANK-SHIELD XDR v1.2.0-profile-a-lab Release Notes

**Release Date:** 2026-12-26  
**Baseline:** `v1.1.0-profile-a-lab` (`86c58bb`, tag `phase12-start-checkpoint`)

## Highlights (Phase 12)
1. **Enterprise Wazuh/Splunk-Inspired SOC UI Redesign (Part A):**
   - Replaced legacy dashboard styling with centralized CSS design tokens (`#101419` Dark default + persisted `#F4F6F8` Light mode) in [`frontend/src/index.css`](../frontend/src/index.css) and [`docs/20-enterprise-ui-design-system.md`](../docs/20-enterprise-ui-design-system.md).
   - Built shared modular component library [`frontend/src/components/soc/`](../frontend/src/components/soc/) (`PageHeader`, `DashboardPanel`, `MetricCard`, `DataTable` with comfortable/compact density toggle & expandable raw JSON rows, theme-reactive SVG `Charts`, `Inspectors`, `StatusBadges`, `SimulationIndicator`).
   - Added persistent top utility bar (`TimeRangePicker`, global search to Threat Hunting, live refresh/pause, `IST`/`UTC` timezone toggle, lab health badge, theme toggle) and collapsible grouped sidebar across all 30+ views, verified by 24 Playwright Chrome screenshots across 5 viewports (`1920x1080`, `1366x768`, `1280x720`, `768x1024`, `390x844`) with `0` console/page/500 errors and `0` horizontal overflow.
2. **Backend Security, Middleware & SIEM Correctness (Part C):**
   - Implemented server-side restricted Threat Hunting grammar parser (`_parse_restricted_hunt_query`) with field allowlisting, unsafe token rejection (`HTTP 400`), histogram buckets, and saved query persistence (`correlation_api.py`).
   - Rewrote `CorrelationAndSecurityMiddleware` as pure ASGI middleware (eliminating Starlette `BaseHTTPMiddleware` overhead), bringing 15c TCP `p95` from `2428.93 ms` to `1425.45 ms` (`1.70x`) and achieving `90.06s` mixed soak `p95 = 13.23 ms` (`1,519` requests, `0` errors).
   - Upgraded `run_detection_pipeline` to a deterministic composite keyset cursor `(coalesce(ingestion_timestamp, occurred_at), id)`, verified by draining `10,000` identical-timestamp events in `0.695s` (`14,387.20 EPS`) with zero skipped records.
   - Added immediate `invalidate_rbac_cache` on user lock/unlock (`users.py`) and 90% telemetry buffer high-watermark telemetry (`telemetry_buffer.py`).
3. **Profile B Blueprint & Honest Verification Boundaries (Part B):**
   - Structured 7 selectable resource-capped service groups in [`docker-compose.enterprise-lab.yml`](../docker-compose.enterprise-lab.yml) (`core-db`, `siem`, `graph`, `network`, `iam-kms`, `observability`, `threat-soar`).
   - Honestly marked live `PostgreSQL`, `Valkey`, `Docker`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`, `Keycloak`, `OpenBao`, `MISP`, `Shuffle`, `Prometheus`/`Grafana`/`OTel` servers, and `OWASP ZAP`/`Semgrep`/`Gitleaks`/`Trivy`/`Grype` CLIs as `BLOCKED` or `FIXTURE_VERIFIED` on this Windows host without Docker/WSL2.
