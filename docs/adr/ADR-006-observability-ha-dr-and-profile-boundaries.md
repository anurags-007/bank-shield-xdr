# ADR-006: Observability, HA/DR Boundaries & Honest Lab Verification Classification

- **Status:** Accepted (`v2.2.0-distributed-lab-rc.1`)
- **Date:** 2027-01-02
- **Context:** Distributed services introduce failure modes across network hops, queues, worker crashes, and storage partitions. Claims around HA, clustering, or telemetry integrations must strictly separate verified runtime behavior from blueprint configurations.
- **Decision:**
  - **Metrics & Tracing:** Standardize Prometheus metrics (`bsx_events_accepted_total`, `processed_total`, `rejected_total`, `dropped_total`, `queue_depth`, `detection_latency_seconds`, `indexing_latency_seconds`, `db_pool_checked_out`, `agent_online_count`) across Go Gateway (`/metrics`), Rust Worker, and FastAPI (`/metrics`), paired with OpenTelemetry trace/span propagation (`X-Correlation-ID` / W3C `traceparent`) and redacted structured logs.
  - **HA/DR Targets & Lab Guardrails:** Document RPO <= 60s (JetStream replicated/spooled WAL + PostgreSQL WAL) and RTO <= 15m (automated recovery drill verified for SQLite/PG backups), while marking multi-node clustering (`3-node NATS`, multi-AZ PostgreSQL, Grafana/Prometheus daemons) as `BLOCKED` locally when Docker/cluster hosts are absent, and `CI_VERIFIED` where real containers run in GitHub Actions Linux CI.
- **Consequences:** Clear operational observability in the SOC Workspace (`LIVE`, `DEGRADED`, `OFFLINE`, `NOT CONFIGURED`, `REPLAY`) and zero overstated infrastructure claims.
