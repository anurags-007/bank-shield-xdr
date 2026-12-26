# BANK-SHIELD XDR — Deployment Profile Design

BANK-SHIELD XDR supports three deployment profiles so developers can run core capabilities on a 16 GB laptop while preserving clean boundaries for full SOC lab and enterprise topologies.

---

## Profile Comparison

| Capability | Profile A: Lightweight Development | Profile B: Advanced SOC Lab | Profile C: Enterprise Architecture Demo |
|---|---|---|---|
| **Target Hardware** | **<= 16 GB RAM** (Laptop / Local Dev) | **32 GB RAM** or multi-host lab | **64 GB+ / Cluster** |
| **API & Workers** | FastAPI + Uvicorn + In-process / Valkey async worker | FastAPI + Celery workers + Valkey | Horizontally scaled API + isolated domain workers |
| **Primary Database** | PostgreSQL 16 (Docker) or SQLite (bare-metal fallback) | PostgreSQL 16 | PostgreSQL HA (Primary + Read Replica) |
| **Event Streaming** | PostgreSQL-backed event queue | Valkey / PG queue | Apache Kafka (multi-partition topics + DLQ) |
| **SIEM & Search** | PostgreSQL full-text/JSONB SIEM store | OpenSearch + Wazuh Manager | OpenSearch cluster + Wazuh cluster |
| **Graph Engine** | NetworkX (in-memory/DB-backed) | Neo4j Community Edition | Neo4j CE + dedicated graph ingestion pipeline |
| **Network Security** | Synthetic Suricata/Zeek log replay | Live Suricata + Zeek containers | Distributed sensor replay / lab tap |
| **SOAR** | Built-in Python playbook engine (simulation mode) | Built-in + Shuffle CE connector | Distributed SOAR workers + approval service |
| **Identity Provider** | Built-in OIDC-compatible JWT + TOTP MFA | Keycloak + TOTP/WebAuthn | Keycloak HA + Hardware/WebAuthn MFA |
| **Threat Intel** | Local cached STIX/JSON indicator store | MISP + local STIX/TAXII cache | Automated TI feeds + MISP HA |
| **Observability** | Structured JSON logs + `/metrics` + `/system/health` | Prometheus + Grafana + OTel | Centralized OTel Collector + Prometheus + Grafana + Backup/DR drills |

---

## Resource Budget — Profile A (16 GB RAM Target)

| Service | Memory Limit (Docker) | Notes |
|---|---|---|
| `postgres` | 1.0 GB | Transactional + ledger + SIEM dev store |
| `valkey` | 256 MB | Session cache, rate limiter, task broker |
| `backend` (FastAPI) | 1.5 GB | Includes Scikit-learn / NetworkX runtime |
| `frontend` (Vite / Nginx) | 512 MB | Static build or Vite HMR in dev |
| **Total Container Footprint** | **~3.3 GB** | Leaves >12 GB for OS, IDE, browser, and tests |
