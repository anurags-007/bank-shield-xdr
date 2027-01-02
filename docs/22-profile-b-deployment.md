# BANK-SHIELD XDR — Profile B Infrastructure Deployment Architecture (`docker-compose.enterprise-lab.yml`)

**Document ID:** `DOC-22`  
**Phase:** 12 — Enterprise Infrastructure Blueprint & Resource-Capped Compose Topology  
**Release Target:** `v2.2.0-distributed-lab-rc.1`

---

## 1. Deployment Profiles Overview

BANK-SHIELD XDR intentionally separates lightweight self-contained evaluation (**Profile A**) from multi-container distributed enterprise infrastructure (**Profile B**):

- **Profile A (Default Verified Local Profile — Bare Metal Windows/Linux):** FastAPI, SQLite WAL (`0001–0019`), Rust `2.2.0-rust` (`bsx-py`), Go Collector & optional Go Gateway binary (`bsx-gateway`), React + TypeScript, NetworkX, Scikit-learn, XGBoost, SHAP. Runs cleanly on a single ~16 GB RAM host without Docker, NATS, PostgreSQL, or OpenSearch.
- **Profile B (Distributed Enterprise Lab — [`docker-compose.yml`](../docker-compose.yml) & [`docker-compose.ha.yml`](../docker-compose.ha.yml)):** Adds PostgreSQL 16 (with Row-Level Security), Valkey 8, NATS JetStream (`nats:2.10-alpine`), optional OpenSearch `2.18.0`, Prometheus/Grafana/OTel, Go Ingestion Gateways (`:8091`, `:8093`), and standalone Rust Detection Workers (`:8092`, `:8094`). PostgreSQL 16 RLS, Valkey 8, NATS JetStream, and OpenSearch 2.18 are **CI_VERIFIED** on Ubuntu 24.04 GitHub Runners; multi-container clustering remains **BLOCKED** locally on hosts without Docker.

---

## 2. Selectable Service Groups in `docker-compose.enterprise-lab.yml`

| Compose Profile Flag | Services Included | Host Ports / Binding | Memory Caps | Purpose |
|---|---|---|---|---|
| `--profile core-db` | `postgres` (PostgreSQL 16.6-alpine), `valkey` (Valkey 8.0-alpine) | Internal / `127.0.0.1:5432`, `127.0.0.1:6379` | PG `1g`, Valkey `256m` | ACID transactional banking ledger & distributed cache/rate-limit store |
| `--profile siem` | `opensearch` (`2.18.0`), `wazuh-manager` (`4.9.2`) | `127.0.0.1:9200`, `1514`, `1515`, `55000` | OS `1536m`, Wazuh `1024m` | Indexed security telemetry search & HIDS/log management |
| `--profile graph` | `neo4j` (`5.26-community`) | `127.0.0.1:7474`, `127.0.0.1:7687` | `1024m` | Persistent multi-hop mule account & entity graph database |
| `--profile network` | `suricata`, `zeek` (network-capture containers) | Internal lab bridge / offline replay | `512m` each | Live / PCAP replay IDS EVE JSON and network connection metadata |
| `--profile iam-kms` | `keycloak` (`26.0`), `openbao` (`2.1`) | `127.0.0.1:8080`, `127.0.0.1:8200` | KC `768m`, OpenBao `256m` | OIDC / RS256 JWKS identity provider & KMS envelope key storage |
| `--profile observability` | `prometheus`, `grafana`, `otel-collector` | `127.0.0.1:9090`, `3000`, `4317` | `512m` / `384m` / `256m` | Metrics scraping (`/metrics`), SOC telemetry dashboards, OTLP collector |
| `--profile threat-soar` | `misp-mock-lab`, `shuffle-backend` | `127.0.0.1` isolated lab ports | `512m` each | Local threat intelligence STIX/MISP feeds & external SOAR webhooks |

---

## 3. Host Verification Status & Honest Blockers (Current Windows Host)

During Phase 12 validation on this Windows 11 Home host (`15.43 GB` RAM, 22 logical CPUs, `C:\` 333.9 GB free):

- **WSL2 (`wsl`):** Not installed (`The Windows Subsystem for Linux is not installed`).
- **Docker / Docker Compose (`docker`, `docker-compose`):** Not installed (`NOT_FOUND`).
- **Native PostgreSQL (`psql`, `pg_isready`):** Not installed (`NOT_FOUND`).

Accordingly, **none of the Profile B containers were executed on this host** (`status: BLOCKED` in [`release/integration-verification-matrix.json`](../release/integration-verification-matrix.json)), while adapter schemas, OIDC RS256 JWKS verification, Wazuh/Suricata/Zeek JSON parsers, SSRF DNS-pinned MISP HTTP controls, and parameterized Neo4j/PostgreSQL SQLAlchemy models remain validated via automated Profile A / fixture test suites (`FIXTURE_VERIFIED` / `LIVE_LAB_VERIFIED`).

---

## 4. Target Linux Deployment Quickstart (Profile B Host with Docker Engine)

On an authorized Linux host running Docker Engine + Docker Compose v2 with `>= 16–32 GB` RAM:

```bash
# 1. Populate non-default lab secrets in .env (never commit secrets)
cp .env.example .env

# 2. Launch core database + cache + SIEM + Graph profiles incrementally
docker compose -f docker-compose.enterprise-lab.yml --profile core-db up -d
docker compose -f docker-compose.enterprise-lab.yml --profile core-db --profile siem --profile graph up -d

# 3. Verify Alembic head and run backend connected to PostgreSQL
alembic upgrade head
```

Refer to [`docs/23-live-integration-verification.md`](23-live-integration-verification.md) for the exact per-component verification matrix distinguishing `LIVE_LAB_VERIFIED`, `FIXTURE_VERIFIED`, and `BLOCKED`.
