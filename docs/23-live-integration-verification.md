# BANK-SHIELD XDR — Integration Verification Matrix (`v1.2.0-profile-a-lab`)

**Document ID:** `DOC-23`  
**Phase:** 12 — Honest Verification of Profile A vs Profile B Integrations  
**Machine-Readable Evidence:** [`release/integration-verification-matrix.json`](../release/integration-verification-matrix.json), [`benchmarks/phase12-integration-results.json`](../benchmarks/phase12-integration-results.json)

---

## 1. Host Environment Constraints

Evaluated honestly on Windows 11 Home (`10.0.26300`), `15.43 GB` RAM, `22` logical CPUs, `Python 3.12.10`, `Node.js`:
- `wsl`: `NOT_FOUND` (`The Windows Subsystem for Linux is not installed`)
- `docker` / `docker-compose`: `NOT_FOUND`
- `psql` / `pg_isready`: `NOT_FOUND`
- `semgrep`, `gitleaks`, `trivy`, `grype`, `zaproxy` / `zap.bat`: `NOT_FOUND`

Per project non-negotiable standards, no live verification is claimed for absent services or unexecuted containers.

---

## 2. Status Classification Legend

| Status | Meaning |
|---|---|
| `LIVE_LAB_VERIFIED` | Executed end-to-end against a live running process/service on the test host |
| `FIXTURE_VERIFIED` | Parser, schema, adapter, and cryptographic verification tested via deterministic fixtures in `pytest`; external daemon offline |
| `BLOCKED` | Container/CLI binary unavailable on current Windows host (`docker` / `psql` / security CLIs not installed) |
| `NOT_CONFIGURED` | Optional external endpoint unconfigured in Profile A default settings |

---

## 3. Component Verification Matrix

| Component | Profile | Honest Status | Verification Method & Observed Evidence |
|---|---|---|---|
| **BANK-SHIELD FastAPI + React (Profile A)** | A | `LIVE_LAB_VERIFIED` | Live SQLite WAL + Uvicorn pure ASGI + Playwright Chrome E2E (`24` PNGs, `0` errors) |
| **Prometheus `/metrics` Exposition** | A | `LIVE_LAB_VERIFIED` | `GET /metrics` returns sanitized Prometheus text telemetry via FastAPI |
| **NetworkX Mule Graph Engine** | A | `LIVE_LAB_VERIFIED` | Live community detection, `15` mule rules (`MULE-001`..`015`), `0` ledger reconciliation delta |
| **Ed25519 Audit Checkpoints & AES-256-GCM Vault** | A | `LIVE_LAB_VERIFIED` | Signed Merkle verification + isolated DR drill + `verify_checkpoint.py` |
| **Wazuh Manager & Alert Adapter** | B | `FIXTURE_VERIFIED` | Alert JSON normalization verified in `test_phase3_siem_rules_alerts.py`; live manager `BLOCKED` (`docker` absent) |
| **OpenSearch / Wazuh Indexer** | B | `FIXTURE_VERIFIED` | Adapter client & schema verified in `pytest`; live TLS cluster `BLOCKED` |
| **Suricata EVE & Zeek JSON Adapters** | B | `FIXTURE_VERIFIED` | EVE & Zeek JSON parsing verified in `pytest`; live daemon `BLOCKED` |
| **Keycloak OIDC / JWKS Verifier** | B | `FIXTURE_VERIFIED` | RS256 JWKS verification, `kid` matching & PKCE S256 tested in `pytest`; live Keycloak `BLOCKED` |
| **MISP / STIX 2.1 / TAXII Threat Feeds** | B | `FIXTURE_VERIFIED` | DNS-pinned SSRF egress guard (`trust_env=False`) + synthetic STIX fixtures verified; external feeds not polled |
| **PostgreSQL 16 + psycopg** | B | `BLOCKED` | Alembic `0001 -> 0012` idempotent + `migrate_sqlite_to_postgres.py` present; live server `BLOCKED` (`psql`/`docker` absent) |
| **Valkey 8 Cache / Broker** | B | `BLOCKED` | Bounded in-process TTL caches verified in Profile A; live Valkey container `BLOCKED` |
| **Neo4j 5 Community Edition** | B | `BLOCKED` | Parameterized Cypher queries implemented; live Bolt port `7687` unreachable (`docker` absent) |
| **Shuffle Community Edition** | B | `BLOCKED` | Native Python DAG SOAR engine (`15` playbooks) verified live; external Shuffle container `BLOCKED` |
| **Prometheus Server / Grafana / OTel Collector** | B | `BLOCKED` | Compose config hardened (`docker-compose.enterprise-lab.yml`); external containers `BLOCKED` |
| **OpenBao Secrets Engine** | B | `BLOCKED` | Local AES-256-GCM envelope key rotation verified; live OpenBao container `BLOCKED` |

---

## 4. Integration Health Endpoint Consistency

`/api/v1/siem/integrations/health` and `/api/v1/system/integrations/registry` intentionally distinguish `LIVE_LAB_VERIFIED`, `FIXTURE_VERIFIED`, `BLOCKED`, and `NOT_CONFIGURED` so operators never mistake mocked responses or unconfigured Profile B daemons for live operational health.
