# BANK-SHIELD XDR — Installation, Operations & Profile B Readiness Guide (`v2.2` Distributed Lab)

**Document ID:** `DOC-28`  
**Covers:** Windows PowerShell Setup, Linux/macOS Bash Setup, Polyglot Rust/Go Build (incl. `gateway` & `bsx-worker`), Isolated Reporting Deps, & Profile B Distributed Readiness

---

## 1. System Requirements

- **Profile A (Lightweight Lab — Default):**
  - OS: Windows 11/10 or Ubuntu/Debian Linux (`24.04` tested in CI definitions)
  - RAM: ~16 GB recommended (verified on `15.43 GB` RAM host)
  - Disk: >= 4 GB free
  - Runtimes: Python `3.12+`, Node.js `20+` / `22+`, npm
  - **No Docker, WSL2, GPU, or external cloud APIs required.**
- **Profile B (Containerized Enterprise SOC Stack):**
  - Requires Linux host or Windows + WSL2 + Docker Engine + Docker Compose v2 (`16–32 GB` RAM recommended; run profiles selectively via `--profile` flags).

---

## 2. One-Command Windows Installation (PowerShell)

```powershell
# 1. Inspect runtime prerequisites, create .venv, install pinned requirements,
#    generate random BOM-free ACL-restricted LIVE .env + KEK (if absent, zero shared passwords),
#    compile Rust (bsx-py + bsx-worker) & Go (collector + gateway) when toolchains exist,
#    apply Alembic 0001 -> 0019, build frontend bundle, and initialize LIVE catalog +
#    loopback-only single-use .bootstrap_setup_token:
.\scripts\setup.ps1

# Optional: start backend (:8000) & frontend (:4173) and check health (complete wizard at 127.0.0.1:4173):
.\scripts\setup.ps1 -Start

# Optional: initialize isolated SIMULATION demo environment explicitly (data/simulation/):
.\scripts\setup.ps1 -Simulation -Start
```

> [!NOTE]
> Upgrading from an earlier local `backend\data\bankshield_xdr.db`? Your existing DB is **never overwritten or deleted**. Safely back up and migrate it to `backend\data\live\bankshield_live.db` (optionally flagging legacy seeded accounts for password rotation) using:
> `.\.venv\Scripts\python.exe scripts\migrate_legacy_db_to_live.py --flag-seeded-rotation`

> [!NOTE]
> Offline PDF/Excel audit deliverable scripts require optional dependencies separated from the runtime `.venv`. Install `scripts/requirements-reporting.txt` only in a separate reporting environment (`python -m venv .venv-reports && .venv-reports\Scripts\pip install -r scripts\requirements-reporting.txt`) to keep runtime `pip-audit` free of transitive `pillow` `CVE-2026-137940`.

### Operational Lifecycle Commands (Windows)
```powershell
.\scripts\start.ps1         # Start backend (127.0.0.1:8000) & frontend (127.0.0.1:4173)
.\scripts\healthcheck.ps1   # Verify DB ledger parity (DELTA_PAISE=0), Alembic head (0018), & HTTP /health
.\scripts\stop.ps1          # Stop local processes cleanly via logs/bankshield_pids.json
.\scripts\backup.ps1        # Create AES-256-GCM encrypted backup inside active mode namespace
.\scripts\reset-demo.ps1    # Explicitly resets ISOLATED data/simulation/ DB after RESET-DEMO confirmation
.\scripts\verify-release.ps1 # Full gate: Ruff, Bandit, Pytest, Vitest, Vite Build, Ledger, SHA-256, Ed25519 signature
```

---

## 3. One-Command Linux / macOS Installation (Bash)

```bash
chmod +x scripts/*.sh
./scripts/setup.sh              # Prerequisite checks, .venv, pip, Alembic 0001->0018, npm build, safe LIVE .env
./scripts/setup.sh --start      # Setup + launch + healthcheck
./scripts/setup.sh --simulation # Initialize isolated data/simulation/ DB with synthetic fixtures
./scripts/healthcheck.sh
./scripts/reset-demo.sh         # Requires interactive RESET-DEMO confirmation (resets data/simulation/ only)
./scripts/stop.sh
```

---

## 4. Clean-Room Verification Record (`scripts/verify_clean_install.py`)
Executed in an isolated temporary directory excluding `.venv`, `.venv-reports`, `node_modules`, `.db`, `data/`, and `mlruns/`:
- Full Alembic `20261225_0001` -> `20270102_0019` upgrade from empty SQLite file succeeded (encrypting MFA secrets with AES-256-GCM, provisioning `organizations` multi-tenant schema, OCSF v1.3.0 columns, `saved_investigations`, `search_index_outbox`, and `distributed_worker_heartbeats`).
- `seed_rbac_and_users` (under explicit `OPERATING_MODE=SIMULATION`), `generate_synthetic_dataset("micro")`, `train_and_evaluate_suite`, `create_encrypted_backup`, `run_full_application_recovery_drill`, `reconcile_ledger`, and Ed25519 signature check all succeeded (`dr_passed: true`, `dr_rto_s: 0.247`, `ledger_delta_paise: 0`).
- **Authenticated Operational Telemetry (`v1.3.1-profile-a-lab`):** Prometheus `GET /metrics` requires `system:read` authentication, and live SIEM streaming uses short-lived single-use `POST /api/v1/siem/stream-ticket` tickets rather than query-string JWTs.

---

## 5. Profile B Distributed Infrastructure Readiness (Exact Linux Setup Sequence)

On this Windows host, `wsl`, `docker`, `docker-compose`, `nats-server`, `psql`, `opensearch`, and `pg_isready` are absent (`BLOCKED`). Live PostgreSQL 16 (with Row-Level Security), Valkey 8, NATS JetStream, and OpenSearch 2.18 are verified via GitHub Actions Linux CI (`CI_VERIFIED`). On an authorized Linux host with Docker Engine v26+ / Compose v2:

1. **Core Distributed Stack (`docker-compose.yml`):**
   ```bash
   cp .env.example .env  # Fill strong random passwords
   docker compose up -d postgres valkey nats opensearch go-gateway bsx-worker backend frontend
   ```
2. **High-Availability / Observability Overlay (`docker-compose.ha.yml`) & Monitoring (`infrastructure/monitoring/`):**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.ha.yml up -d
   ```
3. **Never start all heavy enterprise containers simultaneously on a 16 GB machine.** Refer to [`docs/22-profile-b-deployment.md`](22-profile-b-deployment.md) for resource budgets and Profile B/C boundaries.
