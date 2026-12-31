# BANK-SHIELD XDR — Installation, Operations & Profile B Readiness Guide (`v2.1` Live-Lab)

**Document ID:** `DOC-28`  
**Covers:** Windows PowerShell Setup, Linux/macOS Bash Setup, Polyglot Rust/Go Build, Isolated Reporting Deps, & Profile B Readiness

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
#    generate random BOM-free ACL-restricted .env + KEK (if absent), compile Rust/Go when toolchains exist,
#    apply Alembic 0001 -> 0016, build frontend bundle, and seed empty DB with synthetic data:
.\scripts\setup.ps1

# Optional: automatically start backend (:8000) & frontend (:4173) and check health:
.\scripts\setup.ps1 -Start
```

> [!NOTE]
> Offline PDF/Excel audit deliverable scripts require optional dependencies separated from the runtime `.venv`. Install `scripts/requirements-reporting.txt` only in a separate reporting environment (`python -m venv .venv-reports && .venv-reports\Scripts\pip install -r scripts\requirements-reporting.txt`) to keep runtime `pip-audit` free of transitive `pillow` `CVE-2026-137940`.

### Operational Lifecycle Commands (Windows)
```powershell
.\scripts\start.ps1         # Start backend (127.0.0.1:8000) & frontend (127.0.0.1:4173)
.\scripts\healthcheck.ps1   # Verify DB ledger parity (DELTA_PAISE=0) & HTTP /health
.\scripts\stop.ps1          # Stop local processes cleanly via logs/bankshield_pids.json
.\scripts\backup.ps1        # Create AES-256-GCM encrypted backup
.\scripts\reset-demo.ps1    # Interactive confirmation (RESET-DEMO) + pre-backup + fresh seed
.\scripts\verify-release.ps1 # Full gate: Ruff, Bandit, Pytest, Vitest, Vite Build, Ledger, SHA-256, Ed25519 signature
```

---

## 3. One-Command Linux / macOS Installation (Bash)

```bash
chmod +x scripts/*.sh
./scripts/setup.sh          # Prerequisite checks, .venv, pip, Alembic 0001->0013, npm build, safe .env
./scripts/setup.sh --start  # Setup + launch + healthcheck
./scripts/healthcheck.sh
./scripts/reset-demo.sh     # Requires interactive RESET-DEMO confirmation (or --yes)
./scripts/stop.sh
```

---

## 4. Clean-Room Verification Record (`scripts/verify_clean_install.py`)
Executed in an isolated temporary directory excluding `.venv`, `.venv-reports`, `node_modules`, `.db`, `data/`, and `mlruns/`:
- Full Alembic `20261225_0001` -> `20261230_0013` upgrade from empty SQLite file succeeded (encrypting MFA secrets with AES-256-GCM under DPAPI / local KEK).
- `seed_rbac_and_users`, `generate_synthetic_dataset("micro")`, `train_and_evaluate_suite`, `create_encrypted_backup`, `run_full_application_recovery_drill`, `reconcile_ledger`, and Ed25519 signature check all succeeded (`dr_passed: true`, `dr_rto_s: 0.419`, `ledger_delta_paise: 0`).
- **Authenticated Operational Telemetry (`v1.3.1-profile-a-lab`):** Prometheus `GET /metrics` requires `system:read` authentication, and live SIEM streaming uses short-lived single-use `POST /api/v1/siem/stream-ticket` tickets rather than query-string JWTs.

---

## 5. Profile B Infrastructure Readiness (Exact Linux Setup Sequence)

On this Windows host, `wsl`, `docker`, `docker-compose`, `psql`, and `pg_isready` are absent (`BLOCKED`). On an authorized Linux host with Docker Engine v26+ / Compose v2:

1. **PostgreSQL & Valkey First (`core-db`):**
   ```bash
   cp .env.example .env  # Fill strong random passwords
   docker compose -f docker-compose.enterprise-lab.yml --profile core-db up -d
   ```
2. **SIEM / Search (`siem`) or Graph (`graph`) Selectively:**
   ```bash
   docker compose -f docker-compose.enterprise-lab.yml --profile core-db --profile siem up -d
   docker compose -f docker-compose.enterprise-lab.yml --profile core-db --profile graph up -d
   ```
3. **Never start all 7 heavy enterprise containers simultaneously on a 16 GB machine.** Refer to [`docs/22-profile-b-deployment.md`](22-profile-b-deployment.md) for memory caps (`core-db` ~3.3 GB, `siem` ~3.6 GB, `graph` ~1.5 GB).
