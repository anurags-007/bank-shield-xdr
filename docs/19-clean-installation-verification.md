# BANK-SHIELD XDR — Clean Installation Verification Guide (Phase 11)

## 1. Tested Clean-Room Prerequisites (Profile A — Windows 11 / Linux)
- Python **3.12+** with `venv` support (`3.12.10` verified)
- Node.js **20+** & `npm` (for frontend TypeScript/Vite build)
- No Docker, PostgreSQL, GPUs, paid APIs, or external SaaS dependencies required for Profile A.

## 2. Clean Installation Steps
```bash
# 1. Create clean Python virtual environment and install pinned requirements
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r backend/requirements.txt

# 2. Configure local lab environment (.env stays untracked in git)
cp .env.example .env
# Generate a >=32-char random JWT_SECRET_KEY in .env

# 3. Run ALL Alembic migrations cleanly from an empty database (20261225_0001 -> 20261225_0012)
cd backend
alembic upgrade head

# 4. Seed RBAC (12 roles, synthetic users) & build frontend production assets
python -m app.core.seed
cd ../frontend
npm ci
npm run build
```

## 3. Automated Independent Clean-Room Verification ([verify_clean_install.py](file:///c:/Users/anura/OneDrive/Desktop/cyber%20project/scripts/verify_clean_install.py))
`scripts/verify_clean_install.py` copies the repository cleanly into an isolated temporary directory (excluding `.venv`, `node_modules`, `.db`, `data/`, `logs/`, `mlruns/`, `dist/`), points `DATABASE_URL` to a brand-new SQLite database, and executes:
1. Full schema migration from zero (`20261225_0001` through `20261225_0012`).
2. `seed_rbac_and_users` + `generate_synthetic_dataset(profile="micro")` + `train_and_evaluate_suite` (`recommended_default: "xgboost"`).
3. AES-256-GCM encrypted backup (`BKP-16950A7E`) + dual-control 13-stage DR recovery drill (`dr_passed: true`, `dr_rto_s: 0.376s`) + ledger parity (`ledger_balanced: true`, `ledger_delta_paise: 0`).
4. Cryptographic Ed25519 signature check against `release/release-manifest.json` (`7309ac6f27f07c44cc10863326ac6ddc3b3440a92b7a124c221db4bbf2246fe7` prior to v1.1 manifest regeneration).

## 4. Clean-Room Bug Discovered & Remediated
During initial clean-room verification, `alembic upgrade head` from empty DB encountered `sqlite3.OperationalError: duplicate column name: technical_status` because `20261225_0009` dynamically creates current SQLAlchemy tables prior to `20261225_0010` (`FIND-P11-002`). Migrations `20261225_0010`, `20261225_0011`, and `20261225_0012` were hardened with `sqlalchemy.inspect` schema checks and re-verified from an empty DB (`FRESH_ALEMBIC_HEAD_OK: True`).
