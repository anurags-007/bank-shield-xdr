#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

START_SERVICES=0
for arg in "$@"; do
  case "$arg" in
    --start) START_SERVICES=1 ;;
  esac
done

echo "[setup] BANK-SHIELD XDR v2.1 — Detect. Correlate. Investigate. Protect."

command -v python3 >/dev/null 2>&1 || { echo "Error: python3 (3.12+) is required."; exit 1; }
command -v node >/dev/null 2>&1 || { echo "Error: Node.js 20+ is required."; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "Error: npm is required."; exit 1; }

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[setup] Runtime OK: Python ${PY_VER}, Node $(node -v)"

VENV_CREATED=0
if [ ! -d ".venv" ]; then
  echo "[setup] Creating isolated Python virtual environment (.venv)..."
  python3 -m venv .venv
  VENV_CREATED=1
fi

if [ "$VENV_CREATED" -eq 1 ]; then
  echo "[setup] Installing pinned backend dependencies..."
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/pip install -r backend/requirements.txt
fi
.venv/bin/python -m pip check

if [ ! -f ".env" ]; then
  echo "[setup] Generating safe local .env with random JWT and synthetic lab secrets..."
  RAND_JWT="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')"
  RAND_KEK="$(.venv/bin/python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
  RAND_PASS="$(.venv/bin/python -c 'import secrets; print("Lab!" + secrets.token_urlsafe(12) + "#26")')"
  sed -e "s|^DATABASE_URL=.*|DATABASE_URL=sqlite:///./data/bankshield_xdr.db|" \
      -e "s|^VALKEY_URL=.*|VALKEY_URL=|" \
      -e "s|CHANGE_ME_GENERATE_AT_LEAST_64_RANDOM_CHARACTERS_HERE|${RAND_JWT}|" \
      -e "s|CHANGE_ME_SYNTHETIC_DEV_PASSWORD|${RAND_PASS}|" \
      .env.example > .env
  printf "\nBANKSHIELD_MASTER_KEK_B64=%s\n" "$RAND_KEK" >> .env
  chmod 600 .env
else
  echo "[setup] Preserving existing .env configuration."
fi

if command -v cargo >/dev/null 2>&1 && [ -x ".venv/bin/maturin" ]; then
  echo "[setup] Building Rust Security Engine (bsx-py)..."
  (cd services/rust-security-engine && ../../.venv/bin/maturin build --release -m crates/bsx-py/Cargo.toml && ../../.venv/bin/pip install --force-reinstall target/wheels/*.whl)
fi
if command -v go >/dev/null 2>&1; then
  echo "[setup] Building Go Telemetry Collector..."
  (cd services/go-telemetry && go build -o collector ./cmd/collector)
fi

if [ -f "frontend/package.json" ]; then
  echo "[setup] Verifying frontend dependencies and production build..."
  (cd frontend && ([ -d node_modules ] || npm ci) && npm run build)
fi

mkdir -p backend/data
(
  cd backend
  ../.venv/bin/alembic upgrade head
  ../.venv/bin/python -c "
import os, secrets
from sqlalchemy import select, func
from app.core.database import SessionLocal
from app.core.seed import seed_rbac_and_users
from app.banking.synthetic_generator import generate_synthetic_dataset
from app.fraud.model_lifecycle import train_and_evaluate_suite
from app.siem.rules_catalog import ensure_default_rules
from app.siem.rule_engine import run_detection_pipeline
from app.models.iam import User

with SessionLocal() as db:
    cnt = db.execute(select(func.count(User.id))).scalar_one()
    if cnt == 0:
        pw = os.environ.get('SEED_DEFAULT_PASSWORD') or ('Lab!' + secrets.token_urlsafe(12) + '#26')
        seed_rbac_and_users(db, demo_password=pw)
        ensure_default_rules(db)
        generate_synthetic_dataset(db, profile_name='micro', seed=20261301)
        run_detection_pipeline(db, mode='LIVE', batch_limit=2000)
        train_and_evaluate_suite(db, profile='micro', seed=20261301, fraud_prevalence=0.02)
        db.commit()
        print('[setup] Seeded synthetic micro dataset + ML model for empty DB.')
    else:
        print(f'[setup] Existing database preserved ({cnt} users).')
"
)

if [ "$START_SERVICES" -eq 1 ]; then
  ./scripts/start.sh
  sleep 3
  ./scripts/healthcheck.sh
  echo "[setup] Local UI URL: http://127.0.0.1:4173  |  Backend API Docs: http://127.0.0.1:8000/docs"
else
  echo "[setup] Profile A setup complete. Run ./scripts/start.sh to start services."
fi
