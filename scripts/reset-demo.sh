#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_PATH="${ROOT_DIR}/backend/data/simulation/bankshield_simulation.db"
export OPERATING_MODE=SIMULATION
export SIMULATION_MODE=true
export DATABASE_URL="sqlite:///./data/simulation/bankshield_simulation.db"
FORCE=0
SEED=20261301

for arg in "$@"; do
  case "$arg" in
    --yes|-f) FORCE=1 ;;
  esac
done

if [ "$FORCE" -ne 1 ]; then
  echo "WARNING: This will reset the local synthetic demo database (${DB_PATH})."
  read -r -p "Type RESET-DEMO to confirm: " CONFIRM
  if [ "$CONFIRM" != "RESET-DEMO" ]; then
    echo "[reset-demo] Aborted by user."
    exit 1
  fi
fi

./scripts/stop.sh || true

if [ -f "$DB_PATH" ]; then
  STAMP="$(date -u +%Y%m%d_%H%M%S)"
  mkdir -p "${ROOT_DIR}/backups/pre-reset"
  cp "$DB_PATH" "${ROOT_DIR}/backups/pre-reset/bankshield_xdr_${STAMP}.db.bak"
  rm -f "${DB_PATH}" "${DB_PATH}-wal" "${DB_PATH}-shm"
  echo "[reset-demo] Backed up prior DB before reset."
fi

(
  cd "${ROOT_DIR}/backend"
  ../.venv/bin/alembic upgrade head
  ../.venv/bin/python -c "
import os, secrets
from app.core.database import SessionLocal
from app.core.seed import seed_rbac_and_users
from app.banking.synthetic_generator import generate_synthetic_dataset
from app.fraud.model_lifecycle import train_and_evaluate_suite
from app.siem.rules_catalog import ensure_default_rules
from app.siem.rule_engine import run_detection_pipeline
from app.graph.ingestion import sync_graph_from_banking_and_siem
from app.ledger.service import reconcile_ledger

with SessionLocal() as db:
    pw = os.environ.get('SEED_DEFAULT_PASSWORD') or ('Lab!' + secrets.token_urlsafe(12) + '#26')
    seed_rbac_and_users(db, demo_password=pw)
    ensure_default_rules(db)
    generate_synthetic_dataset(db, profile_name='micro', seed=${SEED})
    run_detection_pipeline(db, mode='LIVE', batch_limit=2000)
    sync_graph_from_banking_and_siem(db, full_rebuild=True)
    train_and_evaluate_suite(db, profile='micro', seed=${SEED}, fraud_prevalence=0.02)
    db.commit()
    rec = reconcile_ledger(db)
    assert rec['balanced'], rec
    print('[reset-demo] Fresh synthetic demo environment initialized cleanly (ledger balanced).')
"
)
