#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_URL="${BACKEND_URL:-http://127.0.0.1:8000}"

(cd "$ROOT_DIR/backend" && ../.venv/bin/python -c "from app.core.database import SessionLocal; from app.ledger.service import reconcile_ledger; db=SessionLocal(); r=reconcile_ledger(db); d=abs(int(r['total_debits_paise'])-int(r['total_credits_paise'])); print('LEDGER_BALANCED=' + str(r['balanced']) + ' DELTA_PAISE=' + str(d)); assert r['balanced'] and d==0")

if curl -fsS --max-time 5 "$BACKEND_URL/api/v1/system/health" >/dev/null 2>&1; then
  echo "[healthcheck] Live HTTP healthcheck OK ($BACKEND_URL)"
else
  echo "[healthcheck] Note: HTTP server at $BACKEND_URL not active (DB ledger verified healthy)."
fi
