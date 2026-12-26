#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[verify-release] 1/4 Backend Lint, Bandit & Full Pytest..."
(cd backend && ../.venv/bin/ruff check app tests && ../.venv/bin/bandit -r app -q && ../.venv/bin/pytest -q)

echo "[verify-release] 2/4 Frontend Tests & Production Build..."
(cd frontend && npm test && npm run build)

echo "[verify-release] 3/4 Ledger Healthcheck..."
bash "$ROOT_DIR/scripts/healthcheck.sh"

echo "[verify-release] 4/4 Checksums (if present)..."
if [ -f "$ROOT_DIR/release/SHA256SUMS.txt" ]; then
  (cd "$ROOT_DIR" && sha256sum -c release/SHA256SUMS.txt)
fi
echo "[verify-release] ALL PROFILE A RELEASE GATES PASSED."
