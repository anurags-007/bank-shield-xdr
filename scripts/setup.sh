#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ ! -d ".venv" ]; then
  echo "[setup] Creating Python virtual environment..."
  python3 -m venv .venv
fi

echo "[setup] Installing/verifying Python dependencies..."
.venv/bin/python -m pip check

echo "[setup] Running Alembic migrations..."
(cd backend && ../.venv/bin/alembic upgrade head)

if [ -f "frontend/package.json" ]; then
  echo "[setup] Building frontend..."
  (cd frontend && ([ -d node_modules ] || npm ci) && npm run build)
fi

echo "[setup] Profile A setup complete."
