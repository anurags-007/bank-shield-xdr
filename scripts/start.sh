#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT_DIR/logs"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-4173}"

(cd "$ROOT_DIR/backend" && nohup ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port "$BACKEND_PORT" > "$ROOT_DIR/logs/backend.log" 2>&1 & echo $! > "$ROOT_DIR/logs/backend.pid")
(cd "$ROOT_DIR/frontend" && nohup npm run preview -- --host 127.0.0.1 --port "$FRONTEND_PORT" > "$ROOT_DIR/logs/frontend.log" 2>&1 & echo $! > "$ROOT_DIR/logs/frontend.pid")

echo "[start] Backend listening on http://127.0.0.1:$BACKEND_PORT"
echo "[start] Frontend listening on http://127.0.0.1:$FRONTEND_PORT"
