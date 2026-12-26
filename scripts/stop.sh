#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for pf in "$ROOT_DIR/logs/backend.pid" "$ROOT_DIR/logs/frontend.pid"; do
  if [ -f "$pf" ]; then
    PID_VAL="$(cat "$pf")"
    if kill -0 "$PID_VAL" 2>/dev/null; then
      kill "$PID_VAL" || true
      echo "[stop] Stopped PID $PID_VAL ($pf)"
    fi
    rm -f "$pf"
  fi
done
echo "[stop] Local services stopped."
