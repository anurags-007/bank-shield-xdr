#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(cd "$ROOT_DIR/backend" && OPERATING_MODE=SIMULATION SIMULATION_MODE=true ../.venv/bin/python "$ROOT_DIR/scripts/run_demo.py")
