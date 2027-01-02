<#
.SYNOPSIS
    Safely reset BANK-SHIELD XDR local SQLite demonstration database with confirmation and pre-backup.
#>
param(
    [switch]$Force,
    [int]$Seed = 20261301
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$DbPath = Join-Path $Root "backend\data\simulation\bankshield_simulation.db"
$env:OPERATING_MODE = "SIMULATION"
$env:SIMULATION_MODE = "true"
$env:DATABASE_URL = "sqlite:///./data/simulation/bankshield_simulation.db"

if (-not $Force) {
    Write-Host "WARNING: This will reset the local synthetic demo database ($DbPath)."
    $Resp = Read-Host "Type RESET-DEMO to confirm"
    if ($Resp -ne "RESET-DEMO") {
        Write-Host "[reset-demo] Aborted by user."
        exit 1
    }
}

& "$Root\scripts\stop.ps1"

if (Test-Path $DbPath) {
    $Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
    $BakDir = Join-Path $Root "backups\pre-reset"
    New-Item -ItemType Directory -Force -Path $BakDir | Out-Null
    Copy-Item $DbPath (Join-Path $BakDir "bankshield_xdr_$Stamp.db.bak")
    Remove-Item "$DbPath*" -Force
    Write-Host "[reset-demo] Backed up prior DB to $BakDir\bankshield_xdr_$Stamp.db.bak"
}

Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & "$Root\.venv\Scripts\python.exe" -c @"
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
    generate_synthetic_dataset(db, profile_name='micro', seed=$Seed)
    run_detection_pipeline(db, mode='LIVE', batch_limit=2000)
    sync_graph_from_banking_and_siem(db, full_rebuild=True)
    train_and_evaluate_suite(db, profile='micro', seed=$Seed, fraud_prevalence=0.02)
    db.commit()
    rec = reconcile_ledger(db)
    assert rec['balanced'], rec
    print('[reset-demo] Fresh synthetic demo environment initialized cleanly (ledger balanced).')
"@
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}
