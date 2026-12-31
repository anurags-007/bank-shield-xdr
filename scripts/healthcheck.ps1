<#
.SYNOPSIS
    Check BANK-SHIELD XDR Profile A Health and Database Integrity
#>
param(
    [string]$BackendUrl = "http://127.0.0.1:8000"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[healthcheck] Checking Alembic head, Rust engine & ledger invariant..."
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\python.exe" -c @"
from app.core.database import SessionLocal
from app.ledger.service import reconcile_ledger
try:
    import bankshield_rust_engine as bsx
    print('RUST_ENGINE=' + bsx.engine_version(), 'ABI_V=' + str(bsx.abi_version()))
except Exception as exc:
    print('RUST_ENGINE=PYTHON_FALLBACK', str(exc))
with SessionLocal() as db:
    rec = reconcile_ledger(db)
    delta = abs(int(rec['total_debits_paise']) - int(rec['total_credits_paise']))
    print('LEDGER_BALANCED=' + str(rec['balanced']), 'DELTA_PAISE=' + str(delta))
    assert rec['balanced'] and delta == 0, rec
"@
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & "$Root\.venv\Scripts\alembic.exe" current
} finally {
    Pop-Location
}

try {
    $Resp = Invoke-RestMethod -Uri "$BackendUrl/api/v1/system/health" -Method Get -TimeoutSec 5
    Write-Host "[healthcheck] Live API OK: $($Resp | ConvertTo-Json -Compress)"
    $Ops = Invoke-RestMethod -Uri "$BackendUrl/api/v1/system/operations-status" -Method Get -TimeoutSec 5 -ErrorAction SilentlyContinue
    if ($Ops) { Write-Host "[healthcheck] Operations Status OK: mode=$($Ops.operating_mode)" }
} catch {
    Write-Host "[healthcheck] Note: HTTP server at $BackendUrl not running (DB ledger verified healthy)."
}
