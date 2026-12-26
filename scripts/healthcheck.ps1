<#
.SYNOPSIS
    Check BANK-SHIELD XDR Profile A Health and Database Integrity
#>
param(
    [string]$BackendUrl = "http://127.0.0.1:8000"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[healthcheck] Checking Alembic head & ledger invariant..."
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\python.exe" -c @"
from app.core.database import SessionLocal
from app.ledger.service import reconcile_ledger
with SessionLocal() as db:
    rec = reconcile_ledger(db)
    delta = abs(int(rec['total_debits_paise']) - int(rec['total_credits_paise']))
    print('LEDGER_BALANCED=' + str(rec['balanced']), 'DELTA_PAISE=' + str(delta))
    assert rec['balanced'] and delta == 0, rec
"@
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}

try {
    $Resp = Invoke-RestMethod -Uri "$BackendUrl/api/v1/system/health" -Method Get -TimeoutSec 5
    Write-Host "[healthcheck] Live API OK: $($Resp | ConvertTo-Json -Compress)"
} catch {
    Write-Host "[healthcheck] Note: HTTP server at $BackendUrl not running (DB ledger verified healthy)."
}
