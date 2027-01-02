<#
.SYNOPSIS
    Run BANK-SHIELD XDR End-to-End Synthetic Security Demo (Windows PowerShell)
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$env:OPERATING_MODE = "SIMULATION"
$env:SIMULATION_MODE = "true"
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\python.exe" "$Root\scripts\run_demo.py"
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
