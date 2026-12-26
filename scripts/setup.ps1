<#
.SYNOPSIS
    BANK-SHIELD XDR v1.0 Profile A Environment Setup (Windows PowerShell)
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path ".venv")) {
    Write-Host "[setup] Creating Python 3.12 virtual environment..."
    python -m venv .venv
}

Write-Host "[setup] Verifying backend dependencies and database schema..."
& "$Root\.venv\Scripts\python.exe" -m pip check
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\alembic.exe" upgrade head
} finally {
    Pop-Location
}

if (Test-Path "$Root\frontend\package.json") {
    Write-Host "[setup] Checking frontend dependencies..."
    Push-Location "$Root\frontend"
    try {
        if (-not (Test-Path "node_modules")) {
            npm ci
        }
        npm run build
    } finally {
        Pop-Location
    }
}

Write-Host "[setup] Profile A environment ready."
