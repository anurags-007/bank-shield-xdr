<#
.SYNOPSIS
    Run BANK-SHIELD XDR v1.0 Release Verification Gate (Profile A)
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[verify-release] 1/5 Backend Lint & Security Scan..."
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\ruff.exe" check app tests
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & "$Root\.venv\Scripts\bandit.exe" -r app -q
    if ($LASTEXITCODE -ne 0) { exit 1 }
    Write-Host "[verify-release] 2/5 Running Full Pytest Suite..."
    & "$Root\.venv\Scripts\pytest.exe" -q
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}

Write-Host "[verify-release] 3/5 Frontend Tests & Production Build..."
Push-Location "$Root\frontend"
try {
    npm test
    if ($LASTEXITCODE -ne 0) { exit 1 }
    npm run build
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}

Write-Host "[verify-release] 4/5 Ledger Healthcheck..."
& "$Root\scripts\healthcheck.ps1"
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "[verify-release] 5/5 Verifying Release Manifest & Checksums (if present)..."
if (Test-Path "$Root\release\SHA256SUMS.txt") {
    Get-Content "$Root\release\SHA256SUMS.txt" | ForEach-Object {
        if ($_ -match "^([a-fA-F0-9]{64})\s+\*?(.+)$") {
            $Expected = $Matches[1].ToLower()
            $TargetPath = Join-Path $Root $Matches[2]
            $Actual = (Get-FileHash -Algorithm SHA256 -Path $TargetPath).Hash.ToLower()
            if ($Actual -ne $Expected) {
                throw "Checksum mismatch for $($Matches[2]): expected $Expected got $Actual"
            }
        }
    }
    Write-Host "[verify-release] Release SHA-256 sums verified."
}
Write-Host "[verify-release] ALL PROFILE A RELEASE GATES PASSED."
