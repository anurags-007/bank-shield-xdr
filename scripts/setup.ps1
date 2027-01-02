<#
.SYNOPSIS
    BANK-SHIELD XDR v2.1 Profile A One-Command LIVE-First Setup (Windows PowerShell)
.DESCRIPTION
    Checks prerequisites, RAM, and disk space; initializes an isolated .venv with pinned dependencies;
    builds native Rust engine (bsx-py) & Go collector (collector.exe) when toolchains are present;
    generates a safe random LIVE .env if absent (never overwriting existing config or databases);
    preserves legacy bankshield_xdr.db with backup & migration guidance;
    applies Alembic migrations (0001 -> 0018); initializes LIVE catalog & bootstrap token;
    builds frontend; and optionally starts services with -Start.
#>
param(
    [switch]$Start,
    [switch]$Simulation,
    [switch]$SeedIfEmpty = $true
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[setup] BANK-SHIELD XDR v2.1 — Detect. Correlate. Investigate. Protect."

# 1. Check prerequisites & runtimes
$PyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PyCmd) { throw "Python 3.12+ is required on PATH. No system software will be installed automatically." }
$PyVer = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ([version]$PyVer -lt [version]"3.12") { throw "Python 3.12+ required; detected $PyVer" }

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NodeCmd -or -not $NpmCmd) { throw "Node.js 20+ and npm are required on PATH." }
$NodeVer = (& node -v).TrimStart("v")
Write-Host "[setup] Runtime OK: Python $PyVer, Node.js $NodeVer"

# 2. Check memory & free disk space
$OsInfo = Get-CimInstance Win32_OperatingSystem
$RamGB = [math]::Round(($OsInfo.TotalVisibleMemorySize * 1KB) / 1GB, 2)
$Drive = (Get-Item $Root).PSDrive
$FreeGB = [math]::Round($Drive.Free / 1GB, 2)
Write-Host "[setup] Host Capacity: $RamGB GB RAM, $FreeGB GB free on $($Drive.Name):\"
if ($FreeGB -lt 2) { Write-Warning "Low free disk space ($FreeGB GB). Recommend >= 4 GB." }

# 3. Create isolated Python virtual environment if missing
$VenvCreated = $false
if (-not (Test-Path ".venv")) {
    Write-Host "[setup] Creating isolated Python virtual environment (.venv)..."
    python -m venv .venv
    $VenvCreated = $true
}

# 4. Install or verify pinned Python dependencies
if ($VenvCreated) {
    Write-Host "[setup] Installing pinned backend dependencies..."
    & "$Root\.venv\Scripts\python.exe" -m pip install --upgrade pip
    & "$Root\.venv\Scripts\pip.exe" install -r "$Root\backend\requirements.txt"
}
& "$Root\.venv\Scripts\python.exe" -m pip check
if ($LASTEXITCODE -ne 0) { throw "pip check failed." }

# 5. Generate safe local .env if missing (never overwrite existing config)
$EnvPath = Join-Path $Root ".env"
if (-not (Test-Path $EnvPath)) {
    Write-Host "[setup] Generating safe local LIVE .env with fresh random JWT & KEK secrets..."
    $RandJwt = & "$Root\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_urlsafe(48))"
    $RandKek = & "$Root\.venv\Scripts\python.exe" -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
    $EnvContent = Get-Content (Join-Path $Root ".env.example") -Raw
    if ($Simulation) {
        $EnvContent = $EnvContent -replace "OPERATING_MODE=.*", "OPERATING_MODE=SIMULATION"
        $EnvContent = $EnvContent -replace "SIMULATION_MODE=.*", "SIMULATION_MODE=true"
        $EnvContent = $EnvContent -replace "DATABASE_URL=.*", "DATABASE_URL=sqlite:///./data/simulation/bankshield_simulation.db"
    } else {
        $EnvContent = $EnvContent -replace "OPERATING_MODE=.*", "OPERATING_MODE=LIVE"
        $EnvContent = $EnvContent -replace "SIMULATION_MODE=.*", "SIMULATION_MODE=false"
        $EnvContent = $EnvContent -replace "DATABASE_URL=.*", "DATABASE_URL=sqlite:///./data/live/bankshield_live.db"
    }
    $EnvContent = $EnvContent -replace "VALKEY_URL=.*", "VALKEY_URL="
    $EnvContent = $EnvContent -replace "CHANGE_ME_GENERATE_AT_LEAST_64_RANDOM_CHARACTERS_HERE", $RandJwt
    $EnvContent = $EnvContent.TrimEnd() + "`nBANKSHIELD_MASTER_KEK_B64=$RandKek`n"
    [System.IO.File]::WriteAllText($EnvPath, $EnvContent, [System.Text.UTF8Encoding]::new($false))
    & icacls $EnvPath /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
    Write-Host "[setup] Created .env cleanly without shared default operator passwords."
} else {
    Write-Host "[setup] Preserving existing .env configuration."
}

# 5b. Build native Rust Security Engine (if cargo + maturin available) & Go Telemetry Collector
if ((Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path "$Root\.venv\Scripts\maturin.exe")) {
    Write-Host "[setup] Building Rust Security Engine (bsx-py)..."
    Push-Location "$Root\services\rust-security-engine"
    try {
        & "$Root\.venv\Scripts\maturin.exe" build --release -m crates/bsx-py/Cargo.toml
        if ($LASTEXITCODE -eq 0) {
            $Wheel = Get-ChildItem "target\wheels\*.whl" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($Wheel) { & "$Root\.venv\Scripts\pip.exe" install --force-reinstall $Wheel.FullName }
        }
    } finally {
        Pop-Location
    }
}
if (Get-Command go -ErrorAction SilentlyContinue) {
    Write-Host "[setup] Building Go Telemetry Collector (collector.exe)..."
    Push-Location "$Root\services\go-telemetry"
    try {
        & go build -o collector.exe ./cmd/collector
    } finally {
        Pop-Location
    }
}

# 6. Install frontend dependencies & build production bundle
if (Test-Path "$Root\frontend\package.json") {
    Write-Host "[setup] Verifying frontend dependencies and production bundle..."
    Push-Location "$Root\frontend"
    try {
        if (-not (Test-Path "node_modules")) { npm ci }
        npm run build
        if ($LASTEXITCODE -ne 0) { exit 1 }
    } finally {
        Pop-Location
    }
}

# 7. Preserve legacy DB if present & apply Alembic database migrations
New-Item -ItemType Directory -Force -Path "$Root\backend\data\live" | Out-Null
New-Item -ItemType Directory -Force -Path "$Root\backend\data\simulation" | Out-Null
$LegacyDb = Join-Path $Root "backend\data\bankshield_xdr.db"
$LiveDb = Join-Path $Root "backend\data\live\bankshield_live.db"
if ((Test-Path $LegacyDb) -and (-not (Test-Path $LiveDb)) -and (-not $Simulation)) {
    Write-Host "[setup] Detected legacy database at backend\data\bankshield_xdr.db (preserved untouched)."
    Write-Host "[setup] To safely copy and upgrade existing operational data to LIVE, run:"
    Write-Host "        .\.venv\Scripts\python.exe scripts\migrate_legacy_db_to_live.py --flag-seeded-rotation"
}

Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { exit 1 }

    # 8. Initialize LIVE catalog + single-use bootstrap token (or isolated SIMULATION lab when -Simulation is passed)
    if ($SeedIfEmpty) {
        if ($Simulation) {
            $env:OPERATING_MODE = "SIMULATION"
            $env:SIMULATION_MODE = "true"
            $env:DATABASE_URL = "sqlite:///./data/simulation/bankshield_simulation.db"
            & "$Root\.venv\Scripts\alembic.exe" upgrade head
            & "$Root\.venv\Scripts\python.exe" -m app.core.seed --simulation
        } else {
            & "$Root\.venv\Scripts\python.exe" -m app.core.seed
        }
        if ($LASTEXITCODE -ne 0) { exit 1 }
    }
} finally {
    Pop-Location
}

if ($Start) {
    & "$Root\scripts\start.ps1"
    Start-Sleep -Seconds 3
    & "$Root\scripts\healthcheck.ps1"
    Write-Host "[setup] Local UI URL: http://127.0.0.1:4173  |  Backend API Docs: http://127.0.0.1:8000/docs"
} else {
    Write-Host "[setup] Profile A environment ready. Run .\scripts\start.ps1 to launch services."
}
