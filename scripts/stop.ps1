<#
.SYNOPSIS
    Stop BANK-SHIELD XDR Local Processes
#>
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $Root "logs\bankshield_pids.json"

if (-not (Test-Path $PidFile)) {
    Write-Host "[stop] No PID file found at $PidFile"
    exit 0
}

$Info = Get-Content $PidFile -Raw | ConvertFrom-Json
foreach ($Prop in @("backend_pid", "frontend_pid")) {
    $PidVal = $Info.$Prop
    if ($PidVal) {
        $Proc = Get-Process -Id $PidVal -ErrorAction SilentlyContinue
        if ($Proc) {
            Stop-Process -Id $PidVal -Force
            Write-Host "[stop] Stopped $Prop ($PidVal)"
        }
    }
}
Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "[stop] Local services stopped."
