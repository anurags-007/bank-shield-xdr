<#
.SYNOPSIS
    Start BANK-SHIELD XDR Profile A Local Stack (Backend Uvicorn + Frontend Vite Preview)
#>
param(
    [int]$BackendPort = 8000,
    [int]$FrontendPort = 4173
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $Root "logs\bankshield_pids.json"
New-Item -ItemType Directory -Force -Path (Join-Path $Root "logs") | Out-Null

$BackendProc = Start-Process -FilePath "$Root\.venv\Scripts\uvicorn.exe" `
    -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "$BackendPort" `
    -WorkingDirectory "$Root\backend" `
    -RedirectStandardOutput "$Root\logs\backend.stdout.log" `
    -RedirectStandardError "$Root\logs\backend.stderr.log" `
    -PassThru

$FrontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "preview", "--", "--host", "127.0.0.1", "--port", "$FrontendPort" `
    -WorkingDirectory "$Root\frontend" `
    -RedirectStandardOutput "$Root\logs\frontend.stdout.log" `
    -RedirectStandardError "$Root\logs\frontend.stderr.log" `
    -PassThru

@{
    backend_pid = $BackendProc.Id
    frontend_pid = $FrontendProc.Id
    backend_url = "http://127.0.0.1:$BackendPort"
    frontend_url = "http://127.0.0.1:$FrontendPort"
    started_utc = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

Write-Host "[start] Backend PID $($BackendProc.Id) on http://127.0.0.1:$BackendPort"
Write-Host "[start] Frontend PID $($FrontendProc.Id) on http://127.0.0.1:$FrontendPort"
