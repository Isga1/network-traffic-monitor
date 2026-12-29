param(
    [ValidateRange(1,65535)][int]$Port = 8766,
    [string]$DataDir = '',
    [string]$BindAddress = '127.0.0.1',
    [string[]]$Interfaces = @()
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $projectRoot
if (-not $env:AGENT_TOKEN -or $env:AGENT_TOKEN.Length -lt 24) { throw 'Set an independent AGENT_TOKEN (at least 24 characters) before starting the Agent.' }
$pythonPath = Join-Path $projectRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Python environment.' }
}
& $pythonPath -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Failed to install backend dependencies.' }
$env:MONITOR_MODE = 'agent'
$env:MONITOR_DATA_DIR = if ($DataDir) { [System.IO.Path]::GetFullPath($DataDir) } else { Join-Path $projectRoot 'agent-data' }
if ($Interfaces.Count -gt 0) { $env:CAPTURE_INTERFACES = ConvertTo-Json -InputObject @($Interfaces) -Compress }
Write-Host "Agent API: http://${BindAddress}:$Port/api/v1 (use HTTPS termination for remote management)"
& $pythonPath -m uvicorn backend.main:app --host $BindAddress --port $Port --workers 1 --timeout-graceful-shutdown 340
