param(
    [ValidateRange(1, 65535)][int]$Port = 8765,
    [switch]$Rebuild,
    [switch]$NoWeb
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $projectRoot
$env:MONITOR_MODE = 'panel'
$env:MONITOR_NO_WEB = if ($NoWeb) { '1' } else { '0' }
$pythonPath = Join-Path $projectRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Python 虚拟环境创建失败' }
}
& $pythonPath -c "import importlib.util,sys; sys.exit(0 if all(importlib.util.find_spec(name) is not None for name in ('fastapi','uvicorn','python_multipart','httpx','websockets')) else 1)"
if ($LASTEXITCODE -ne 0) {
    & $pythonPath -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw '后端依赖安装失败' }
}
if (-not $NoWeb -and ($Rebuild -or -not (Test-Path -LiteralPath 'frontend/dist/index.html'))) {
    Push-Location -LiteralPath (Join-Path $projectRoot 'frontend')
    try {
        npm ci
        if ($LASTEXITCODE -ne 0) { throw '前端依赖安装失败' }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw '前端构建失败' }
    } finally {
        Pop-Location
    }
}
Write-Host "流量观测台：http://127.0.0.1:$Port"
& $pythonPath -m uvicorn backend.main:app --host 127.0.0.1 --port $Port --workers 1 --timeout-graceful-shutdown 330 --ws-max-size 33570816
