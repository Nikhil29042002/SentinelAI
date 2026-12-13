param([switch]$Demo)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (!$env:SENTINEL_KEY) { $env:SENTINEL_KEY = [guid]::NewGuid().ToString("N") }
if ($Demo) { $env:OLLAMA_MODEL = "" }
elseif (!$env:OLLAMA_MODEL) {
    try {
        $models = (Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 3).models
        $env:OLLAMA_MODEL = ($models | Where-Object { $_.size -gt 0 -and $_.size -lt 3000000000 -and $_.name -match '^(llama|qwen|gemma|phi|smollm)' } | Sort-Object size | Select-Object -First 1).name
    } catch { $env:OLLAMA_MODEL = "" }
}
foreach ($port in 8000,8501) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Port $port already in use" }
}
$env:API_URL="http://127.0.0.1:8000"
$api=Start-Process $python -ArgumentList "-m uvicorn main:app --no-access-log --no-proxy-headers" -WindowStyle Hidden -PassThru -RedirectStandardOutput audit-$PID.log -RedirectStandardError backend.log
$ui=Start-Process $python -ArgumentList "-m streamlit run dashboard.py --server.headless true --server.address 127.0.0.1 --browser.gatherUsageStats false" -WindowStyle Hidden -PassThru -RedirectStandardOutput dashboard.log -RedirectStandardError frontend.log
Write-Output "API PID $($api.Id) http://127.0.0.1:8000/docs | Dashboard PID $($ui.Id) http://localhost:8501"
