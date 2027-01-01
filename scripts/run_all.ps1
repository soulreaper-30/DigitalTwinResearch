$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    throw "Virtual environment .venv not found. Run .\scripts\setup.ps1 first."
}

$env:OPA_BIN = Join-Path $ProjectRoot "tools\opa.exe"
$Py = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

Write-Host "=== Running pytest suite ==="
& $Py -m pytest tests/unit tests/policy

Write-Host "=== Running OPA unit tests ==="
& $env:OPA_BIN test policies -v

Write-Host "=== Running end-to-end dtsec pipeline ==="
& $Py -m dtsec.cli run-all --config configs/experiment.yaml

Write-Host "=== Complete ==="
