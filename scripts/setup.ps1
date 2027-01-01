param(
    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if ([string]::IsNullOrWhiteSpace($PythonExe)) {
    $Candidates = @(
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "C:\Python311\python.exe"
    )
    foreach ($c in $Candidates) {
        if (Test-Path $c) {
            $PythonExe = $c
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($PythonExe)) {
        $py311 = & py -3.11 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($py311)) {
            $PythonExe = $py311.Trim()
        } else {
            throw "Official 64-bit Python 3.11 not found. Install Python 3.11 (e.g. winget install -e --id Python.Python.3.11 --scope user) or pass -PythonExe <path>."
        }
    }
}

Write-Host "Using Python: $PythonExe"
& $PythonExe --version

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment at .venv ..."
    & $PythonExe -m venv .venv
}

Write-Host "Upgrading pip and installing requirements.txt ..."
& .\.venv\Scripts\python.exe -m pip install --upgrade pip wheel setuptools
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .

$OpaLocal = Join-Path $ProjectRoot "tools\opa.exe"
if (Test-Path $OpaLocal) {
    $env:OPA_BIN = $OpaLocal
    Write-Host "Found OPA at: $OpaLocal"
    & $OpaLocal version
} elseif (Get-Command opa -ErrorAction SilentlyContinue) {
    Write-Host "Found OPA on PATH: $((Get-Command opa).Source)"
    & opa version
} else {
    Write-Warning "OPA binary not found. Download with:"
    Write-Warning "  Invoke-WebRequest -Uri 'https://openpolicyagent.org/downloads/latest/opa_windows_amd64.exe' -OutFile 'tools\opa.exe' -UseBasicParsing"
}

Write-Host "Setup complete. Activate with: .\.venv\Scripts\Activate.ps1"
