param(
    [switch]$SkipFrontendBuild,
    [switch]$SkipBackendTests
)

$ErrorActionPreference = "Stop"

function Step($Name) {
    Write-Host "`n== $Name ==" -ForegroundColor Cyan
}

function PythonExe {
    if (Test-Path ".\.venv\Scripts\python.exe") {
        return ".\.venv\Scripts\python.exe"
    }
    return "python"
}

$python = PythonExe

Step "Required Python packages"
& $python -m pip show openpyxl reportlab fastapi pytest | Out-Host

Step "Python dependency consistency"
& $python -m pip check

if (-not $SkipBackendTests) {
    Step "Backend API and controller tests"
    & $python -m pytest tests/api tests/controller -q
}

Step "Frontend type-check"
Push-Location frontend
try {
    npm run type-check
    if (-not $SkipFrontendBuild) {
        Step "Frontend production build"
        npm run build
    }
} finally {
    Pop-Location
}

Step "Client-demo hygiene warnings"
if (Test-Path ".env") {
    Write-Host ".env exists locally. Keep it out of any release package." -ForegroundColor Yellow
}
if (Test-Path "bug-hunter-key.pem") {
    Write-Host "bug-hunter-key.pem exists locally. Exclude or rotate before client packaging." -ForegroundColor Yellow
}
if (Test-Path "siorf.db") {
    Write-Host "siorf.db exists locally. Exclude from client package unless intentionally shipping seeded demo data." -ForegroundColor Yellow
}

Write-Host "`nPhase 1 smoke check passed." -ForegroundColor Green
