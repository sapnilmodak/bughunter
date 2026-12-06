param(
    [switch]$SkipFrontend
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

Step "Phase 3 browser DAST focused tests"
& $python -m pytest `
    tests/discovery/test_browser_crawl_coverage.py `
    tests/scanner_modules/test_authenticated_browser_dast_matrix.py `
    tests/scanner_modules/test_api_security_phase2.py `
    -q

Step "Browser DAST compile check"
& $python -m py_compile `
    siorf/discovery/browser_crawler.py `
    siorf/discovery/browser_auth.py `
    siorf/scanner_modules/p0_handlers.py `
    siorf/controller/orchestrator.py

if (-not $SkipFrontend) {
    Step "Frontend type-check"
    Push-Location frontend
    try {
        npm run type-check
    } finally {
        Pop-Location
    }
}

Write-Host "`nPhase 3 smoke check passed." -ForegroundColor Green
