param(
    [switch]$SkipFrontend,
    [switch]$SkipBroadBackend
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

Step "Phase 2 focused backend tests"
& $python -m pytest `
    tests/api/test_finding_lifecycle_enterprise.py `
    tests/scanner_modules/test_api_security_phase2.py `
    tests/scanner_modules/test_lifecycle_aware_exports.py `
    tests/test_anaveshak_cli_policy.py `
    -q

if (-not $SkipBroadBackend) {
    Step "Broad backend API/controller/scanner regression"
    & $python -m pytest tests/api tests/controller tests/scanner_modules tests/test_anaveshak_cli_policy.py -q
}

Step "CI/CD CLI flags"
& $python scripts/anaveshak_cli.py scan --help | Out-Host
& $python scripts/anaveshak_cli.py export --help | Out-Host

Step "CI templates"
if (-not (Test-Path "docs/ci-templates/github-actions.yml")) {
    throw "Missing docs/ci-templates/github-actions.yml"
}
if (-not (Test-Path "docs/ci-templates/gitlab-ci.yml")) {
    throw "Missing docs/ci-templates/gitlab-ci.yml"
}

if (-not $SkipFrontend) {
    Step "Frontend type-check"
    Push-Location frontend
    try {
        npm run type-check
    } finally {
        Pop-Location
    }
}

Write-Host "`nPhase 2 smoke check passed." -ForegroundColor Green
