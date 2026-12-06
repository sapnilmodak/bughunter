param(
    [switch]$SkipFrontendBuild,
    [switch]$SkipBackendTests
)

$ErrorActionPreference = "Stop"
$failures = New-Object System.Collections.Generic.List[string]

function Step($Name) {
    Write-Host "`n== $Name ==" -ForegroundColor Cyan
}

function RequireCommand($Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        $script:failures.Add("Missing command: $Name")
        Write-Host "Missing command: $Name" -ForegroundColor Red
        return $false
    }
    return $true
}

Step "Repository state"
if (RequireCommand "git") {
    $status = git status --short
    if ($status) {
        Write-Host "Working tree is not clean. Review before client packaging:" -ForegroundColor Yellow
        $status | Select-Object -First 80
    } else {
        Write-Host "Working tree clean" -ForegroundColor Green
    }
}

Step "Secret/package hygiene"
$forbidden = @(".env", "siorf.db")
foreach ($item in $forbidden) {
    if (Test-Path $item) {
        Write-Host "Local file exists and must not be included in release package: $item" -ForegroundColor Yellow
    }
}

$sensitiveFiles = Get-ChildItem -Recurse -File -Include *.pem,*.key -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch "\\.venv\\" }
if ($sensitiveFiles) {
    Write-Host "Sensitive-looking key files found. Exclude or rotate before packaging:" -ForegroundColor Yellow
    $sensitiveFiles | Select-Object -First 20 FullName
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

if (-not $SkipBackendTests) {
    Step "Backend API/controller tests"
    if (Test-Path ".\.venv\Scripts\python.exe") {
        .\.venv\Scripts\python.exe -m pytest tests/api tests/controller -q
    } else {
        python -m pytest tests/api tests/controller -q
    }
}

Step "Docker Compose config"
if (RequireCommand "docker") {
    docker compose -f docker-compose.prod.yml config --quiet
}

if ($failures.Count -gt 0) {
    Write-Host "`nRelease readiness check completed with failures:" -ForegroundColor Red
    $failures
    exit 1
}

Write-Host "`nRelease readiness check completed. Review warnings above before client packaging." -ForegroundColor Green

