# Wrapper around `docker compose up` that first refreshes secrets from
# Himitsu Vault into .env. Use this instead of calling `docker compose up`
# directly whenever secrets should come from Himitsu.
#
# One-time setup: create .env.himitsu (see himitsu.env.example) with
# HIMITSU_URL / HIMITSU_ROLE_ID / HIMITSU_SECRET_ID / HIMITSU_SECRET_PATHS.
# After that, every run of this script re-authenticates fresh and pulls the
# latest values -- nothing to renew or expire manually.
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir

$envHimitsu = Join-Path $ProjectRoot ".env.himitsu"
if (Test-Path $envHimitsu) {
    Get-Content $envHimitsu | ForEach-Object {
        if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$') {
            [System.Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], "Process")
        }
    }
} else {
    Write-Host "himitsu-up: no .env.himitsu found -- running without Himitsu Vault (using .env as-is)."
}

python "$ScriptDir\himitsu_pull_secrets.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Set-Location $ProjectRoot
docker compose up @args
