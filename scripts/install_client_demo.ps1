param(
    [string]$AdminUsername = "admin@example.com",
    [string]$FrontendDomain = "localhost",
    [string]$ApiDomain = "localhost",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Write-Step($Message) {
    Write-Host "[client-demo] $Message" -ForegroundColor Cyan
}

function New-HexSecret {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
}

function New-Password {
    return [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
}

function Set-OrAppendEnvValue($Path, $Key, $Value) {
    $escaped = [regex]::Escape($Key)
    $line = "$Key=$Value"
    $content = Get-Content -LiteralPath $Path -Raw
    if ($content -match "(?m)^$escaped=") {
        $content = [regex]::Replace($content, "(?m)^$escaped=.*$", $line)
        Set-Content -LiteralPath $Path -Value $content -NoNewline
    } else {
        Add-Content -LiteralPath $Path -Value $line
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is required but was not found in PATH."
}

if (-not (Test-Path ".env")) {
    Write-Step "Creating .env from .env.example"
    Copy-Item ".env.example" ".env"
}

$adminPassword = New-Password
$postgresPassword = New-Password
$redisPassword = New-Password
$jwtSecret = New-HexSecret
$credentialKey = (& python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())").Trim()

Write-Step "Writing demo-safe environment values"
Set-OrAppendEnvValue ".env" "ENVIRONMENT" "production"
Set-OrAppendEnvValue ".env" "DATABASE_TYPE" "postgresql"
Set-OrAppendEnvValue ".env" "POSTGRES_PASSWORD" $postgresPassword
Set-OrAppendEnvValue ".env" "REDIS_PASSWORD" $redisPassword
Set-OrAppendEnvValue ".env" "REDIS_URL" "redis://default:$redisPassword@redis:6379/0"
Set-OrAppendEnvValue ".env" "DATABASE_URL" "postgresql://siorf:$postgresPassword@postgres:5432/siorf"
Set-OrAppendEnvValue ".env" "JWT_SECRET_KEY" $jwtSecret
Set-OrAppendEnvValue ".env" "CREDENTIAL_ENCRYPTION_KEY" $credentialKey
Set-OrAppendEnvValue ".env" "CORS_ORIGINS" "https://$FrontendDomain,http://localhost:3000,http://localhost"
Set-OrAppendEnvValue ".env" "NEXT_PUBLIC_API_URL" "https://$ApiDomain"
Set-OrAppendEnvValue ".env" "NEXT_PUBLIC_WS_URL" "wss://$ApiDomain"
Set-OrAppendEnvValue ".env" "API_PUBLIC_DOMAIN" $ApiDomain
Set-OrAppendEnvValue ".env" "FRONTEND_PUBLIC_DOMAIN" $FrontendDomain
Set-OrAppendEnvValue ".env" "SIORF_BOOTSTRAP_ADMIN_USERNAME" $AdminUsername
Set-OrAppendEnvValue ".env" "SIORF_BOOTSTRAP_ADMIN_PASSWORD" $adminPassword

if (-not $SkipBuild) {
    Write-Step "Building and starting Docker production stack"
    docker compose -f docker-compose.prod.yml up -d --build
} else {
    Write-Step "Starting Docker production stack without rebuild"
    docker compose -f docker-compose.prod.yml up -d
}

Write-Step "Bootstrapping database and admin user"
docker compose -f docker-compose.prod.yml exec -T api python scripts/bootstrap_db.py

Write-Step "Demo install complete"
Write-Host ""
Write-Host "Admin username: $AdminUsername" -ForegroundColor Green
Write-Host "Admin password: $adminPassword" -ForegroundColor Green
Write-Host ""
Write-Host "Store this password securely. Remove SIORF_BOOTSTRAP_ADMIN_PASSWORD from .env after first login." -ForegroundColor Yellow

