#!/usr/bin/env bash
set -euo pipefail

ADMIN_USERNAME="${ADMIN_USERNAME:-admin@example.com}"
FRONTEND_DOMAIN="${FRONTEND_DOMAIN:-localhost}"
API_DOMAIN="${API_DOMAIN:-localhost}"
SKIP_BUILD="${SKIP_BUILD:-false}"

log() {
  printf '[client-demo] %s\n' "$1"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'Missing required command: %s\n' "$1" >&2
    exit 1
  fi
}

set_or_append_env() {
  local key="$1"
  local value="$2"
  if grep -q "^${key}=" .env; then
    python - "$key" "$value" <<'PY'
from pathlib import Path
import sys

key, value = sys.argv[1], sys.argv[2]
path = Path(".env")
lines = path.read_text().splitlines()
out = []
for line in lines:
    if line.startswith(f"{key}="):
        out.append(f"{key}={value}")
    else:
        out.append(line)
path.write_text("\n".join(out) + "\n")
PY
  else
    printf '%s=%s\n' "$key" "$value" >> .env
  fi
}

require_cmd docker
require_cmd python

if [ ! -f .env ]; then
  log "Creating .env from .env.example"
  cp .env.example .env
fi

ADMIN_PASSWORD="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(24))
PY
)"
POSTGRES_PASSWORD="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(24))
PY
)"
REDIS_PASSWORD="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(24))
PY
)"
JWT_SECRET="$(python - <<'PY'
import secrets
print(secrets.token_hex(32))
PY
)"
CREDENTIAL_KEY="$(python - <<'PY'
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
PY
)"

log "Writing demo-safe environment values"
set_or_append_env "ENVIRONMENT" "production"
set_or_append_env "DATABASE_TYPE" "postgresql"
set_or_append_env "POSTGRES_PASSWORD" "$POSTGRES_PASSWORD"
set_or_append_env "REDIS_PASSWORD" "$REDIS_PASSWORD"
set_or_append_env "REDIS_URL" "redis://default:${REDIS_PASSWORD}@redis:6379/0"
set_or_append_env "DATABASE_URL" "postgresql://siorf:${POSTGRES_PASSWORD}@postgres:5432/siorf"
set_or_append_env "JWT_SECRET_KEY" "$JWT_SECRET"
set_or_append_env "CREDENTIAL_ENCRYPTION_KEY" "$CREDENTIAL_KEY"
set_or_append_env "CORS_ORIGINS" "https://${FRONTEND_DOMAIN},http://localhost:3000,http://localhost"
set_or_append_env "NEXT_PUBLIC_API_URL" "https://${API_DOMAIN}"
set_or_append_env "NEXT_PUBLIC_WS_URL" "wss://${API_DOMAIN}"
set_or_append_env "API_PUBLIC_DOMAIN" "$API_DOMAIN"
set_or_append_env "FRONTEND_PUBLIC_DOMAIN" "$FRONTEND_DOMAIN"
set_or_append_env "SIORF_BOOTSTRAP_ADMIN_USERNAME" "$ADMIN_USERNAME"
set_or_append_env "SIORF_BOOTSTRAP_ADMIN_PASSWORD" "$ADMIN_PASSWORD"

if [ "$SKIP_BUILD" = "true" ]; then
  log "Starting Docker production stack without rebuild"
  docker compose -f docker-compose.prod.yml up -d
else
  log "Building and starting Docker production stack"
  docker compose -f docker-compose.prod.yml up -d --build
fi

log "Bootstrapping database and admin user"
docker compose -f docker-compose.prod.yml exec -T api python scripts/bootstrap_db.py

log "Demo install complete"
printf '\nAdmin username: %s\n' "$ADMIN_USERNAME"
printf 'Admin password: %s\n\n' "$ADMIN_PASSWORD"
printf 'Store this password securely. Remove SIORF_BOOTSTRAP_ADMIN_PASSWORD from .env after first login.\n'

