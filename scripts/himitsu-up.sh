#!/bin/sh
# Wrapper around `docker compose up` that first refreshes secrets from
# Himitsu Vault into .env. Use this instead of calling `docker compose up`
# directly whenever secrets should come from Himitsu.
#
# One-time setup: create scripts/../.env.himitsu (see himitsu.env.example)
# with HIMITSU_URL / HIMITSU_ROLE_ID / HIMITSU_SECRET_ID / HIMITSU_SECRET_PATHS.
# After that, every run of this script re-authenticates fresh and pulls the
# latest values -- nothing to renew or expire manually.
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -f "$PROJECT_ROOT/.env.himitsu" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$PROJECT_ROOT/.env.himitsu"
  set +a
else
  echo "himitsu-up: no .env.himitsu found -- running without Himitsu Vault (using .env as-is)."
fi

python3 "$SCRIPT_DIR/himitsu_pull_secrets.py"

cd "$PROJECT_ROOT"
exec docker compose up "$@"
