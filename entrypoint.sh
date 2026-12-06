#!/bin/sh
set -e

APP_UID=10001
APP_GID=10001

# Privilege prelude. The container starts as root ONLY to fix ownership of
# runtime-mounted volumes (bind mounts / fresh named volumes arrive root-owned),
# then permanently drops to the unprivileged service user and re-runs this script.
# Everything below (migrations, bootstrap, uvicorn) runs as uid $APP_UID, never root.
# (If the container is started with `--user`, this block is skipped entirely.)
if [ "$(id -u)" = "0" ]; then
  mkdir -p /app/storage/uploads /app/logs
  for d in /app/storage /app/logs; do
    # Only recurse when the top-level owner is wrong, so restarts stay fast on big volumes.
    if [ "$(stat -c %u "$d" 2>/dev/null)" != "$APP_UID" ]; then
      chown -R "$APP_UID:$APP_GID" "$d" 2>/dev/null \
        || echo "WARN: could not chown $d (filesystem may not support it); continuing" >&2
    fi
  done

  # If the host's docker.sock is bind-mounted in (docker-compose.prod.yml's
  # `api` service, for siorf/binary_analysis/sandbox/runner.py), the
  # unprivileged service user needs membership in whatever group owns it.
  # That GID varies per host (native Linux docker group vs Docker Desktop's
  # VM), so detect it at startup rather than hardcoding one - the service
  # user never becomes root or gets a static docker-group grant baked into
  # the image, only membership in this run's actual socket group.
  if [ -S /var/run/docker.sock ]; then
    SOCK_GID="$(stat -c %g /var/run/docker.sock)"
    SOCK_GROUP="$(getent group "$SOCK_GID" | cut -d: -f1)"
    if [ -z "$SOCK_GROUP" ]; then
      SOCK_GROUP="dockersock"
      groupadd --system --gid "$SOCK_GID" "$SOCK_GROUP" 2>/dev/null \
        || echo "WARN: could not create group for docker.sock gid $SOCK_GID" >&2
    fi
    usermod -aG "$SOCK_GROUP" anaveshak 2>/dev/null \
      || echo "WARN: could not add service user to $SOCK_GROUP; sandbox dynamic analysis will stay unavailable" >&2
  fi

  exec setpriv --reuid="$APP_UID" --regid="$APP_GID" --init-groups --no-new-privs \
    env HOME=/home/anaveshak "$0" "$@"
fi

echo "=========================================="
echo "ANAVESHAK API Container Starting (uid $(id -u))..."
echo "=========================================="

# Now unprivileged. Never widen permissions to 0777: if a volume still isn't writable
# (e.g. started with --user on a root-owned mount), fail loudly with the fix.
mkdir -p /app/storage/uploads /app/logs 2>/dev/null || true
for d in /app/storage /app/logs; do
  if [ ! -w "$d" ]; then
    echo "ERROR: $d is not writable by uid $(id -u). Run without --user, or chown the volume to $APP_UID:$APP_GID." >&2
    exit 1
  fi
done

# Wait for database to be ready
echo "Waiting for database to be ready..."
max_attempts=30
attempt=0

until python -c "
import sys
import os
import asyncio
from siorf.storage.database_factory import create_database

async def check_db():
    try:
        db = create_database()
        await db.connect()
        await db.close()
        return True
    except Exception as e:
        print(f'Database not ready: {e}')
        return False

result = asyncio.run(check_db())
sys.exit(0 if result else 1)
" 2>/dev/null; do
  attempt=$((attempt + 1))
  if [ $attempt -ge $max_attempts ]; then
    echo "ERROR: Database connection failed after $max_attempts attempts"
    exit 1
  fi
  echo "Database is unavailable - sleeping (attempt $attempt/$max_attempts)..."
  sleep 2
done

echo "Database is ready!"

# Wait for Redis to be ready (optional, non-blocking)
echo "Checking Redis connection..."
python -c "
import os
import sys
try:
    import redis
    redis_url = os.getenv('REDIS_URL', 'redis://redis:6379')
    redis_password = os.getenv('REDIS_PASSWORD')
    if redis_password:
        r = redis.from_url(redis_url, password=redis_password, socket_connect_timeout=2)
    else:
        r = redis.from_url(redis_url, socket_connect_timeout=2)
    r.ping()
    print('Redis is ready!')
except Exception as e:
    print(f'Redis not available (will use in-memory fallback): {e}')
" 2>/dev/null || echo "Redis check skipped (will use in-memory fallback)"

# Dedicated scan worker (command: ["worker"]). The API container owns migrations.
if [ "${1:-}" = "worker" ]; then
  echo "Starting scan worker..."
  exec python -m siorf.durable_queue.worker
fi

# Run database migrations
echo "Running database migrations..."
alembic upgrade head || {
    echo "ERROR: Migration failed. See error above."
    echo "Refusing to start with an unknown database schema."
    exit 1
}

echo "Bootstrapping database seed data and admin user..."
python scripts/bootstrap_db.py || {
    echo "ERROR: Database bootstrap failed. See error above."
    exit 1
}

echo "Bootstrapping security intelligence tables and optional feeds..."
# Non-fatal: tables are ensured idempotently and the external feed syncs
# (ExploitDB/NVD) are OPTIONAL. An offline host (no route to gitlab.com/NVD)
# must NOT crash-loop the API over an optional feed; the app lazily ensures
# its own tables anyway. The script itself also degrades gracefully now.
python scripts/bootstrap_security_intel.py || {
    echo "WARN: Security intelligence bootstrap did not fully complete (optional feeds may be offline). Continuing startup."
}

echo "Ensuring nuclei templates are present (web CVE/misconfig detection)..."
# Non-fatal, background: without templates nuclei matches nothing and web
# scans silently "find nothing big". Templates go under the persistent
# storage volume (survives container recreate) rather than nuclei's own
# $HOME dir (wiped on every deploy). An offline host must NOT block startup.
NUCLEI_TEMPLATES_DIR="${SIORF_NUCLEI_TEMPLATES_DIR:-/app/storage/nuclei-templates}"
if command -v nuclei >/dev/null 2>&1; then
    if [ -z "$(find "$NUCLEI_TEMPLATES_DIR" -name '*.yaml' 2>/dev/null | head -n1)" ]; then
        echo "  nuclei templates missing at $NUCLEI_TEMPLATES_DIR - provisioning in background."
        mkdir -p "$NUCLEI_TEMPLATES_DIR" 2>/dev/null || true
        ( nuclei -update-templates -update-template-dir "$NUCLEI_TEMPLATES_DIR" \
            -disable-update-check -no-color >/dev/null 2>&1 \
            && echo "nuclei templates provisioned at $NUCLEI_TEMPLATES_DIR" \
            || echo "WARN: nuclei template provisioning failed (offline?); scans will self-heal on first run" ) &
    else
        echo "  nuclei templates already present at $NUCLEI_TEMPLATES_DIR."
    fi
else
    echo "  nuclei binary not found - skipping template provisioning."
fi

echo "=========================================="
echo "Starting application server..."
echo "=========================================="
# Worker count defaults to 1 (safe for SQLite/dev deployments where
# multiple processes would corrupt a shared file-based DB or duplicate
# in-memory state) but is configurable for production deployments backed
# by Postgres/Redis where horizontal scaling across workers is safe.
UVICORN_WORKERS="${UVICORN_WORKERS:-1}"
echo "Starting with UVICORN_WORKERS=$UVICORN_WORKERS"

# Start uvicorn with keep-alive and timeout settings for production stability
exec uvicorn siorf.api.server:create_app \
  --host 0.0.0.0 \
  --port 8000 \
  --workers "$UVICORN_WORKERS" \
  --factory \
  --timeout-keep-alive 75 \
  --timeout-graceful-shutdown 30 \
  --limit-concurrency 1000 \
  --backlog 2048
