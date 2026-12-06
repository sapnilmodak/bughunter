#!/usr/bin/env bash
# Usage: deploy_remote.sh [archive.zip] [app_dir] [auto|nginx|traefik]
#
# The release is unpacked and validated beside the live directory, the database
# is dumped, and only then are the directories swapped. The old release stays in
# <app_dir>.previous; runtime data moves forward into the new one.
#
# Optional environment (shell, or .env where noted):
#   BACKUP_DIR                 where pre-deploy dumps go (default <app_dir>.backups)
#   SKIP_DB_BACKUP=1           deploy even though no dump can be taken
#   SIORF_ENABLE_DOCKER_SOCKET=1  (.env too) add docker-compose.sandbox.yml
#   ALLOW_DEV_COMPOSE=1        nginx mode only: run the development compose file
#   INSTALL_BINARY_TOOLKIT=1   install the host binary-analysis toolkit
set -euo pipefail

ARCHIVE_PATH="${1:-/tmp/bug-hunter-deploy.zip}"
APP_DIR="${2:-/opt/bug-hunter}"
APP_DIR="${APP_DIR%/}"
DEPLOY_PROXY_MODE="${3:-${DEPLOY_PROXY_MODE:-auto}}"
INSTALL_BINARY_TOOLKIT="${INSTALL_BINARY_TOOLKIT:-0}"
SKIP_DB_BACKUP="${SKIP_DB_BACKUP:-0}"
ALLOW_DEV_COMPOSE="${ALLOW_DEV_COMPOSE:-0}"
STAGING_DIR="${APP_DIR}.staging"
PREVIOUS_DIR="${APP_DIR}.previous"
BACKUP_DIR="${BACKUP_DIR:-${APP_DIR}.backups}"
# Runtime data kept inside the app directory (bind mounts and operator files).
PERSISTENT_PATHS=(logs storage backups red_team)
# Compose derives the project (and therefore volume) names from this basename.
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-$(basename "$APP_DIR" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')}"

ENV_FILE=""
BACKUP_FILE=""
SWAPPED=0
COMPOSE_ARGS=()
COMPOSE_ENV=()

log() {
  printf '[deploy] %s\n' "$1"
}

fail() {
  printf '[deploy] ERROR: %s\n' "$1" >&2
  exit 1
}

env_value() {
  local key="$1"
  local value
  value="$(grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- | tr -d '\r' || true)"
  value="${value%\"}"; value="${value#\"}"
  value="${value%\'}"; value="${value#\'}"
  printf '%s' "$value"
}

is_true() {
  case "${1,,}" in
    1|true|yes) return 0 ;;
    *) return 1 ;;
  esac
}

is_placeholder_domain() {
  local value="$1"
  [[ -z "$value" || "$value" == "yourdomain.com" || "$value" == "api.yourdomain.com" ]]
}

is_placeholder_email() {
  local value="$1"
  [[ -z "$value" || "$value" == "admin@yourdomain.com" ]]
}

detect_proxy_mode() {
  if [[ "$DEPLOY_PROXY_MODE" != "auto" ]]; then
    printf '%s' "$DEPLOY_PROXY_MODE"
    return
  fi

  local api_domain frontend_domain acme_email
  api_domain="$(env_value "API_PUBLIC_DOMAIN")"
  frontend_domain="$(env_value "FRONTEND_PUBLIC_DOMAIN")"
  acme_email="$(env_value "TRAEFIK_ACME_EMAIL")"

  if ! is_placeholder_domain "$api_domain" && ! is_placeholder_domain "$frontend_domain" && ! is_placeholder_email "$acme_email"; then
    printf 'traefik'
  else
    printf 'nginx'
  fi
}

# Fills COMPOSE_ARGS / COMPOSE_ENV. Never switches to the development compose
# file unless the operator asked for it by name.
select_compose() {
  local mode="$1"
  local files=(docker-compose.prod.yml)
  COMPOSE_ENV=()

  if [[ "$mode" == "nginx" ]]; then
    if is_true "$ALLOW_DEV_COMPOSE"; then
      log "WARNING: ALLOW_DEV_COMPOSE=1 - running the DEVELOPMENT compose file (ports on all interfaces)"
      files=(docker-compose.yml)
    else
      [[ "$(env_value "ENVIRONMENT")" == "production" ]] || fail \
        "nginx mode runs docker-compose.prod.yml, which requires ENVIRONMENT=production in .env (secure cookies, so serve it over TLS). Set it, or set ALLOW_DEV_COMPOSE=1 to run the development stack on purpose."
      # deploy/nginx/bug-hunter.conf proxies to these loopback ports.
      COMPOSE_ENV=(API_BIND_ADDRESS=127.0.0.1 API_PROD_HOST_PORT=8000 FRONTEND_BIND_ADDRESS=127.0.0.1 FRONTEND_HOST_PORT=3000)
    fi
  fi

  if is_true "${SIORF_ENABLE_DOCKER_SOCKET:-$(env_value "SIORF_ENABLE_DOCKER_SOCKET")}"; then
    log "WARNING: mounting the host Docker socket into the API (root-equivalent access)"
    files+=(docker-compose.sandbox.yml)
  fi

  COMPOSE_ARGS=()
  local file
  for file in "${files[@]}"; do
    [[ -f "$STAGING_DIR/$file" ]] || fail "$file is missing from the release archive; nothing was changed"
    COMPOSE_ARGS+=(-f "$file")
  done
}

compose() {
  sudo env "${COMPOSE_ENV[@]}" docker compose "${COMPOSE_ARGS[@]}" "$@"
}

backup_database() {
  local container="siorf-postgres"
  local running=""

  if sudo docker container inspect "$container" >/dev/null 2>&1; then
    running="$(sudo docker container inspect -f '{{.State.Running}}' "$container")"
  elif ! sudo docker volume inspect "${PROJECT_NAME}_postgres_data_v15" >/dev/null 2>&1; then
    log "No existing database found; skipping pre-deploy backup (first install)"
    return 0
  fi

  if [[ "$running" != "true" ]]; then
    is_true "$SKIP_DB_BACKUP" || fail "A database exists but $container is not running, so it cannot be backed up. Start it, or set SKIP_DB_BACKUP=1."
    log "WARNING: SKIP_DB_BACKUP=1 - continuing without a database backup"
    return 0
  fi

  sudo mkdir -p "$BACKUP_DIR"
  sudo chown "$(id -u)":"$(id -g)" "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  local target
  target="$BACKUP_DIR/predeploy-$(date -u +%Y%m%dT%H%M%SZ).dump"
  log "Backing up database to $target"
  if (umask 077; sudo docker exec "$container" sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' >"$target") \
    && [[ -s "$target" ]] \
    && sudo docker exec -i "$container" pg_restore --list <"$target" >/dev/null; then
    BACKUP_FILE="$target"
    return 0
  fi
  rm -f "$target"
  is_true "$SKIP_DB_BACKUP" || fail "Database backup failed; nothing was changed. Fix it, or set SKIP_DB_BACKUP=1."
  log "WARNING: database backup failed and SKIP_DB_BACKUP=1 - continuing"
}

keep_previous_images() {
  local service image
  for service in api frontend; do
    if image="$(sudo docker container inspect -f '{{.Image}}' "siorf-$service" 2>/dev/null)" && [[ -n "$image" ]]; then
      sudo docker tag "$image" "siorf-previous/$service:latest"
    fi
  done
}

stage_release() {
  sudo rm -rf "$STAGING_DIR"
  sudo mkdir -p "$STAGING_DIR"
  sudo chown "$(id -u)":"$(id -g)" "$STAGING_DIR"
  unzip -q "$ARCHIVE_PATH" -d "$STAGING_DIR"

  if [[ -f "$APP_DIR/.env" ]]; then
    cp -p "$APP_DIR/.env" "$STAGING_DIR/.env"
  fi
  [[ -f "$STAGING_DIR/.env" ]] || fail "Missing $APP_DIR/.env. Create it before running deployment."
  ENV_FILE="$STAGING_DIR/.env"
}

swap_release() {
  local path
  if [[ -d "$APP_DIR" ]]; then
    # Data is always moved forward, so finding any here means an earlier run was
    # interrupted or a rollback was left half done. Never delete it.
    for path in "${PERSISTENT_PATHS[@]}"; do
      [[ ! -e "$PREVIOUS_DIR/$path" ]] || fail "$PREVIOUS_DIR/$path still holds data. Move it out before deploying."
    done
    sudo rm -rf "$PREVIOUS_DIR"
    sudo mv "$APP_DIR" "$PREVIOUS_DIR"
    SWAPPED=1
  fi
  sudo mv "$STAGING_DIR" "$APP_DIR"
  for path in "${PERSISTENT_PATHS[@]}"; do
    if [[ -e "$PREVIOUS_DIR/$path" ]]; then
      sudo rm -rf "${APP_DIR:?}/$path"
      sudo mv "$PREVIOUS_DIR/$path" "$APP_DIR/$path"
    fi
  done
}

print_rollback() {
  cat <<EOF
[deploy] Rollback to the previous release:
  sudo mv $APP_DIR $APP_DIR.failed && sudo mv $PREVIOUS_DIR $APP_DIR
  for p in ${PERSISTENT_PATHS[*]}; do [ -e $APP_DIR.failed/\$p ] && sudo mv $APP_DIR.failed/\$p $APP_DIR/; done
  sudo docker tag siorf-previous/api:latest ${PROJECT_NAME}-api:latest
  sudo docker tag siorf-previous/frontend:latest ${PROJECT_NAME}-frontend:latest
  cd $APP_DIR && sudo env ${COMPOSE_ENV[*]} docker compose ${COMPOSE_ARGS[*]} up -d --no-build
EOF
  if [[ -n "$BACKUP_FILE" ]]; then
    cat <<EOF
[deploy] Only if the failed release changed the schema, restore the dump (stop the api first):
  sudo docker stop siorf-api
  sudo docker exec siorf-postgres sh -c 'dropdb --force -U "\$POSTGRES_USER" "\$POSTGRES_DB" && createdb -U "\$POSTGRES_USER" "\$POSTGRES_DB"'
  sudo docker exec -i siorf-postgres sh -c 'pg_restore -U "\$POSTGRES_USER" -d "\$POSTGRES_DB" --exit-on-error' < $BACKUP_FILE
EOF
  fi
}

on_exit() {
  local status=$?
  if [[ $status -ne 0 && $SWAPPED -eq 1 ]]; then
    printf '[deploy] FAILED after the new release was put in place.\n' >&2
    print_rollback >&2
  fi
}
trap on_exit EXIT

configure_nginx() {
  log "Configuring nginx reverse proxy"
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nginx >/dev/null
  sudo systemctl enable --now nginx >/dev/null
  sudo cp "$APP_DIR/deploy/nginx/bug-hunter.conf" /etc/nginx/sites-available/bug-hunter
  sudo rm -f /etc/nginx/sites-enabled/default
  sudo ln -sf /etc/nginx/sites-available/bug-hunter /etc/nginx/sites-enabled/bug-hunter
  sudo nginx -t
  sudo systemctl restart nginx
}

disable_nginx_if_running() {
  if systemctl list-unit-files nginx.service >/dev/null 2>&1; then
    log "Stopping nginx so Traefik can bind ports 80/443"
    sudo systemctl stop nginx || true
    sudo systemctl disable nginx || true
  fi
}

# Without --remove-orphans: optional services from other compose files (for
# example Ollama) must survive a deploy.
run_compose() {
  compose up -d --build "$@"
  compose ps
}

bootstrap_application_data() {
  log "Bootstrapping database schema and seed data"
  compose exec -T api python scripts/bootstrap_db.py
}

install_binary_toolkit() {
  case "${INSTALL_BINARY_TOOLKIT,,}" in
    1|true|yes|full)
      log "Installing binary analysis toolkit"
      sudo bash "$APP_DIR/scripts/install_binary_toolkit.sh" || fail "Binary analysis toolkit installation failed"
      ;;
    *)
      log "Skipping optional binary analysis toolkit install (set INSTALL_BINARY_TOOLKIT=1 to enable)"
      ;;
  esac
}

[[ -f "$ARCHIVE_PATH" ]] || fail "Archive not found: $ARCHIVE_PATH"
[[ "$APP_DIR" == /*/* ]] || fail "App directory must be an absolute path at least two levels deep: '$APP_DIR'"
if [[ ! -d "$APP_DIR" && -d "$PREVIOUS_DIR" ]]; then
  fail "$APP_DIR is missing but $PREVIOUS_DIR exists (interrupted deploy?). Restore it before deploying."
fi

sudo apt-get update >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y unzip >/dev/null
sudo systemctl enable --now docker >/dev/null

# Everything up to swap_release leaves the running deployment untouched.
stage_release
DEPLOY_PROXY_MODE="$(detect_proxy_mode)"
case "$DEPLOY_PROXY_MODE" in
  nginx|traefik) ;;
  *) fail "Unsupported deploy mode '$DEPLOY_PROXY_MODE'. Use nginx, traefik, or auto." ;;
esac
select_compose "$DEPLOY_PROXY_MODE"
(cd "$STAGING_DIR" && compose config --quiet) || fail "Compose configuration is invalid; nothing was changed"
backup_database
keep_previous_images
swap_release

cd "$APP_DIR"
install_binary_toolkit

if [[ "$DEPLOY_PROXY_MODE" == "nginx" ]]; then
  # A Traefik left over from an earlier deploy would still hold port 80.
  sudo docker rm -f siorf-traefik siorf-docker-socket-proxy >/dev/null 2>&1 || true
  configure_nginx
  log "Starting application stack in nginx mode"
  run_compose postgres redis api frontend codeql-runner
else
  disable_nginx_if_running
  log "Starting application stack in Traefik/TLS mode"
  run_compose traefik postgres redis api frontend codeql-runner
fi
bootstrap_application_data

if [[ $SWAPPED -eq 1 ]]; then
  print_rollback
fi
log "Deployment completed using '$DEPLOY_PROXY_MODE' mode"
