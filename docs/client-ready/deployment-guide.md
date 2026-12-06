# Deployment Guide

This guide is for private deployments in a customer-controlled environment.

## Supported Deployment Model

Recommended:

- Docker Compose on a dedicated Linux VM.
- PostgreSQL for production.
- Redis for rate limiting and background state.
- Traefik or customer reverse proxy for TLS.
- Persistent volumes for database, Redis, and uploaded files.

Not recommended for client production:

- SQLite with multiple workers.
- Development server.
- Public internet deployment without authorization and rate controls.

## Minimum VM

Pilot:

- 4 vCPU
- 16 GB RAM
- 100 GB disk
- Ubuntu 22.04/24.04 or equivalent

Larger teams:

- 8+ vCPU
- 32+ GB RAM
- 250+ GB disk
- Dedicated storage/backup policy

## Prerequisites

- Docker Engine
- Docker Compose plugin
- DNS records for frontend and API
- TLS email for Let's Encrypt if using Traefik
- Outbound access for vulnerability intelligence feeds if enabled
- Approved target scope

## Environment Setup

1. Copy `.env.example` to `.env`.
2. Replace all placeholder values.
3. Generate secrets:

```bash
openssl rand -hex 32
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Required production values:

- `JWT_SECRET_KEY`
- `CREDENTIAL_ENCRYPTION_KEY`
- `POSTGRES_PASSWORD`
- `REDIS_PASSWORD`
- `CORS_ORIGINS`
- `NEXT_PUBLIC_API_URL`
- `NEXT_PUBLIC_WS_URL`
- `API_PUBLIC_DOMAIN`
- `FRONTEND_PUBLIC_DOMAIN`
- `TRAEFIK_ACME_EMAIL`

## Start Production Stack

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml exec -T api python scripts/bootstrap_db.py
```

## Bootstrap Admin

Set these only for first bootstrap:

```bash
SIORF_BOOTSTRAP_ADMIN_USERNAME=admin@example.com
SIORF_BOOTSTRAP_ADMIN_PASSWORD=<strong-one-time-password>
```

After login, rotate the password and remove bootstrap secrets from `.env`.

## Verify

Check:

```bash
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs --tail=100 api
docker compose -f docker-compose.prod.yml logs --tail=100 frontend
```

Browser checks:

- `https://<frontend-domain>/login`
- `https://<api-domain>/api/v1/health`
- `https://<api-domain>/api/v1/ready`

## First Client Setup

1. Create admin/operator users.
2. Create workspace.
3. Add authorized target.
4. Configure integrations if needed.
5. Run one conservative scan.
6. Export first report.

## Upgrade

1. Back up database and uploaded files.
2. Pull or unpack release.
3. Review `.env.example` diff.
4. Build and start:

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml exec -T api python scripts/bootstrap_db.py
```

5. Run smoke test from [pre-sale-checklist.md](pre-sale-checklist.md).

## Out-of-Band (OOB) Callback Listeners

Blind SSRF/XXE confirmation needs the scan target to reach this host on the
OOB ports. Enable only when you can meet the network prerequisites.

### DNS NS delegation

1. Choose a dedicated suffix (for example `oob.example.com`) and set
   `SIORF_OOB_DNS_SUFFIX` to that value.
2. Create an NS (or glue) record so queries for `*.oob.example.com` resolve
   to the SIORF host that runs the API container.
3. Open UDP `SIORF_OOB_DNS_PORT` (default `15353`) to that host from the
   networks where scan targets live.

### Firewall / port publishing

When `SIORF_OOB_LIVE_LISTENERS_ENABLED=true`, `docker-compose.prod.yml`
publishes these ports on the `api` service (override via env if needed):

| Port | Protocol | Purpose |
|------|----------|---------|
| 8888 | TCP | HTTP canaries (`SIORF_OOB_HTTP_PORT`) |
| 15353 | UDP | DNS canaries (`SIORF_OOB_DNS_PORT`) |
| 2525 | TCP | SMTP canaries (`SIORF_OOB_SMTP_PORT`) |
| 3890 | TCP | LDAP/JNDI canaries (`SIORF_OOB_LDAP_PORT`) |

Allow inbound traffic from authorized scan targets only. Without reachability,
canaries are minted but never observed.

### Key environment variables

```bash
SIORF_OOB_LIVE_LISTENERS_ENABLED=true
SIORF_OOB_HTTP_HOST=0.0.0.0
SIORF_OOB_HTTP_PORT=8888
SIORF_OOB_DNS_HOST=0.0.0.0
SIORF_OOB_DNS_PORT=15353
SIORF_OOB_DNS_SUFFIX=oob.example.com
SIORF_OOB_DNS_ANSWER_IP=<public-or-reachable-ip>
SIORF_OOB_SMTP_HOST=0.0.0.0
SIORF_OOB_SMTP_PORT=2525
SIORF_OOB_LDAP_HOST=0.0.0.0
SIORF_OOB_LDAP_PORT=3890
SIORF_OOB_STORAGE_PATH=storage/oob_collaborator.jsonl
# Optional public Interactsh server (no self-hosted ports required):
SIORF_INTERACTSH_SERVER_URL=
```

Verify listener state via `GET /api/v1/attack-intelligence/oob/status` (also
shown on the dashboard Status page).

