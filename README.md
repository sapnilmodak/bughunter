# ANAVESHAK (SIORF)

ANAVESHAK is a full-stack, authorization-gated security testing and
vulnerability scanning platform. The backend (internally named **SIORF**)
provides SAST, DAST, SCA, container/IaC, secrets, mobile (APK/IPA), CSPM,
attack-surface management, exploit intelligence, and gated PoC-execution
modules behind a FastAPI service. The frontend is a Next.js dashboard for
running scans, triaging findings, and reviewing reports.

This README covers everything needed to get the project running locally,
end to end: prerequisites, environment configuration, the Docker Compose
path (recommended), and the manual/native run path for development.

---

## 1. Project Structure

```
.
├── siorf/              # Python backend (FastAPI app, scanner modules, engines)
├── frontend/           # Next.js 14+ dashboard (TypeScript, Tailwind, Three.js)
├── mobile/             # Flutter mobile client
├── alembic/            # Database migrations
├── scripts/            # Bootstrap, deploy, and maintenance scripts
├── tests/              # Backend test suite
├── docs/               # Documentation
├── docker-compose.yml          # Local/dev stack
├── docker-compose.prod.yml     # Production stack (Traefik, TLS)
├── docker-compose.sandbox.yml  # Opt-in overlay: Docker socket for sandboxes
├── docker-compose.local.yml    # Overlay: loopback ports 8000/3000 on the prod stack
├── Dockerfile           # Backend API image
├── entrypoint.sh        # Backend container startup (migrations, bootstrap, uvicorn)
├── requirements.txt      # Python production dependencies
├── requirements-dev.txt  # Adds the test tools
└── .env.example          # All configurable environment variables
```

---

## 2. Prerequisites

Choose **one** of the two run paths below and install accordingly.

### Option A — Docker (recommended)

- [Docker](https://docs.docker.com/get-docker/) 24+
- [Docker Compose](https://docs.docker.com/compose/) v2 (bundled with modern Docker Desktop)

### Option B — Manual / native run

- Python 3.11
- Node.js 20.9+ and npm
- PostgreSQL 15 (or SQLite for a single-worker local dev setup)
- Redis 7 (optional locally — the app falls back to in-memory state if Redis is unreachable)

---

## 3. Environment Configuration

All configuration is done through environment variables, documented in
[`.env.example`](.env.example).

1. Copy the example file:

   ```bash
   cp .env.example .env
   ```

2. At minimum, set these before running anything beyond a throwaway local
   test:

   | Variable | Purpose |
   |---|---|
   | `JWT_SECRET_KEY` | Signs auth tokens. Generate with `openssl rand -hex 32`. **Required in production** — the app refuses to start without it when `ENVIRONMENT=production`. |
   | `CREDENTIAL_ENCRYPTION_KEY` | Encrypts stored scan-target credentials at rest. Must be a Fernet key — generate with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. |
   | `DATABASE_URL` | PostgreSQL connection string (`postgresql://user:password@host:5432/db`), or use `DATABASE_TYPE=sqlite` for local dev. |
   | `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | Used by Docker Compose to provision the Postgres container. |
   | `REDIS_PASSWORD` | Used by Docker Compose to provision Redis. |
   | `CORS_ORIGINS` | Comma-separated list of allowed frontend origins in production. |

3. Everything else in `.env.example` has a safe default and is optional
   (exploit-DB sync, PoC execution, feed intel sync, local LLM, SMTP, etc.
   are all **off by default** and must be explicitly opted into).

> `.env` is git-ignored (see [`.gitignore`](.gitignore)) — never commit it.
> Only `.env.example` (with placeholder values) is tracked.

---

## 4. Running with Docker Compose (recommended)

This brings up PostgreSQL, Redis, the API, and the frontend together.

```bash
# 1. From the repo root, make sure .env is filled in (see section 3)
cp .env.example .env
# edit .env with real values for JWT_SECRET_KEY, CREDENTIAL_ENCRYPTION_KEY,
# POSTGRES_PASSWORD, REDIS_PASSWORD, etc.

# 2. Build and start the full stack
docker compose up -d --build

# 3. Watch logs (optional)
docker compose logs -f api frontend
```

On first start, the API container automatically:

1. Waits for PostgreSQL to become healthy.
2. Runs Alembic database migrations (`alembic upgrade head`).
3. Bootstraps seed data and an admin user (`scripts/bootstrap_db.py`).
4. Bootstraps security-intelligence tables and optional feeds
   (`scripts/bootstrap_security_intel.py`).
5. Starts the API with uvicorn.

Once it's up:

- **Frontend:** http://localhost:3000
- **API:** http://localhost:8000
- **API liveness:** http://localhost:8000/api/v1/health (static reply)
- **API readiness:** http://localhost:8000/api/v1/ready (checks the database;
  used by the container healthcheck)

The API port follows `API_HOST_PORT` in `.env` (default `8000`).

To stop the stack:

```bash
docker compose down
```

To stop and also remove data volumes (Postgres/Redis data, uploaded
storage — **destructive**):

```bash
docker compose down -v
```

### Optional: local LLM profile

An optional air-gapped local LLM (Ollama) can be enabled for AI-assisted
detection instead of any external API:

```bash
docker compose --profile llm up -d ollama
docker compose --profile llm exec ollama ollama pull qwen2.5-coder:7b
```

`SIORF_LOCAL_LLM_ENABLED=true` (the default in `.env.example`) points the
API at this Ollama instance.

---

## 5. Running Manually (native, without Docker)

Useful for backend development with fast reload.

### 5.1 Backend (SIORF API)

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# 2. Install dependencies (requirements-dev.txt = production set + test tools)
pip install -r requirements-dev.txt

# 3. Configure environment. Native runs do NOT read .env: export the variables
#    in your shell. For local dev without Postgres:
export DATABASE_TYPE=sqlite          # PowerShell: $env:DATABASE_TYPE="sqlite"

# 4. Run database migrations (see "Database migrations" below)
alembic upgrade head

# 5. Bootstrap seed data / admin user
python scripts/bootstrap_db.py
python scripts/bootstrap_security_intel.py

# 6. Start the API server
python start_server.py
# or, with auto-reload during development:
python start_server_reload.py
```

The API will be available at **http://localhost:8000** (falls back to
`8001` automatically if `8000` is already in use).

To stop a server started this way, use:

```bash
python stop_server.py
```

#### Database migrations

Alembic picks its database from the environment only (`alembic/env.py`):

| Environment | Database migrated |
|---|---|
| `DATABASE_TYPE=postgresql` and `DATABASE_URL=postgresql://...` | that PostgreSQL |
| `DATABASE_TYPE` unset or `sqlite` | SQLite file `DATABASE_PATH` (default `siorf.db`) |

Setting `DATABASE_URL` alone is **not** enough: without
`DATABASE_TYPE=postgresql`, `alembic upgrade head` silently migrates a local
SQLite file instead. In containers, `entrypoint.sh` runs the migrations on
every start and refuses to start the API if they fail
(`docker-compose.prod.yml` sets `DATABASE_TYPE` itself; the development
compose file takes it from `.env`).

### 5.2 Frontend

```bash
cd frontend

# 1. Install dependencies
npm install

# 2. Configure environment — create frontend/.env.local with:
#   NEXT_PUBLIC_API_URL=http://localhost:8000
#   NEXT_PUBLIC_WS_URL=ws://localhost:8000

# 3. Run the dev server
npm run dev
```

Open **http://localhost:3000** in your browser.

For a production build:

```bash
npm run build
npm start
```

See [`frontend/README.md`](frontend/README.md) for frontend-specific
details (tech stack, project structure).

---

## 6. Running Tests

```bash
# Backend tests (needs requirements-dev.txt)
pytest

# Frontend lint, unit tests, and e2e (Playwright)
cd frontend
npm run lint
npm run test
npm run test:e2e
```

The production image does not contain pytest. To build an image that can run
the tests, use `docker build --build-arg INSTALL_DEV_DEPS=true .`.

---

## 7. Production Deployment

`docker-compose.prod.yml` is the production stack: Traefik with Let's Encrypt
TLS in front of the API and frontend, PostgreSQL, and Redis.

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

- The API (`8010`) and frontend (`3000`) are published on `127.0.0.1` only.
  Change with `API_BIND_ADDRESS` / `FRONTEND_BIND_ADDRESS`,
  `API_PROD_HOST_PORT` / `FRONTEND_HOST_PORT`. The OOB listener ports
  (`8888`, `15353/udp`, `2525`, `3890`) are published on all interfaces;
  firewall them if you do not use them.
- Traefik reaches Docker through a read-only socket proxy.
- The API has **no** Docker socket by default, so the binary sandbox and the
  execution engine report "unavailable". To enable them add
  `-f docker-compose.sandbox.yml`; this grants the API root-equivalent control
  of the host (see [`docker/binary-sandbox/README.md`](docker/binary-sandbox/README.md)).

**nginx instead of Traefik:** there is no nginx service in any compose file.
`scripts/deploy_remote.sh ... nginx` installs nginx on the host with
[`deploy/nginx/bug-hunter.conf`](deploy/nginx/bug-hunter.conf) and runs the
same production stack on loopback ports `8000`/`3000`. That config listens on
plain HTTP; production sets `Secure` cookies, so add a TLS certificate to nginx
before using it.

**`scripts/deploy_remote.sh`** unpacks the release beside the live directory,
validates it, writes a `pg_dump` to `<app_dir>.backups/`, then swaps
directories. `.env`, `logs/`, `storage/`, `backups/` and `red_team/` carry over,
the old release stays in `<app_dir>.previous`, and rollback commands are
printed. It only uses the development compose file when `ALLOW_DEV_COMPOSE=1`
is set (nginx mode). Set `SIORF_ENABLE_DOCKER_SOCKET=1` to add the sandbox
overlay.

See the runbook at
[`docs/enterprise-deployment-runbook.md`](docs/enterprise-deployment-runbook.md),
and review every setting under
`.env.example`'s **NOTES** section before going live —
in particular:

- `ENVIRONMENT=production`
- A strong, unique `JWT_SECRET_KEY` and `CREDENTIAL_ENCRYPTION_KEY`
- `SIORF_ENABLE_DEV_USER=false`
- `CORS_ORIGINS` restricted to real frontend domain(s)
- Strong `POSTGRES_PASSWORD` / `REDIS_PASSWORD`

---

## 8. Notes on Safety-Gated Features

Several capabilities that touch live targets or execute exploit code are
**disabled by default** and require explicit, layered opt-in
(environment flag **and** RBAC permission **and**, where applicable, an
entry in the `authorized_targets` allow-list):

- `POC_EXECUTION_ENABLED` — manual, human-confirmed PoC execution against
  an authorized target only. Scripts run in the isolated `poc-runner`
  service (`--profile poc`) or an operator-provided sandbox wrapper; CodeQL
  builds run in `codeql-runner`. See [docs/sandbox-runners.md](docs/sandbox-runners.md).
- `NETWORK_SCAN_EXECUTION_ENABLED` — CIDR/IP-range host discovery + TCP/UDP
  port/service scanning against an authorized IP/CIDR range only. Off by
  default (unlike single-domain Recon, which is on by default).
- `ROUTER_CREDENTIAL_AUDIT_ENABLED` — default-credential check against a
  network device's management UI (scanner-modules `network-device-posture`
  handler), against an authorized IP/CIDR target only. Off by default; the
  handler's read-only SNMP default-community check is unaffected.
- `SSH_CREDENTIAL_AUDIT_ENABLED` — default-credential SSH login check
  (scanner-modules `credentialed-infrastructure` handler), authorized
  IP/CIDR target only, and only when real credentials weren't supplied.
- `CREDENTIALED_SSH_COLLECTION_ENABLED` — live SSH evidence collection with
  caller-supplied credentials (same handler) — runs a fixed, hardcoded set
  of read-only inventory commands only, never an arbitrary command. Off by
  default; the module stays evidence-import-only without it.
- `AUTO_REMEDIATION_PR_ENABLED` — GenAI auto-remediation pull-request
  creation (`POST /api/v1/remediation/generate-pr`) — opens a real branch/PR
  against a GitHub repository the caller supplies a token for. Off by
  default. The LLM fix-generation step is separately gated by
  `SIORF_AUTO_REMEDIATION_ENABLED`.
- `EXPLOITDB_SYNC_ENABLED` — Exploit-DB mirror sync (metadata/scripts
  only; never executes anything on sync).
- `SIORF_RULEPACK_SYNC_ENABLED`, `SIORF_FEED_INTEL_SYNC_ENABLED` —
  optional external rule/intel feed updates.

Leave these off for a fully air-gapped or purely static-analysis
deployment.

---

## License

Proprietary — ANAVESHAK Platform.
