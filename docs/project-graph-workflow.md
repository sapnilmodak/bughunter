# ANAVESHAK Project Graph Workflow

This document maps the project from A to Z: runtime architecture, scan lifecycle, frontend pages, backend routers, services, engines, storage, deployment, and tests.

## 1. Full System Graph

```mermaid
flowchart LR
    User["User / Admin / Auditor"] --> Web["Next.js Frontend"]
    User --> Mobile[Flutter Mobile App]
    Web --> API[FastAPI API]
    Mobile --> API
    Web -. realtime .-> WS[FastAPI WebSocket]
    API --> Auth[Auth, RBAC, Rate Limit, Audit]
    API --> Routers[API Routers]
    Routers --> Services[Service Layer]
    Services --> Orchestrator[Scan Orchestrator]
    Orchestrator --> Queue[Job Queue]
    Orchestrator --> Scheduler[Scheduler + Admission Control]
    Orchestrator --> Workers[Worker Pool]
    Orchestrator --> Engines[Discovery, Attack, Detection, Scanner, Exploitation, Reporting Engines]
    Engines --> HTTP["Target HTTP / Browser / Protocol Checks"]
    Engines --> Storage[(SQLite or PostgreSQL)]
    Services --> Storage
    API --> Storage
    API --> Redis[(Redis)]
    API --> Files[Upload Storage]
    API --> Ollama[Optional Local LLM]
    API --> Audit[Audit Log + Events]
    Orchestrator --> WS
    WS --> Web
```

## 2. Deployment Graph

```mermaid
flowchart TB
    Compose[docker-compose.yml] --> Postgres[postgres:15]
    Compose --> Redis[redis:7]
    Compose --> API[siorf-api :8000]
    Compose --> Frontend[siorf-frontend :3000]
    Compose -. llm profile .-> Ollama[ollama :11434]
    API --> Postgres
    API --> Redis
    API --> StorageVolume["api_storage:/app/storage"]
    API --> Logs["./logs:/app/logs"]
    API --> RedTeam["./red_team read-only"]
    Frontend --> API
    Frontend --> Browser[Browser]
```

Main environment flow:

1. `.env` provides database, Redis, API, frontend, CORS, auth, and scanner settings.
2. `docker-compose.yml` starts `postgres`, `redis`, `api`, and `frontend`.
3. Optional `llm` profile starts `ollama` for local LLM review.
4. API health is checked at `/api/v1/health`.
5. Frontend talks to `NEXT_PUBLIC_API_URL` and `NEXT_PUBLIC_WS_URL`.

## 3. Backend Startup Workflow

```mermaid
sequenceDiagram
    participant Uvicorn
    participant App as FastAPI create_app()
    participant Life as lifespan()
    participant Orch as Orchestrator
    participant Scan as ScanService
    participant Tools as Intruder/Repeater/Proxy
    participant Plugins as PluginManager
    participant DB as Storage

    Uvicorn->>App: import siorf.api.server:app
    App->>App: validate production config
    App->>App: register middleware
    App->>App: include all routers
    Uvicorn->>Life: startup
    Life->>Orch: initialize scheduler, queue, worker pool, storage
    Life->>Scan: create ScanService(orchestrator)
    Life->>App: inject ScanService into scan/findings/report/status routers
    Life->>Tools: initialize tools
    Life->>Plugins: initialize extensions plugin manager
    Life->>DB: ensure dev user if enabled
    Life->>Orch: start worker pool and optional loops
```

Middleware order:

1. Backward compatibility route handling
2. Correlation ID
3. Metrics
4. Timeout
5. Request logging
6. Security headers
7. Rate limiting
8. GZip
9. CORS outer layer

## 4. Main Scan Workflow

```mermaid
flowchart TD
    Start["POST /api/v1/scans"] --> Validate["Validate target, config, scope"]
    Validate --> Authz[Check authorized target allow-list]
    Authz --> Normalize[Normalize scan profile and target context]
    Normalize --> Existing{Active scan for target?}
    Existing -- yes --> Reuse[Return existing active job]
    Existing -- no --> Create[Create ScanJob]
    Create --> Queue[Enqueue + persist job]
    Queue --> StartJob[Start scan]
    StartJob --> Admission[Scheduler + resource admission control]
    Admission --> Execute[Background execution task]
    Execute --> Session[Create scan session]
    Session --> PluginStart[Dispatch plugin scan_start]
    PluginStart --> Login[Phase 0: Authentication optional]
    Login --> Discovery[Phase 1: Discovery]
    Discovery --> Attack[Phase 2: Attack]
    Attack --> Detection[Phase 3: Detection]
    Detection --> ScannerModules[Built-in scanner modules]
    ScannerModules --> Enrich[CVSS, feed intel, ExploitDB, local AI review]
    Enrich --> StoreFindings[Persist findings + plugin finding events]
    StoreFindings --> Exploit[Phase 4: PoC and safe verification]
    Exploit --> POCX[POCX evidence pack + chain planning]
    POCX --> Report[Phase 5: Report generation]
    Report --> Complete[State completed]
    Complete --> PluginComplete[Dispatch plugin scan_complete]
```

## 5. Scan Phase Details

| Phase | Main Code | What Happens | Output |
|---|---|---|---|
| Create | `siorf/api/routers/scans.py`, `siorf/api/services/scan_service.py` | Validates URL/config, checks target allow-list, builds scan profile, stamps owner | `ScanJob` |
| Queue/Start | `siorf/controller/orchestrator.py` | Persists job, records event, schedules execution, checks concurrency/resources | running job |
| Auth | `siorf/discovery/auth_handler.py`, `browser_auth.py`, `login_form_locator.py` | Optional manual/browser/auto login, stores safe role/session metadata | `job.auth_role`, auth progress |
| Discovery | `siorf/discovery/*`, `siorf/recon/*` | Crawls pages, infers APIs, maps endpoints, optional browser crawler/recon/SCA discovery | endpoints, pages, target surface |
| Attack | `siorf/attack_engine/*`, `siorf/yaml_interpreter/*` | Runs XSS, SQLi, CSRF, GraphQL, WebSocket, TLS, YAML/rulepack and guided tests | raw responses and candidate vulnerabilities |
| Detection | `siorf/detection/*` | Builds metrics, compares baselines, filters false positives, validates findings | normalized findings |
| Scanner Modules | `siorf/scanner_modules/*` | Runs high-signal modules: API security, Nuclei-compatible, headers, TLS, GraphQL, WebSocket | additional findings |
| Enrichment | `exploit_intel_service.py`, `feed_intel`, `scan_ai_review_service.py` | Adds CVSS, intel, ExploitDB correlation, airgapped/local AI review | enriched findings |
| Exploitation | `siorf/exploitation/*` | Builds PoCs, optionally verifies replayable findings, optional deep exploitation gate, chain planning | PoCs, POCX pack, exploit chains |
| Reporting | `siorf/reporting/*` | Generates HTML/PDF/JSON/Markdown style report data | report |
| Realtime | `siorf/api/websocket/*` | Broadcasts progress, findings, logs, events | frontend live updates |

## 6. Frontend Route to Backend Graph

```mermaid
flowchart LR
    Pages["frontend/app/(dashboard)"] --> ApiClients["frontend/lib/api"]
    ApiClients --> FastAPI["FastAPI /api/v1"]
    FastAPI --> Routers["siorf/api/routers"]
    Routers --> Services["siorf/api/services"]
    Services --> Engines["siorf engines"]
```

| Frontend Area | Page Route | API Client / Backend Router | Backend Service or Engine |
|---|---|---|---|
| Login | `/login` | `/api/v1/auth` | JWT auth, password service, RBAC |
| Dashboard | `/dashboard` | `/api/v1/dashboard`, `/api/v1/charts` | `ScanService`, analytics aggregations |
| Scans | `/scans`, `/scans/new`, `/scans/[id]` | `/api/v1/scans` | `ScanService`, `Orchestrator` |
| Findings | `/findings`, `/findings/[scanId]/[findingIndex]` | `/api/v1/findings` | `ScanService` finding merge/detail |
| Workbench | `/analysis`, `/analysis/[scanId]` | `/api/v1/workbench` | workbench runs, fuzz/proxy/repeater helpers |
| Scanner Intelligence | `/scanner-intelligence` | `/api/v1/scanner-modules` | `ScannerModulesService`, `ScannerModuleEngine` |
| Benchmarks | `/benchmarks` | `/api/v1/benchmarks` | `BenchmarkService`, phase 4 benchmark scripts |
| ASM | `/asm` | `/api/v1/asm` | `ASMService`, passive sources, recon ingestion |
| Binary Analysis | `/binary-analysis/*` | `/api/v1/binary-analysis` | `BinaryAnalysisService`, binary engine, fuzzer, symbolic/exploit helpers |
| Code Audit | `/code-audit/*` | `/api/v1/code-audit` | `CodeAuditService`, code audit engines/detectors |
| Unified Repo Review | `/repo-review` | `/api/v1/repo-review` | AI review service, repo source/blame/import helpers |
| SAST | `/sast/*` | `/api/v1/sast` | `SASTService`, `SASTEngine`, rules |
| Secrets | `/secrets/*` | `/api/v1/secrets` | `SecretsService`, `SecretsScanEngine` |
| SCA | `/sca/*` | `/api/v1/sca` | `SCAService`, `SCAEngine`, OSV client |
| Container/IaC | `/container/*` | `/api/v1/container` | `ContainerService`, Dockerfile/K8s/image scanners |
| CSPM | `/cspm/*` | `/api/v1/cspm` | `CSPMService`, Terraform/CloudFormation/Helm engine |
| Mobile | `/mobile/*` | `/api/v1/mobile` | `MobileService`, APK/IPA engine |
| Recon | `/recon/new`, `/recon/[id]` | `/api/v1/recon` | `ReconService`, `ReconEngine`, port/endpoint discovery |
| Purple Team | `/purple-team/*` | `/api/v1/purple-team` | `PurpleTeamService`, lab integration, phase executors |
| Exploit-DB | `/exploitdb`, `/exploit-intel` | `/api/v1/exploitdb`, `/api/v1/exploit-intel` | ExploitDB repo, exploit intel service, NVD playbooks |
| Reports | `/reports` | `/api/v1/reports` | `ReportGenerator`, export helpers |
| Tools | `/tools` | `/api/v1/tools` | Intruder, Repeater, Proxy |
| Search | `/search` | `/api/v1/search` | scan/search aggregations |
| Templates | `/templates` | `/api/v1/templates` | scan templates and create-from-template |
| Payloads | `/payloads` | `/api/v1/payloads` | payload templates/generated payloads |
| Rules | `/rules` | `/api/v1/rules`, `/api/v1/rulepacks` | YAML/rulepack manager |
| Activity | `/activity` | `/api/v1/activity` | audit/events/activity stream |
| Realtime | `/realtime` | `/api/v1/realtime`, WebSocket | live events and scan updates |
| Export | `/export` | `/api/v1/export` | export service/routes |
| Workspaces | `/workspaces` | `/api/v1/workspaces` | workspace ownership/authorization |
| Notifications | `/notifications` | `/api/v1/notifications` | notification service |
| Webhooks | `/webhooks` | `/api/v1/webhooks` | webhook delivery/config |
| Integrations | `/integrations` | `/api/v1/integrations` | external integrations |
| Users/API Keys/Sessions | `/users`, `/api-keys`, `/sessions` | `/api/v1/users`, `/api/v1/api-keys`, `/api/v1/sessions` | user, key, session services |
| Files | `/files` | `/api/v1/files` | `FileService`, upload storage |
| Backup/Archive/Retention | `/backup`, `/archive`, `/retention` | matching `/api/v1/*` routers | backup, archive, retention services |
| System/Status/Settings | `/system`, `/status`, `/settings` | matching `/api/v1/*` routers | health, config, platform status |
| Extensions | `/extensions` | `/api/v1/extensions` | plugin manager |

## 7. Backend Router Graph

```mermaid
flowchart TD
    Server["siorf/api/server.py"] --> CoreRouters["Core Routers"]
    Server --> ScannerRouters["Scanner Routers"]
    Server --> OpsRouters["Operations Routers"]
    Server --> PlatformRouters["Platform Routers"]
    Server --> WebSocket["websocket_router"]
    Server --> GraphQL["optional GraphQL"]

    CoreRouters --> Scans[scans]
    CoreRouters --> Findings[findings]
    CoreRouters --> Workbench[workbench]
    CoreRouters --> Reports[reports]
    CoreRouters --> Dashboard["dashboard/charts/search"]

    ScannerRouters --> Recon["recon/asm"]
    ScannerRouters --> WebApp["scanner-modules/scan-diff/continuous-loop"]
    ScannerRouters --> Code["code-audit/repo-review/sast/secrets/sca"]
    ScannerRouters --> Infra["container/cspm/mobile/binary-analysis"]
    ScannerRouters --> Intel["exploitdb/exploit-intel/feed-intel/attack-intelligence"]

    OpsRouters --> Tools["tools/templates/payloads/rules/rulepacks"]
    OpsRouters --> Jobs["schedules/activity/realtime/export/benchmarks"]
    PlatformRouters --> Identity["auth/users/api-keys/sessions/workspaces"]
    PlatformRouters --> Admin["settings/status/system/files/audits/backup/archive/retention"]
    PlatformRouters --> Integrations["integrations/webhooks/notifications/extensions/local-llm"]
```

## 8. Storage and Data Workflow

```mermaid
flowchart LR
    API[API request] --> Service[Service]
    Service --> StorageFactory[database_factory]
    StorageFactory --> SQLite[(siorf.db)]
    StorageFactory --> Postgres[(PostgreSQL)]
    Service --> Uploads["storage/uploads"]
    Orchestrator[Orchestrator] --> Jobs[jobs table]
    Orchestrator --> Findings[findings table]
    Orchestrator --> Events["events/audit tables"]
    Service --> Files[files metadata + blobs]
    Reports["Report Generator"] --> Downloads["PDF/HTML/JSON/Markdown"]
```

Important data objects:

| Object | Meaning | Typical Owner |
|---|---|---|
| `ScanJob` | One web scan lifecycle and state | Orchestrator |
| findings rows | Canonical persisted findings | Storage + ScanService |
| events/audit rows | Timeline, phase, warning, audit activity | Orchestrator/API middleware/services |
| uploaded files | binaries, repos, APK/IPA, manifests | FileService and feature services |
| reports/PoCs | generated outputs from findings | Reporting and exploitation modules |
| workspaces/users/sessions/API keys | tenancy and access control | auth/platform services |

## 9. Module-by-Module Workflow

### Web DAST

```mermaid
flowchart TD
    Target --> Discovery["HTML/Browser crawl + API inference"]
    Discovery --> Endpoints[Endpoint list]
    Endpoints --> AttackEngines[XSS, SQLi, CSRF, GraphQL, WebSocket, TLS, misconfig]
    AttackEngines --> YAML["YAML tests/rulepacks"]
    YAML --> Detection[Baseline diff + validators]
    Detection --> Findings
    Findings --> PoC[PoC builder + verifier]
    PoC --> Report
```

### Recon and ASM

```mermaid
flowchart TD
    Seed["Domain/Target"] --> Passive["Passive sources"]
    Seed --> Recon[Recon engine]
    Recon --> Hosts["Hosts/IPs/ports/endpoints"]
    Passive --> Assets[ASM inventory]
    Hosts --> Assets
    Assets --> Trigger[Optional continuous scan trigger]
    Trigger --> Scans[Main scan workflow]
```

### Code and Supply Chain

```mermaid
flowchart TD
    Upload["Repo/archive/upload"] --> Files["FileService"]
    Files --> CodeAudit["Code Audit / Repo Review"]
    Files --> SAST[SAST]
    Files --> Secrets[Secrets Scan]
    Files --> SCA[SCA manifests]
    CodeAudit --> Findings
    SAST --> Findings
    Secrets --> Findings
    SCA --> Findings
    Findings --> Reports
```

### Infrastructure and Cloud

```mermaid
flowchart TD
    IaC["Dockerfile/K8s/Terraform/CloudFormation/Helm"] --> Container["Container Engine"]
    IaC --> CSPM[CSPM Engine]
    Container --> InfraFindings[Infra findings]
    CSPM --> CloudFindings[Cloud findings]
    InfraFindings --> Reports
    CloudFindings --> Reports
```

### Binary and Mobile

```mermaid
flowchart TD
    Binary[Binary upload] --> BA[BinaryAnalysisService]
    BA --> Static[Static analysis]
    BA --> Dynamic["Dynamic emulator/fuzzer"]
    BA --> Exploitability["ROP/exploitability/symbolic helpers"]
    Static --> BinaryFindings
    Dynamic --> BinaryFindings
    Exploitability --> BinaryFindings

    APKIPA["APK/IPA upload"] --> MobileService["MobileService"]
    MobileService --> MobileEngine["APK/IPA analysis"]
    MobileEngine --> MobileFindings
```

### Purple Team

```mermaid
flowchart TD
    Scenario[Scenario template] --> Run[Purple Team run]
    Run --> PhaseExecutors[Phase executors]
    PhaseExecutors --> Lab[Optional lab integration]
    PhaseExecutors --> Telemetry["Events/evidence"]
    Telemetry --> Report["Run detail/report"]
```

## 10. Realtime Workflow

```mermaid
sequenceDiagram
    participant UI as Frontend
    participant WS as WebSocket Router
    participant CM as Connection Manager
    participant Orch as Orchestrator
    participant DB as Storage

    UI->>WS: connect scan updates/logs
    WS->>CM: register connection
    Orch->>DB: persist progress/event/finding
    Orch->>CM: broadcast update
    CM->>UI: phase/progress/finding/log message
    UI->>UI: update dashboard/detail pages
```

## 11. Test and QA Workflow

```mermaid
flowchart LR
    Unit["tests/*"] --> Pytest["pytest"]
    API["tests/api/*"] --> Pytest
    Modules["tests/scanner_modules, sast, sca, cspm, recon, mobile"] --> Pytest
    YAML["tests/*/*.yaml and siorf/tests_yaml"] --> YAMLRunner["YAML interpreter/test runner"]
    Frontend[frontend npm scripts] --> TypeCheck[npm run type-check]
    Frontend --> Build[npm run build]
    Compose[docker-compose.e2e.yml] --> E2E[E2E stack]
    Bench["scripts/phase4_accuracy_benchmark.py"] --> Accuracy["Accuracy benchmark"]
```

Common verification commands:

```powershell
pytest
pytest tests/api
cd frontend; npm run type-check; npm run build
docker compose up --build
```

## 12. A-to-Z User Journey

1. User logs in through the frontend or mobile app.
2. Frontend stores auth state and sends API requests with credentials.
3. User creates/selects a workspace and configures targets.
4. User creates a scan, upload, repo review, infra scan, mobile scan, or binary analysis.
5. Backend router validates request and delegates to a service.
6. Service checks ownership/RBAC and normalizes input.
7. For main DAST scans, `ScanService` creates a `ScanJob` through `Orchestrator`.
8. Orchestrator persists the job, queues it, schedules it, and starts background execution.
9. Optional auth phase establishes target session context.
10. Discovery maps pages, APIs, endpoints, parameters, and target context.
11. Attack phase runs engines and YAML/rulepack tests against the discovered surface.
12. Detection validates candidate vulnerabilities and reduces false positives.
13. Scanner modules add high-signal security checks.
14. Enrichment adds CVSS, exploit intelligence, feed intelligence, and AI review where enabled.
15. Findings are persisted, broadcast live, and exposed in findings/detail APIs.
16. Exploitation phase generates reproducible PoCs and optional safe verification evidence.
17. Reporting phase produces report content and downloadable packs.
18. Frontend receives WebSocket updates throughout and renders progress, findings, traces, and reports.
19. User exports reports, evidence packs, scan diffs, or operational data.
20. Audit logs, activity, retention, archive, and backup workflows keep platform operations traceable.

## 13. Key Files Index

| Area | Files/Folders |
|---|---|
| API entry | `siorf/api/server.py` |
| Router registry | `siorf/api/routers/__init__.py` |
| Scan service | `siorf/api/services/scan_service.py` |
| Orchestrator | `siorf/controller/orchestrator.py` |
| Scan models | `siorf/controller/models.py` |
| Frontend app pages | `frontend/app` |
| Frontend navigation | `frontend/components/layout/navigation.ts` |
| Frontend API clients | `frontend/lib/api` |
| Mobile app | `mobile/lib` |
| Discovery | `siorf/discovery`, `siorf/recon` |
| Attack engines | `siorf/attack_engine` |
| Detection | `siorf/detection` |
| Scanner modules | `siorf/scanner_modules` |
| YAML interpreter/tests | `siorf/yaml_interpreter`, `tests`, `siorf/tests_yaml` |
| Code audit/SAST/SCA/secrets | `siorf/code_audit`, `siorf/sast`, `siorf/sca`, `siorf/secrets_scan` |
| Container/CSPM/mobile/binary | `siorf/container`, `siorf/cspm`, `siorf/mobile`, `siorf/binary_analysis` |
| Exploitation/reporting | `siorf/exploitation`, `siorf/reporting` |
| Storage | `siorf/storage`, `alembic` |
| Deploy | `Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `deploy` |
| Client docs/playbooks | `docs/client-ready`, `docs/playbooks` |
