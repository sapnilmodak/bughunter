# PHASE 5 READINESS (audit 2026-11-23)

> This is the **pre-implementation audit snapshot**: the MISSING rows below describe the repository before Phase 5 work started. The state after implementation, with verification results, is in `PHASE_5_GAP_MATRIX.md` and `PHASE_5_COMPLETION_REPORT.md`.

Method: read the source; the 4A/4B/4C/4E behaviour below was verified by test runs earlier (suites listed). Statements marked (code-read) were not run.
Classes: VERIFIED_READY / PARTIAL / MISSING / BROKEN / BLOCKED.

| Dependency / requirement | Status | Basis |
|---|---|---|
| 4A governance: campaigns, scope, ROE, approvals, `require_operational`, `authorize_execution` | VERIFIED_READY | 4A suite |
| 4B enrollment: one-time token (hash only), campaign/controller/endpoint/asset-scope checks, CSR -> CA certificate (cert never outlives campaign by > 1 day), renewal | VERIFIED_READY | `tests/redteam_ops`, `siorf/redteam_ops/agents.py` |
| 4B identity: per-agent ECDSA certificate (`cg_agent_certs`), identity bound to asset (`ro_agents.asset_id`), serial recorded, rotation (`rotate_agent_certificate`), sessions bound to cert serial | VERIFIED_READY | same |
| 4B heartbeat: signed with the agent's certificate key, timestamp skew, replay/reorder rejection, 1/`HB_MIN_INTERVAL` rate limit, governance re-checked every beat, session lifecycle, health history (`ro_agent_health`) | VERIFIED_READY | same |
| 4B revocation: agent / certificate / session / endpoint / controller / enrollment, requested vs enforced states, reconcile | VERIFIED_READY | `siorf/redteam_ops/revocation.py`, tests |
| 4B fleet read APIs (`/api/v1/redteam/agents|enrollment|revocations`) and UI (`/redteam-ops`, `/agents`) | VERIFIED_READY (mocked-API browser test for `/redteam-ops`) | |
| mTLS **at the transport**: the agent gateway authenticates by one-time token and by a signature with the certificate key at application level; **no TLS terminator verifies client certificates** | MISSING (4B notes: "remote controller / mTLS terminator not probed") | code-read |
| **Agent software** (any runtime that enrolls, heartbeats, collects inventory, runs diagnostics) | **MISSING**: no agent code exists in the repository (no Go/Rust/.NET/Python agent package) | repo scan |
| Agent SDK, Linux / Windows / container runtimes, installers, packaging, SBOM | MISSING | |
| Signed policy / configuration distribution, local policy engine | MISSING | |
| Diagnostic capability registry (signed), task delivery to agents, result channel | MISSING by design: the 4A gateway intentionally has **no endpoint that returns work to an agent**; Phase 5 must add a narrow, signed, pull-based task channel | `routers/campaigns.py` gateway docstring |
| Agent update management (signed releases, staged rollout, rollback) | MISSING | |
| Software inventory / host telemetry beyond `resource_summary` | MISSING (`ro_agents.last_report` is free-form, validated flat) | |
| 4C signed-manifest primitives (Ed25519, canonical JSON, trusted publishers, digest pinning) | VERIFIED_READY, reusable | `siorf/validation/manifest.py`, 4C tests |
| 4E evidence pipeline (store, signed manifest at ingestion for every path, custody, anchoring) | VERIFIED_READY; Object-Lock needs operator configuration | 4E suite (real rustfs + PG) |
| **4D execution framework** (task queue, runner registry, scheduler) | **MISSING**: Phase 4D was never implemented, only audited | `docs/phase4d` |
| **4F unified UI** | **MISSING**: no 4F prompt or work exists; the frontend has per-phase pages (`/validation`, `/evidence-intel`, `/redteam-ops`) | |
| Existing telemetry infrastructure | PARTIAL: Prometheus counters in 4A/4B/4C/4E services; no time-series store for agent telemetry | |
| Existing deployment pipeline | PARTIAL: Dockerfiles / compose for the platform; no agent release pipeline | |
| Windows build/test capability | **BLOCKED** in this environment: the Windows host cannot run Python or compilers (Application Control), Docker provides Linux containers only; a Windows agent can be written but not built, signed or tested here | environment |
| Linux build/test capability | VERIFIED_READY: Docker (`bughuinter-api`, Debian/Python images) lets a Linux agent be installed and run as a non-root user and talked to over a real network | |

## Consequences for scope
* Phase 5 builds on 4A/4B/4C/4E; it must not duplicate 4B agent identity/session tables (the specification says so too).
* The task channel is a deliberate change to a documented 4A invariant ("no endpoint returns work to an agent"). It is acceptable only if: tasks come exclusively from the signed capability registry, are signed by the control plane, are re-validated by the agent against its own signed local policy, and every step is audited.
* Execution authorization uses 4A governance directly because 4D does not exist; this must be stated in the completion report.
