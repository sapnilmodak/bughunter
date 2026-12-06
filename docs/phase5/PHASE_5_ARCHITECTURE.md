# Phase 5 architecture: secure distributed agent framework

Scope: an explicitly installed agent that reports **inventory, health and non-destructive diagnostics** for hosts an operator has authorized, plus the control plane that enrolls, governs, updates and revokes it. It is not a remote-access tool, and nothing in this phase can be extended into one without changing signed catalog code in both the agent and the control plane.

## What the agent cannot do (by construction, each point is tested)

| Not possible | How that is enforced | Test |
|---|---|---|
| Run a shell, script, or arbitrary command | No `subprocess`, `os.system`, `eval`, `exec`, `pty`, `ctypes` in the agent package (AST scan fails the build); capabilities are fixed Python functions; no capability schema may contain command/script/path-like parameter names | `tests/agent/test_agent_unit.py::test_agent_package_has_no_shell_or_dynamic_execution_primitive`, `::test_agent_never_listens...` |
| Read an arbitrary file | Every location a capability reads is a constant in `capabilities.py`; no parameter is ever used as a path | schema parity + forbidden-name tests |
| Accept a network connection | The agent only dials out; AST scan rejects `listen/bind/accept` | unit test above |
| Persist itself, hide, or disguise traffic | Installed only by the administrator-run `install.sh`; the unit is not enabled or started by the installer; no cron/rc/registry/LD_PRELOAD code; fixed `User-Agent: anaveshak-agent/x.y.z`; HTTPS only | `test_agent_declares_no_persistence_or_self_hiding_code`, `test_install_scripts_are_explicit...` |
| Act on a server instruction the local policy does not allow | The agent re-validates signature, binding, expiry, replay, policy digest, capability digest, its own schema, network allowlist and limits (`policy.py`) | `test_authorize_task_enforces_every_local_rule`, `test_agent_refuses_a_task_its_own_policy_does_not_allow_even_if_the_server_signs_it` |
| Keep running on a stale authorization | When its policy expires or is revoked the agent accepts no task | `test_policy_rollback_is_refused_and_expiry_stops_all_work` |

## Components

```
 operator (RBAC agents:read|operate|admin)            agent host (explicitly installed, unprivileged user)
        |                                                      |
        v                                                      v
 /api/v1/agents/*  (siorf/api/routers/agent_fleet.py)   anaveshak_agent  (agent/anaveshak_agent)
        |                                                      |  HTTPS (TLS>=1.2) + client certificate (mTLS) + request signature
        v                                                      v
 FleetService  <-- siorf/agentfleet/ -->        /api/v1/redteam/gateway/{enroll,heartbeat}    (Phase 4B, unchanged)
   capabilities | policies | tasks | updates   /api/v1/agent-fleet/gateway/{sync,cancellations,releases/{id}/artifact}
   gateway | fleet | workers                                   |
        |                                                      |
        v                                                      v
 OpsService (4B)  --- identity, enrollment, sessions, revocation, hash-chained ro_events audit
 CampaignService (4A) --- campaign state, scope, ROE, testing window, CA, evidence store
```

### Control plane (`siorf/agentfleet/`)
| Module | Responsibility |
|---|---|
| `schema.py` | DDL for 12 `af_*` tables, shared by `ensure_schema` and Alembic 038; append-only triggers (SQLite + PL/pgSQL) on `af_policy_versions` and `af_task_results` |
| `signing.py` | canonical JSON, Ed25519 envelope signing (`anaveshak-fleet/1|kind|canonical(payload)`), request/result messages |
| `capabilities.py`, `catalog.json` | trusted publishers; signed capability manifests for behaviour the agent already implements; revocation |
| `policies.py` | immutable versioned policies, validity window, campaign-wide or per-agent assignment, signed envelope bound to one agent |
| `tasks.py` | authorized diagnostic tasks: authorize at creation, again at delivery, signed envelope, signed results stored as evidence |
| `updates.py` | signed releases, staged rollout with canary, auto-pause on failure, rollback |
| `gateway.py` | signature authentication of every agent call, governance re-check, the `sync` exchange |
| `fleet.py` | read models over the 4B tables + `af_*` state, fleet revocation |
| `workers.py` | expire unreported tasks; close queued work that can no longer be authorized |

### Agent (`agent/anaveshak_agent/`)
`identity` (device key + CSR, rotation), `transport` (mTLS client, bounded retry, request signing), `policy` (local policy engine), `capabilities` + `executor` (fixed functions in an isolated spawned process with CPU/address-space limits on POSIX), `updates` (verify, stage, rollback), `launcher` (re-verifies a staged release against the locally pinned key and runs it at the next start), `audit` (local append-only log + queue shipped on sync), `health`, `config` (installation-level only: URL, state dir, CA, pinned release keys), `agent` (loop, offline recovery, shutdown), `sdk` (stable interfaces), `__main__` (CLI).

## Trust roots (who is trusted for what)

| Root | Held by | Pinned by the agent | Used for |
|---|---|---|---|
| Server CA | operator, installed with the agent (`server_ca_file`) | at install | verifying the control plane TLS certificate (hostname verified) |
| Agent CA | control plane (`AgentCA`, 4A) | receives its own certificate and CA at enrollment | issues the agent's client certificate (EKU clientAuth), the mTLS identity |
| Fleet signing key (Ed25519) | control plane (`FLEET_SIGNING_KEY_FILE`; mount from a secret store) | **at first enrollment** (`fleet_trust` in the enroll response); a later different key is refused | signs policies, tasks, policy revocations, update offers |
| Capability publisher keys | operator-registered | no: the agent does not trust manifests, it trusts its own implementation + the policy's digest | signing capability manifests (control plane verifies) |
| Release publisher keys | operator-registered | at enrollment (and optionally via signed policy `release_keys`); a key that merely arrives inside an update offer is **not** trusted | signing agent releases |

`The fleet signing key is on the control-plane host: anyone controlling that host can mint valid policies. This is the same limitation as the 4A evidence signing key and is documented, not hidden; mount the key from a KMS/HSM export for production.`

## Data model
`af_publishers, af_capabilities, af_policies, af_policy_versions, af_policy_assignments, af_agent_state, af_tasks, af_task_results, af_inventory, af_releases, af_deployments, af_deployment_targets`. Identity, enrollment, certificates, sessions, revocations and the audit chain stay in the Phase 4A/4B tables (`cg_agents`, `cg_agent_certs`, `cg_agent_tokens`, `ro_agents`, `ro_enrollments`, `ro_sessions`, `ro_events`); Phase 5 adds no second copy of identity data. Every Phase 5 audit event is written to the same hash-chained `ro_events` with a `fleet.` prefix, so one `verify` covers both phases.

## Phase dependencies
Phases 0-3, 4A, 4B, 4C and 4E are present (migrations 030-037). **Phase 4D (execution engine) was never built and Phase 4F is absent**; Phase 5 does not depend on them and does not provide what they would. See `PHASE_5_READINESS.md`.
