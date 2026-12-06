# Phase 5 completion report (2026-11-23, updated 2026-11-25)

**Overall status: PARTIAL.** The Linux/container agent, the control plane, the APIs, the UI and the security properties are implemented and were verified by running them (82 automated tests, real end-to-end runs over HTTPS/mTLS in a hardened container and under systemd, a PostgreSQL migration and test run, browser tests against mocked and real data). **The Windows agent is BLOCKED** on this machine and untested; several other items are PARTIAL (see the table). Nothing below is claimed from code or documents alone.

Not available in this repository and therefore not provided: **Phase 4D (execution engine)** was never built (only audited) and **Phase 4F (unified UI)** does not exist. Diagnostics are authorized directly with Phase 4A governance (campaign, scope, ROE, testing window); the UI is a separate app like the earlier phases.

## 1. Implemented components
* **Control plane** (`siorf/agentfleet/`): signing, trusted publishers, signed capability registry (8 built-in diagnostic capabilities), versioned/expiring/assignable/revocable signed policies, authorized diagnostic tasks with dual validation, signed releases with canary/staged rollout/auto-pause/rollback, agent gateway (request-signature authentication with governance re-check on every call), fleet read models and revocation, background upkeep worker.
* **Agent** (`agent/anaveshak_agent/`): bootstrap, device identity (key generated on the device), enrollment/rotation client, mTLS transport with bounded retry, local policy engine, fixed non-shell capabilities in an isolated executor, health/inventory, update verification/staging/rollback, local audit log, offline recovery, SDK interfaces, CLI.
* **Packaging**: container image, systemd unit, install/uninstall scripts, reproducible release builder with Ed25519-signed manifest, CycloneDX SBOM generator.
* **UI**: `/agent-fleet` with nine screens (overview, fleet, enrollment, policies, capabilities, diagnostics, updates, health, audit).
* **Verification harnesses**: in-process real-agent harness, container E2E, native-Windows E2E (BLOCKED here), UI-on-real-data harness, benchmark.

## 2. Files modified or added
Modified existing files (small, additive): `siorf/api/routers/redteam_ops.py` (the 4B enroll response also carries `fleet_trust`; failure to compute it never breaks enrollment), `siorf/api/routers/__init__.py`, `siorf/api/server.py` (router registration, worker start), `frontend/components/layout/navigation.ts` (one entry), `docs/phase4e/PHASE_4E_COMPLETION_REPORT.md` (regression line finalized).
Added: `siorf/agentfleet/*` (13 files), `siorf/api/routers/agent_fleet.py`, `alembic/versions/038_add_agent_fleet.py`, `agent/**`, `frontend/app/(dashboard)/agent-fleet/page.tsx`, `frontend/components/features/agent-fleet/*` (10), `frontend/lib/api/agent-fleet.ts`, `frontend/e2e/agent-fleet.spec.ts`, `frontend/e2e/agent-fleet-live.spec.ts`, `tests/agentfleet/**`, `tests/agent/**`, `docs/phase5/*`.
Defects found in **existing/new** code by running it, and fixed: `cryptography < 42` lacks `not_valid_after_utc` (agent); `authorization` is a reserved word in PostgreSQL (migration failed on PG only); concurrent syncs could deliver one task twice (PG-only race); the HEALTHCHECK wrote an audit event every minute; the UI ignored URL hash changes; `siorf/agentfleet` lacked `__init__.py`.

## 3. Database migrations
`038_add_agent_fleet` (12 `af_*` tables + one append-only trigger function; additive; downgrade drops only those). Verified on PostgreSQL 15: `upgrade head` → 038 (12 tables, 1 function), `downgrade 037` (0 `af_*` tables, 4E `ei_*` tables intact), `upgrade head` again. SQLite DDL is exercised by every test through `ensure_schema`. Applied only to throwaway databases; **the running `siorf` stack was not rebuilt or migrated.**

## 4. Backend APIs
40 routes. Operator API `/api/v1/agents`: `GET ""`, `/overview`, `/health/summary`, `/audit`, `/audit/verify`, `/{id}`, `/{id}/health`, `/{id}/inventory`, `/{id}/sessions`, `POST /{id}/revoke`; `/enrollment/requests` (GET, POST, POST `/{id}/revoke`); `/publishers` (GET, POST, POST `/{id}/revoke`); `/capabilities` (GET, POST, POST `/revoke`); `/policies` (GET, POST, GET/`versions`/`assign`/`revoke`); `/diagnostics` (GET, POST, GET, POST `/{id}/cancel`); `/updates` (GET, POST, GET, POST `/{id}/revoke`, POST `/{id}/deployments`); `/deployments` (GET, GET, POST `/{id}/{promote|pause|resume|rollback}`). RBAC: reads `agents:read`, diagnostics/enrollment `agents:operate`, trust/policy/release/revocation `agents:admin`. Agent gateway `/api/v1/agent-fleet/gateway`: `POST /sync`, `POST /cancellations`, `GET /releases/{id}/artifact` (signature-authenticated). The 4B `/api/v1/redteam/gateway/{enroll,heartbeat}` are reused unchanged.

## 5. Frontend routes
`/agent-fleet` (hash tabs `#overview … #audit`). `tsc --noEmit` clean. Browser: **10/10** mocked-API tests and **6/6** tests against real data (real operator routers + database populated by a real agent container; authentication in that harness is a header-driven fake).

## 6. Agent builds and supported platforms
| Platform | Status |
|---|---|
| Container (python:3.12-slim, non-root, read-only rootfs, caps dropped) | **VERIFIED** (real E2E, 28/28) |
| Linux (Debian) | **VERIFIED with limits**: install/uninstall scripts executed (20 checks); full scenario under a real systemd 252 service manager with distro python3/cryptography 38 (25/25); the systemd host is a container, not a machine; other distributions, SELinux, ARM64 untested |
| Windows | **BLOCKED** end to end: the host's Application Control policy blocks `cryptography`'s native extension, so the agent cannot start on the only Windows machine available. Capability functions alone were run there with 0 problems (`PHASE_5_WINDOWS_AGENT.md`) |
Release artifacts: reproducible archive + signed manifest + SBOM + container image build verified; **no production signing key exists in the repository, so no production-signed release was produced**; no wheel built, no MSI, nothing pushed.

## 7. Enrollment and mTLS results (real containers, `docs/phase5/e2e_result.json`)
All **28** container checks and all **25** systemd checks passed (the container run adds a real network partition): no-certificate client refused at the TLS layer; client with a certificate not issued by the agent CA refused; enrollment through the real gateway with a one-time token and the agent's own CSR; token burned; certificate bound to the asset; signed policy delivered over mTLS and applied; **certificate rotated** (new key generated on the device, one active certificate, the running agent keeps working); real resource telemetry in the heartbeat; during a real network partition nothing was delivered, the agent reconnected by itself, ran the queued task and shipped `agent.offline`/`agent.reconnected`; audit chain verifies; revoked agent's next call rejected and audited. Agent container: uid 10001, read-only rootfs, `CapDrop ALL`, `no-new-privileges`, no published port, `CapEff 0`. Unit/integration: replay, reorder, wrong body, unknown agent, trust-root swap refused, key-permission refusal.

## 8. Diagnostic authorization results
Server (creation and again at delivery) and agent (own signed policy) both enforce: campaign active, operator role, asset in scope, capability signed/active/verifying now, platform, policy allows this exact version and digest, parameters valid, network target in scope and on the policy allowlist, ROE window. Tested refusals include: capability not in policy, command-like parameter, unknown capability, viewer/operator/outsider, a **validly signed task for a capability the agent's local policy lacks (refused by the agent)**, tampered/foreign-signed/replayed tasks, revoked policy/capability/publisher/agent, suspended or expired campaign, out-of-scope asset. Real run: two diagnostics executed in the container and stored as evidence; three refusals observed.

## 9. Update and revocation results
Update (real container): a release built by the real reproducible builder and signed was accepted, verified (signature, pinned key, digest, archive layout, version) and staged by the agent, then **rolled back on instruction**. Refusals verified: bad signature, altered artifact, unpinned key (rollout auto-pauses), downgrade even when signed, path traversal / wrong package / digest mismatch / mislabeled version, revoked release. Revocation: agent (real run: next call 401 in 15.2 s, bounded by the 15 s poll), policy, capability, publisher, release, sessions; queued work is closed. **Limits:** a staged version takes effect after a service restart (not automated); Windows update untested; certificate revocation is application-enforced, not at the TLS layer (no CRL/OCSP).

## 10. Security test results
All 20 required security tests are covered by passing tests (`PHASE_5_SECURITY_TESTS.md`). Totals of the final run (2026-11-25): `tests/agentfleet` + `tests/agent` **82 passed, 0 failed** (including PostgreSQL 15 migrated to head 040). No penetration test or fuzzing was performed.

## 11. Performance measurements
See `PHASE_5_PERFORMANCE_REPORT.md` (measured, with run-to-run variance and the environment's storage-latency baseline). Highlights: local task authorization 0.25 ms median; isolated diagnostic spawn ~0.65 s; 20 real agents syncing concurrently ~33-45 syncs/s **in one process on SQLite with no network**; agent container 30.3 MiB. **No PostgreSQL, TLS-socket, large-fleet, network-transfer or soak figure exists, and no capacity claim is made.**

## 12. Known limitations (consolidated)
1. Windows agent BLOCKED; no Windows service, installer, key protection or update test. 2. systemd was verified in a privileged container host, not a physical or virtual machine (no reboot, SELinux/AppArmor); other distributions and ARM64 untested. 3. Partition recovery verified for an outage under a minute, not hours. 4. Resource telemetry is range-checked, not cross-checked against an independent monitor. 5. The fleet signing key and release keys are files on the operator's hosts; no KMS/HSM, no key-rotation protocol for the fleet key (agents pin one key). 6. No CRL/OCSP. 7. Only uvicorn/Python `ssl` were exercised as the TLS endpoint/client. 8. Scale and PostgreSQL throughput unmeasured; a handful of agents at most were run. 9. UI real-data run uses a fake authentication and `next dev`. 10. The user's running platform was not rebuilt with Phase 5 and migration 038 was not applied there by this work. 11. No Kubernetes artifacts, image signing/scanning, multi-arch. 12. Phase 4D/4F absent.

## 13. Phase 6 readiness
`PHASE_6_READINESS.md`: what is ready to build on, what must be resolved first (production signing story, Windows, real-host Linux validation, scale evidence, TLS-layer revocation, Kubernetes, second approver), and what must stay out of scope.

## Definition of done: item by item
See the table in `PHASE_5_GAP_MATRIX.md`. In short: VERIFIED: 1, 2, 4-21 (several with stated limits); PARTIAL: 22 (Windows leg), 23, 24; **BLOCKED: 3 (Windows)**; 25 (regression) result below.

## Regression of existing functionality (item 25)
Whole repository (`pytest tests`, Docker, real Object-Lock S3 + PostgreSQL 15 reachable, 51 min 24 s): **2418 passed, 3 failed, 1 error, 1 skipped, 1 deselected.** The previous full run (before Phase 5, Phase 4E report) had 2339 passed; 2339 + the 79 new Phase 5 tests = 2418, so **no existing test regressed**.

* The 3 failures are the same ones as before Phase 5 and are not in code Phase 5 touches: `attack_engine/test_sqli_lab.py` and `attack_engine/test_ssrf_lab.py` need a lab server on the Docker host (`host.docker.internal` connection refused in this environment); `binary_analysis/test_external_adapters.py::test_status_reports_unavailable_when_tools_missing` is the known failure caused by the user's uncommitted edit to `siorf/binary_analysis/adapters/external_tools.py`. (`attack_engine/test_authz_diff_engine_lab.py` was deselected for the same lab-server reason, not run; `platform_audit/test_api.py`, which collides by module name at collection, was ignored in this run and passed alone in the previous cycle.)
* **1 error, in a new Phase 5 test:** `tests/agentfleet/test_updates.py::test_agent_refuses_a_release_from_a_key_it_never_pinned_and_the_rollout_pauses` reported ERROR (a fixture-level failure) once in this long run. The run's output was filtered to summary lines, so **its traceback was not captured and the cause is unknown**. It did not recur: the same module passed 9/9 twice in isolation, 36/36 when run with the whole repository collected, and 79/79 in the Phase 5 suites run before and after, including once more while 12 CPU-burning processes competed for 8 CPUs (79 passed in 4 min). A fixture-level failure triggered by a storage stall (this environment measured `fsync` stalls up to 2.4 s) is a plausible but **unproven** explanation. It is reported as an unexplained, non-reproduced error, not as passing; if it recurs, capture the traceback (`--tb=long`, unfiltered output) before drawing conclusions.

**Changes after that regression (2026-11-24/25):** this work changed only the agent package (offline detection on the heartbeat, reconnect backoff), the systemd unit (`UMask=0077`), tests, harnesses and docs; no platform code. The Phase 5 suite (82) and both E2E runs were repeated afterwards; the whole-repository run was **not** repeated. The repository also received unrelated parallel changes in that period (migrations 039/040 and some routers) that this report does not cover.

Further defects found by the deeper runs and fixed: outage and recovery were never audited because the heartbeat fails before `sync`; the 300 s reconnect backoff left the agent asleep for minutes after a partition healed (now capped at 60 s with jitter; authentication rejections still wait 300 s).

## How to re-run
* Python suites (Docker): `docker run --rm -v "<repo>:/w" -w /w -e PYTHONPATH=/w:/w/agent [--network <net> -e INTELLIGENCE_TEST_PG_URL=postgresql://...] --entrypoint python bughuinter-api:latest -m pytest tests/agentfleet tests/agent -q`
* Container E2E: `powershell -File tests\agentfleet\e2e\run_e2e.ps1` (needs local images `bughuinter-api:latest`, `python:3.12-slim`)
* systemd E2E: `powershell -File tests\agentfleet\e2e\run_systemd_e2e.ps1` (privileged test container); installer test: `tests/agentfleet/e2e/install_test.sh` inside `python:3.12-slim` with `agent/` mounted at `/agent`
* UI on real data: `tests\agentfleet\e2e\run_live_ui.ps1` (needs the `ei-fe` volume: copy `frontend/` and `npm ci` inside `node:22`)
* Windows (on an unrestricted host): `tests\agentfleet\e2e\run_e2e_windows.ps1`
* Benchmarks: `python tests/agentfleet/bench_5.py > docs/phase5/benchmarks.json` (inside the platform image)
* Migration on PostgreSQL: `alembic upgrade head` / `downgrade 037` with `DATABASE_TYPE=postgresql DATABASE_URL=...` (run the `alembic` CLI without `PYTHONPATH=/w`)
