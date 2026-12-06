# PHASE 5 GAP MATRIX: final status (2026-11-25)

Replaces the pre-implementation audit matrix. Status words: **VERIFIED** (ran here and passed), **PARTIAL** (works, with a stated limit or part untested), **BLOCKED** (cannot be done or tested in this environment). "Verified" never means "generated" or "documented".

## The 25 definition-of-done items

| # | Item | Status | Evidence and limits |
|---|---|---|---|
| 1 | Agent SDK works | VERIFIED | `sdk.py` interfaces, `register_capability` refusals (`tests/agent`). **Limit:** only one runtime (the shipped Python agent) implements them; no second implementation proves the interfaces are sufficient. |
| 2 | Linux agent works | VERIFIED (with limits) | `install.sh`/`uninstall.sh` executed for real (20 checks); installed on a real systemd 252 service manager (Debian, distro python3 + cryptography 38) and run under the hardened unit through the full scenario, 25/25, clean stop and uninstall, `systemd-analyze security` 3.0 OK. **Limits:** the systemd host is a privileged container, not a physical/virtual machine (no boot/reboot, SELinux/AppArmor); other distributions and ARM64 untested. |
| 3 | Windows agent works | **BLOCKED** | the host's Application Control policy blocks `cryptography`'s native extension (`DLL load failed while importing _rust`), so the agent cannot start on the only Windows machine available. `run_e2e_windows.ps1` reports BLOCKED. Added later the same day: Windows capability checks (verified at function level on this host) and install/uninstall scripts (parsed, never run); neither changes this status. No end-to-end Windows claim is made. `PHASE_5_WINDOWS_AGENT.md`. |
| 4 | Container agent works | VERIFIED | `agent/Dockerfile`; real run: uid 10001, read-only rootfs, `cap_drop ALL`, `no-new-privileges`, no published port, `CapEff 0`. Not tested on Kubernetes. |
| 5 | Enrollment is secure | VERIFIED | one-time token, CSR with server-set subject, trust-root pinning, refused swap, real enrollment in a container. |
| 6 | Agent identity is verified | VERIFIED | per-agent CA-issued certificate bound to the asset; every call signed with its key and re-checked against governance state. |
| 7 | mTLS authentication works | VERIFIED (with a limit) | real uvicorn TLS listeners: client certificate REQUIRED refuses no-cert and foreign-CA clients; the real agent authenticates over it. **Limits:** only uvicorn/Python `ssl` tested; **no CRL/OCSP**, so a revoked certificate is refused by the application, not by TLS. |
| 8 | Certificate rotation works | VERIFIED | service level, agent level, and a real rotation of the live container agent (new key generated on the device, old certificate superseded, agent keeps working). |
| 9 | Fleet inventory works | VERIFIED | `/api/v1/agents` list/detail/inventory/filters; UI on real data. Inventory is what the agent reported (OS snapshot verified end to end; the software snapshot capability is unit/integration-tested, not asserted in the real run). |
| 10 | Health reporting works | VERIFIED | liveness/health state from signed heartbeats (4B); real E2E asserts the heartbeat carried cpu/mem/disk percentages, certificate days and policy state from the running agent. Values are range-checked, not cross-checked against an independent monitor. |
| 11 | Policy distribution works | VERIFIED | signed, bound, versioned, expiring, revocable; delivered over mTLS; local re-validation. |
| 12 | Signed diagnostic capabilities work | VERIFIED | 8-capability catalog, signed registry with 9 refusal kinds, real execution in the container. |
| 13 | Unauthorized operations are rejected | VERIFIED | server, agent and UI layers, each tested; see `PHASE_5_SECURITY_TESTS.md`. |
| 14 | Agent updates are verified | VERIFIED (Linux/container) | signed, reproducible release built by the real builder, applied by the real container agent, then rolled back. Windows update untested; applying requires a service restart (not automated). |
| 15 | Revocation works | VERIFIED | agent/policy/capability/publisher/release revocation; real E2E (next call 401 and audited). |
| 16 | Offline recovery works | VERIFIED | **real network partition** of the container (`docker network disconnect/connect`): nothing delivered while cut off, agent reconnected by itself, queued task ran, `agent.offline`/`agent.reconnected` shipped (38 s outage). Signed-result persistence/flush and policy-expiry-stops-work tested in the integration harness. Two defects found by this run were fixed (events never recorded; 300 s backoff). Long outages (hours) not run. |
| 17 | Backend APIs are functional | VERIFIED | 40 routes (operator + gateway), RBAC, validation, tenancy (`test_api.py`). |
| 18 | Frontend screens use real data | VERIFIED (with a limit) | 9 screens driven in a browser against the real operator routers and database populated by the real agent (`run_live_ui.ps1`). **Limit:** authentication is a header-driven fake in that harness (production auth was not part of it), and there is also a separate mocked-API suite for UI behaviour. The platform's production build was not used (next dev). |
| 19 | Database migrations succeed | VERIFIED | alembic 038 up / down to 037 / up on PostgreSQL 15 (found and fixed a reserved-word column); SQLite via `ensure_schema` in every test. |
| 20 | Tenant isolation is verified | VERIFIED | SQLite service + HTTP; PostgreSQL covers the flow test only. |
| 21 | Security tests pass | VERIFIED | all 20 listed tests mapped to passing tests; no pentest/fuzzing. |
| 22 | End-to-end tests pass | PARTIAL | the full chain passes in the hardened container (28/28) and under systemd (25/25). Linux only: the Windows leg is **BLOCKED**. |
| 23 | Performance results are documented | PARTIAL | measured, not invented: crypto, local authorization, executor spawn, enrollment/heartbeat/sync/task/update/revocation rates for a 20-agent fleet **in one process on SQLite with no network or TLS**, agent footprint from `docker stats`. No PostgreSQL, network or large-fleet figure exists. `PHASE_5_PERFORMANCE_REPORT.md`. |
| 24 | Release artifacts are produced | PARTIAL | reproducible archive, signed manifest, SBOM, container image build and install/uninstall scripts exist and are tested. **No production release was signed** (no signing key/infrastructure exists in the repository); tests sign with throwaway keys. No wheel was built, no MSI, no Windows artifact, no pushed image. |
| 25 | Existing functionality passes regression | see completion report | whole-repository run recorded in `PHASE_5_COMPLETION_REPORT.md`. |

## Other requirements from the specification

| Area | Status | Note |
|---|---|---|
| Signed configuration with rollback to last trusted | VERIFIED | configuration is part of the signed policy (`config`); the agent keeps the last trusted policy and refuses older versions. There is no separate `af_configs` table. |
| Observability | VERIFIED | Prometheus counters/gauge (`anaveshak_fleet_*`) emitted for real events (tested); exposed through the platform's existing `/api/v1/metrics`. |
| Background upkeep | VERIFIED | `FleetMaintenance` (expire unreported tasks, close unauthorizable queue), wired into server startup, unit-tested. The running platform was **not** restarted with it. |
| Phase 4D execution framework / Phase 4F unified UI | **ABSENT** | never built; diagnostics authorize via 4A governance directly; the UI is a separate app like earlier phases. |
| Live platform rollout | NOT DONE | the user's running `siorf` stack was not rebuilt; migration 038 was applied only to throwaway databases. |
