# Phase 6 readiness (from the Phase 5 state, 2026-11-23)

Phase 6 is not specified in this repository; this lists what Phase 5 leaves in place and what a successor would have to resolve first. It does not claim any Phase 6 capability exists.

## What is ready to build on
| Foundation | Where | Notes |
|---|---|---|
| Per-agent cryptographic identity, mTLS-capable gateway, request signing, replay protection | `siorf/agentfleet/gateway.py`, `agent/anaveshak_agent/transport.py` | verified in a hardened container and natively on Windows |
| Signed policy / task / update envelopes with a pinned trust root, local re-validation | `signing.py`, `policy.py` | any new agent action must go through a new capability + policy entry |
| One hash-chained audit covering 4B + Phase 5, replayable by 4E | `ro_events` (`fleet.*`) | Phase 5 events appear in the 4E campaign journal automatically (same source table) |
| Results stored as evidence through the 4A/4E pipeline | `submit_result` → `store_artifact` | verified (artifact ids shown in the UI) |
| Capability registry with a hard forbidden-parameter rule | `capabilities.py`, `sdk.register_capability` | the single extension point |
| Reproducible signed release builder, SBOM generator | `agent/packaging/` | signing keys are the operator's |

## What must be decided or built before more agent power is added
1. **A production signing story.** The fleet signing key and release keys are files on the control-plane host (or wherever the operator keeps them). KMS/HSM-backed signing, key rotation of the fleet key (agents currently pin one key at enrollment and refuse a different one: rotation needs an overlap protocol) and a trust-bundle update path do not exist.
2. **Windows beyond a user-mode process.** A Windows service wrapper, MSI, Authenticode signing, DPAPI/TPM key protection, ACL hardening of the state directory and a Windows update test are all open. See `PHASE_5_WINDOWS_AGENT.md`.
3. **Real-machine Linux validation**: the unit passed under systemd in a container; a VM or physical host (boot/reboot, SELinux/AppArmor), other distributions and ARM64 remain.
4. **Scale evidence.** Nothing here was run with more than a handful of agents, and never on PostgreSQL under load; the control plane's `sync` does per-request governance queries. A fleet-scale load test, connection-limit tuning and a measured capacity statement are prerequisites for any size claim (`PHASE_5_PERFORMANCE_REPORT.md`).
5. **Certificate revocation at the TLS layer** (CRL/OCSP or short-lived certificates with automatic rotation). Today a revoked certificate is refused by the application, not by the TLS terminator.
6. **Kubernetes packaging** (manifests/Helm, Pod Security, seccomp/AppArmor profiles), image signing and scanning, multi-arch builds.
7. **Phase 4D (execution engine) and Phase 4F (unified UI) were never built.** Diagnostics here are authorized directly with 4A governance. If 4D is built later it must not be allowed to feed new task kinds into agents: the agent's catalog is the boundary.
8. **A second approver for sensitive fleet actions** (policy publication, release deployment): today `agents:admin` is a single-person decision recorded in the audit trail.
9. **Live platform rollout.** The running `siorf` stack was **not rebuilt** with Phase 5; migration 038 has been applied only to throwaway databases.

## Explicitly out of scope and to stay out unless the threat model is revisited
Remote shells, arbitrary command execution, file retrieval by path, credential access, stealth, self-hiding, persistence outside an administrator install, covert channels. Nothing in Phase 5 is a stepping stone to these: each would require changing the agent's source scan, the signed catalog and the policy engine at once.
