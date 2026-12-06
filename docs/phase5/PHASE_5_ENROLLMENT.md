# Enrollment

Enrollment is a deliberate, two-party act: an operator authorizes one asset, an administrator installs the agent on that host and runs one command. Nothing enrolls by itself.

## Steps
1. **Operator** (`agents:operate` + campaign role) calls `POST /api/v1/agents/enrollment/requests` (UI: Agent Fleet > Enrollment) naming the campaign, controller, optional endpoint, the **asset** (must be inside campaign scope and not excluded) and an agent name. The control plane returns a one-time token, **shown once**; only its SHA-256 is stored. Default validity is bounded; the browser never persists it (Playwright test checks `localStorage`/`sessionStorage`).
2. **Administrator** installs the package (`agent/packaging/install.sh --control-plane https://... --ca server_ca.pem`), which creates an unprivileged user, root-owned code, a private state directory, `agent.json`, and a systemd unit that is **not enabled or started**.
3. **Administrator** runs `anaveshak-agent enroll --token <token>`. The agent generates a P-256 key **on the device** (0600), builds a CSR and posts `{token, csr, hostname, platform, architecture, version}` to `/api/v1/redteam/gateway/enroll` (Phase 4B).
4. **Control plane** (Phase 4B `enroll_agent`, unchanged semantics) burns the token, checks campaign active, controller serving, endpoint admission (source network), asset in scope, platform policy, then signs the CSR: **subject is set by the server** (CN = agent id, O = workspace), never copied from the CSR; EKU clientAuth; validity capped by the campaign. The response carries the certificate, the agent CA, and (Phase 5, additive) `fleet_trust`: the fleet signing public key and release public keys.
5. The agent installs the certificate, **pins the fleet signing key**, stores `enrollment.json` (0600) and starts. It will refuse a later different signing key.
6. The first `sync` delivers the signed policy; until then it runs nothing.

## Guarantees and tests
| Property | Test |
|---|---|
| token is single use | `test_security.py::test_enrollment_token_is_single_use_and_trust_root_cannot_be_replaced` |
| trust root cannot be swapped at renewal; failed rotation keeps the working identity | same test |
| the CSR cannot choose the subject; tokens are bound to an asset in scope | 4B suites (`tests/redteam_ops`) + E2E (asset a1 only) |
| enrollment shows once, never persisted in the browser | `agent-fleet.spec.ts` "enrollment token is shown once" |
| real enrollment from a hardened container and from a native Windows process | `e2e/run_e2e.ps1`, `e2e/run_e2e_windows.ps1` |
| tokens/CSRs never appear in the audit trail | `test_no_secret_or_private_key_leaks...` |

## Certificate rotation
`POST /api/v1/redteam/agents/{id}/rotate-certificate` (4B) issues a renewal token. `anaveshak-agent rotate --token T` generates a **new** key, enrolls with a new CSR, and the old certificate is superseded and its sessions re-bound. A failed rotation deletes the staged key and keeps the working identity. Tested at service level (4B `test_revocation_certs.py`) and agent level (`test_enrollment_token_is_single_use...`: refused rotation keeps identity). **Not run end to end in a container/Windows E2E**: see the gap matrix.

## Not implemented
No bulk/automatic enrollment, no cloud-metadata or hardware attestation, no TPM/DPAPI-bound keys. Enrollment depends on an administrator with a shell on the host.
