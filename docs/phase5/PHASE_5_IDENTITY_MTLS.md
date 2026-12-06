# Agent identity and mTLS

## Layers (all must hold; each is checked on every call)
1. **TLS** to the control plane: TLS >= 1.2, server certificate verified against the operator-installed `server_ca_file`, hostname verification ON, no plain-HTTP fallback (`control_plane_url` must be `https://`).
2. **Client certificate (mTLS)**: the agent presents its CA-issued certificate. Deploy the gateway with `ssl_cert_reqs=CERT_REQUIRED` and `ssl_ca_certs=<agent CA>` (uvicorn flags `--ssl-cert-reqs 2 --ssl-ca-certs agent_ca_cert.pem`) so a client without a valid certificate is refused **before any HTTP is spoken**. Enrollment needs a separate listener with the client certificate optional (the agent has no certificate yet).
3. **Application-layer binding**: every request is also signed with the private key of that certificate over method, path, body digest and a strictly increasing timestamp. This binds a request to **one** agent identity even when TLS is terminated by a proxy that cannot forward the client certificate. It is what the control plane actually relies on.
4. **Governance re-check on every call** (`gateway.authenticate`): agent enrolled and not revoked; an active, unexpired certificate; timestamp within skew and strictly increasing (replay/reorder rejected); campaign active; controller serving; endpoint active and source address allowed; asset still in scope. Any failure returns the same generic 401 (`request rejected`) regardless of the reason, so an attacker cannot tell a revoked agent from an unknown one (`test_gateway_revoked_agent_and_unknown_agent_get_the_same_generic_answer`); the reason is audited.

## Keys
| Key | Where | Protection |
|---|---|---|
| Agent P-256 private key | state dir, `agent.key`, generated on the device, never transmitted (only a CSR) | file mode 0600; a group/other-readable key is **refused** at start (POSIX). **Windows: no ACL hardening, DPAPI or TPM is implemented**; the file inherits the directory ACL |
| Fleet signing key (Ed25519) | control plane host, `FLEET_SIGNING_KEY_FILE` | 0600, created O_EXCL; use a mounted secret / KMS export in production. A host compromise lets an attacker mint policies: documented limitation |
| Agent CA key | control plane (`AGENT_CA_DIR`) | production refuses to auto-generate (`AGENT_CA_ALLOW_GENERATE`); use an HSM/KMS export |

## Revocation behaviour
Revoking an agent (`POST /api/v1/agents/{id}/revoke`, `agents:admin`) uses the Phase 4B state machine (REQUESTED → ENFORCED, with `remote_confirmed` honestly false when the process cannot be reached): sessions end, the certificate is marked revoked, and the **next** agent call gets 401 (verified in the container and Windows E2E). Queued tasks of the agent are cancelled by the fleet worker. The agent, on receiving 401, backs off to at least 5 minutes and records `agent.auth_rejected`; it does not hammer the control plane and it cannot be re-admitted without a new enrollment.

## Tests
mTLS at the transport (no-certificate client refused at :8444, certificate client accepted) and revocation: `tests/agentfleet/e2e/run_e2e.ps1` (container) and `run_e2e_windows.ps1` (native Windows). Signature binding, replay, reorder, wrong body, unknown agent: `test_flow.py::test_request_replay_and_bad_signature_are_rejected`, `test_api.py::test_gateway_requires_a_valid_signature_and_rejects_replay`. Key permission refusal: `test_group_readable_private_key_is_refused`.

## Known limits
Certificate revocation is enforced by the application (the control plane rejects the revoked certificate); no CRL/OCSP is published for the TLS terminator, so a terminator that only checks the CA will still complete the handshake for a revoked certificate and rely on the application layer to refuse it (this is what the E2E revocation check observes).
