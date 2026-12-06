# Agent SDK

`agent/anaveshak_agent/sdk.py` is the stable surface other runtimes implement or consume. `SDK_INTERFACE_VERSION = "1.0"`. A minor bump only adds optional members; a major bump may change signatures. The agent reports the interface version it implements in `status`.

| Interface | Meaning | Reference implementation |
|---|---|---|
| `Identity` | `sign(bytes)`, `certificate_info()` | `identity.IdentityManager` |
| `EnrollmentClient` | `enroll(token, rotate)` | `Agent.enroll` |
| `Transport` | `request(method, path, payload, signed, agent_id, raw)` | `transport.Transport` |
| `PolicyEvaluator` | `current()`, `authorize_task(...)` | `policy.PolicyManager` |
| `HealthReporter`, `InventoryCollector` | collect health / inventory | `health.HealthCollector`, `capabilities.os_inventory` |
| `CapabilityRegistry` | `get(capability_id)` | `capabilities.REGISTRY` |
| `ResultReporter`, `AuditEmitter` | signed results; audit events | `Agent._queue_result`, `audit.AgentAuditLogger` |
| `CertificateRenewer` | `renew(token)` | `Agent.enroll(..., rotate=True)` |
| `LifecycleManager` | `run_forever()`, `shutdown()` | `Agent` |

## Adding a capability (the only extension point)
`register_capability(capability_id, fn, catalog)` attaches an implementation to a capability that **already exists in the signed catalog**. It refuses:
* an id that is not in the catalog (no new behaviour can be introduced by registration);
* a schema that declares command/script/path-like parameters (`cmd`, `command`, `shell`, `exec`, `script`, `code`, `payload`, `path`, `file`, `binary`, `argv`, `bash`, `powershell`, ...).

A new capability therefore needs three reviewed changes: the function and catalog entry in the agent package, the same catalog entry in `siorf/agentfleet/catalog.json` (a test enforces byte-for-byte JSON equality), and a signed registration by a trusted capability publisher. Even then it is dormant until a signed policy lists it, and the agent re-validates parameters against its own copy of the schema.

## Wire protocol (protocol version 1)
* Envelope: `{v:1, kind, payload, sig}`; signed bytes `b"anaveshak-fleet/1|" + kind + b"|" + canonical(payload)`; canonical JSON = sorted keys, `,`/`:` separators, ASCII. Kinds: `policy`, `policy_revocation`, `task`, `update`.
* Request signature (agent -> control plane): ECDSA-SHA256 (RSA PKCS1v15 accepted for RSA CSRs) with the **certificate's private key** over `anaveshak-fleet-req|<agent_id>|<ts repr>|<METHOD>|<path>|<sha256(body)>`; headers `X-Agent-Id`, `X-Agent-Ts`, `X-Agent-Sig`. Timestamps must increase per agent (replay and reorder are rejected) and stay within the 4B skew.
* Result signature: same key over `anaveshak-fleet-result|canonical(result without signature)`; the output digest must match.
* Heartbeats keep the Phase 4B format (`anaveshak-heartbeat|...`) and endpoint, unchanged.

## CLI
`anaveshak-agent [--config agent.json] enroll --token T | rotate --token T | run | once | status | version | uninstall-state --yes`. `uninstall-state` only deletes local state; it never contacts the control plane (revoke in the console).

## Compatibility
Python >= 3.9, dependency: `cryptography >= 41` only (the agent ships its own tiny JSON-Schema-subset validator; `tests/agent` compares its verdicts with `jsonschema` on the whole catalog). Certificate time access works on cryptography < 42 and >= 42 (a real defect found while testing against the platform image).
