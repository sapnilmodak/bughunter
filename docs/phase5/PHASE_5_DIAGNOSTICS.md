# Signed diagnostic capabilities

## Catalog (`siorf/agentfleet/catalog.json`, identical copy in the agent package)
| Capability | Category | Platforms | Accepts | Reads (constants only) |
|---|---|---|---|---|
| `agent.self_test` | agent_self_test | linux, windows, container | nothing | own key/cert files, own state dir (writes+deletes one temp file) |
| `host.os_inventory` | os_inventory | linux, windows, container | nothing | `/etc/os-release`, `platform` module |
| `host.software_inventory` | software_inventory | linux, windows, container | `limit` (int) | dpkg/apk status files, Python distribution metadata; Windows: uninstall registry keys |
| `host.config_posture` | configuration_posture | linux, windows, container | `checks` (enum list) | `/etc/ssh/sshd_config` (two keys), `/tmp` mode, `/proc/sys/kernel/randomize_va_space`, `/proc/sys/net/ipv4/ip_forward`; Windows: fixed registry values |
| `agent.certificate_health` | certificate_health | linux, windows, container | nothing | own certificate and CA |
| `net.reachability` | network_reachability | linux, windows, container | `host`, `port`, `timeout_seconds` | TCP connect to the named target only |
| `host.service_health` | service_health | linux, windows, container | exactly one of `process_name`, `tcp_port` | Linux: `/proc/<pid>/comm` and `/proc/net/tcp`, `/proc/net/tcp6` (listening sockets), no connection is made. Windows: a TCP connect to the machine's own addresses; process by name is unknown |
| `security.control_check` | security_control_check | linux, windows, container | `controls` (enum list) | four fixed `/proc/sys` values; Windows: fixed registry values |

Every schema has `additionalProperties: false`; no schema may contain a command/script/path-like name (checked at registration, in the SDK and in a test).

## Signing and registry
A capability is a **manifest** (id, version, category, platforms, input schema, permissions, limits, expected outputs, audit rule) signed with Ed25519 by a trusted capability publisher. The registry (`POST /api/v1/agents/capabilities`) only accepts a manifest whose behaviour the agent software already implements and whose schema/limits/permissions equal or narrow the implemented ones, with `audit.record_params = true`. Refused (and audited): unsigned, wrong key, unknown publisher, revoked publisher, schema widened, new parameter names, limits above the implementation, auditing disabled, extra fields, unknown capability, duplicates. Publisher revocation revokes everything it signed. Test: `test_security.py::test_capability_registry_refuses_...` (9 refusal kinds), `test_publisher_revocation_...`, `test_capability_revocation_...`.

## Authorization chain for one diagnostic
1. **Creation** (`POST /api/v1/agents/diagnostics`, `agents:operate` + campaign operator role): campaign active; agent enrolled, certificate valid; asset in scope; capability active **and re-verified now**; platform supported; an effective valid policy allows exactly this capability version and digest; parameters validate against the capability schema; for `net.reachability`: host on the policy allowlist **and** in campaign scope **and** the full 4A `authorize_execution` (ROE, testing window, audited decision). Open tasks per agent are capped (20). The decision is recorded with the task.
2. **Delivery** (during the agent's `sync`): everything above is evaluated again with current state; if anything changed (capability, policy version, scope, revocation) the task is **rejected** and never sent. Delivery is a compare-and-set so concurrent syncs cannot deliver one task twice (defect found and fixed on PostgreSQL).
3. **Agent**: verifies the task envelope signature, binding, expiry, replay, policy digest, capability digest, its own schema, allowlist and limits (see `PHASE_5_POLICY_ENGINE.md`), then runs it in an isolated spawned process with timeout, output cap and (POSIX) CPU and address-space limits.
4. **Result**: signed with the certificate key; the control plane verifies signature, ownership, state, output digest and size, stores it as an evidence artifact (`scan_output`, linked to the result) in the 4A/4E pipeline. A timeout, crash, oversize output or cancel is recorded as such; **never as a pass**. A task delivered but never reported expires and is never recorded as successful.

## Parameters in the UI
The diagnostic form is generated from the capability's own schema; there is no free-text field (Playwright: no `command`, `script`, `path`, `shell`, `args` input exists).

## Honest limits
`security.control_check` and `host.config_posture` read documented kernel/config values and report them; they are **configuration validation, not a security assessment**, and report `compliant: null` when a value cannot be read. On Windows the capability functions have been run directly on one real host; they have never run through the agent's signed-task path there (see `PHASE_5_WINDOWS_AGENT.md`).
