# Policy engine

A policy is the only thing that gives an agent permission to do anything. **No policy, no operation.**

## Content (`siorf/agentfleet/policies.py`, validated on create and on every new version)
```
allowed_capabilities: [{capability_id, version}]   (server pins manifest_sha256 from the registry; the caller cannot choose it)
limits:    max_concurrent 1-5, max_timeout_seconds 1-120, max_output_bytes 1 KiB - 1 MiB
intervals: heartbeat_seconds 15-3600, sync_seconds 15-3600, inventory_seconds 300-604800
network_allowlist: <=50 of host | *.domain | IP | CIDR, each optional :port   (used by net.reachability only)
config:    log_level, update_channel (stable|canary), allow_downgrade (default false), offline_grace_seconds 0-3600
release_keys: <=3 Ed25519 public keys (optional)
```
**Not implemented in the agent:** `config.log_level` and `config.offline_grace_seconds` are validated, signed, delivered and stored, but the shipped agent does nothing with them. It has no log levels (only the audit log), and there is no offline grace: a policy stops authorizing work exactly at `valid_until`, connected or not. (The local `agent.json` field `log_level` is unused as well.) Only `update_channel` and `allow_downgrade` change behaviour.

Unknown fields, unknown/revoked/unsigned capabilities, duplicate capabilities, limits above the hard caps, malformed allowlist entries and `valid_days` > 90 are refused with 422.

## Lifecycle
* **Versions are immutable.** A change is a new, higher version (`POST /policies/{id}/versions`). History cannot be rewritten (append-only trigger on PostgreSQL, service-level guard on SQLite; the PG trigger is tested).
* **Validity window** per version (`valid_from`/`valid_until`, 1-90 days).
* **Assignment** to a whole campaign or to one agent (agent assignment wins); a new assignment supersedes the previous one in the same scope.
* **Revocation** (`agents:admin`, reason required): the policy and its assignments are revoked; agents are told with a **signed `policy_revocation`** on their next sync and drop the policy.
* **Delivery**: inside `sync`, as an envelope signed with the fleet key and **bound to one agent and workspace**, with a SHA-256 digest of its content. It is re-sent when the digest changes or less than max(10 min, 25 %) of its window remains.

## What the agent does with it (`agent/anaveshak_agent/policy.py`)
Accept only if: the signature verifies against the **pinned** key; kind is `policy`; agent and workspace match; not expired and not dated beyond skew; not an older version of the same policy (**rollback refused**); limits within the agent's own hard caps; every capability exists in the agent's own catalog. Otherwise the previous trusted policy stays (or none). The stored policy is honoured only while `valid_from - skew <= now < valid_until`: **an agent that loses contact does not run on a stale authorization**.

Per task (`authorize_task`), every claim is re-checked against the agent's own copy: signature, agent/workspace binding, `not_after`, issue time, replay (seen task ids), policy id/version/digest, capability id+version+manifest digest present in the local policy, platform, parameters against the agent's **own** schema, network allowlist, limits = min(task, policy, catalog, hard cap), concurrency. **Server authorization alone is never sufficient.**

## Evidence (all in the test suite)
`tests/agent/test_agent_unit.py` (10 malformed/forged/expired/mis-bound/rolled-back policies, 17 task refusals, allowlist cases including `example.com.evil.org` and `169.254.169.254`), `tests/agentfleet/test_flow.py` (revocation and expiry, a *validly signed* task for a capability the local policy lacks is refused), `test_security.py` (creation refusals, immutable versions, pinned digests).
