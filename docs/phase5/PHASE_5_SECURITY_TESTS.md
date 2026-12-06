# Security tests

Where the tests live: `tests/agentfleet/` (control plane + the REAL agent driven in-process, API, PostgreSQL, packaging, worker, governance state), `tests/agent/` (agent-only unit tests and source scans), `tests/agentfleet/e2e/` (real containers over HTTPS/mTLS, run by PowerShell harnesses), `frontend/e2e/agent-fleet*.spec.ts` (browser).

"Verified here" means the test ran in this environment and passed. See the totals at the end for the last full run.

## The 20 required security tests

| # | Required test | Evidence | Verified here |
|---|---|---|---|
| 1 | Unauthorized enrollment | `test_governance_state::test_unauthorized_enrollment_credentials_are_refused` (empty, garbage and unknown tokens: 401; a failed enrollment leaves no trusted state on the agent); 4B suites | yes |
| 2 | Expired enrollment credentials | `test_governance_state::test_expired_enrollment_credentials_are_refused` | yes |
| 3 | Enrollment replay | `test_security::test_enrollment_token_is_single_use_and_trust_root_cannot_be_replaced` | yes |
| 4 | Cross-tenant agent access | `test_flow::test_tenant_isolation` (task, agent, policy, lists, fleet: 404/empty); `test_api::test_tenant_isolation_over_http` | yes (SQLite; PostgreSQL covers only the flow test) |
| 5 | Invalid certificate | request signed by another key refused (`test_flow::test_request_replay_and_bad_signature_are_rejected`, `test_api::test_gateway_requires...`); **at the TLS layer**: a client with no certificate and a client with a self-signed certificate are both refused by the real :8444 listener (`e2e_result.json`) | yes |
| 6 | Revoked certificate | `test_flow::test_revoked_agent_is_rejected_on_the_next_call`, `test_security::test_agent_revocation_ends_work...`, `test_api::test_gateway_revoked_agent_and_unknown_agent_get_the_same_generic_answer`, real E2E (next call rejected and audited) | yes |
| 7 | Expired policy | `test_flow::test_expired_policy_makes_the_agent_stop_accepting_work`; unit `test_policy_rollback_is_refused_and_expiry_stops_all_work` | yes |
| 8 | Unsigned policy | unit `test_policy_applies_only_when_signed_bound_fresh_and_within_limits` (wrong key, tampered after signing, wrong kind, not an envelope, mis-bound, expired, rolled back, over-limit, unknown capability) | yes |
| 9 | Unsigned diagnostic capability | `test_security::test_capability_registry_refuses_forged_unsigned_widened_and_unknown` (9 refusal kinds) | yes |
| 10 | Unauthorized diagnostic execution | `test_flow::test_creation_refusals`, `test_api::test_authentication_and_permissions` (viewer/operator/outsider), `test_flow::test_agent_refuses_a_task_its_own_policy_does_not_allow_even_if_the_server_signs_it`, `test_tampered_task_signature...`, `test_task_signed_by_another_key...`, `test_replayed_task...` | yes |
| 11 | Out-of-scope asset | `test_governance_state::test_out_of_scope_asset_stops_the_agent_and_new_work` (heartbeat AND fleet gateway refused, reason audited, no task created) | yes |
| 12 | Expired campaign | `test_governance_state::test_expired_campaign_stops_the_agent_and_new_work` | yes |
| 13 | Suspended campaign | `test_governance_state::test_suspended_campaign_stops_the_agent_and_new_work` (nothing delivered or executed) | yes |
| 14 | Invalid configuration | `test_security::test_policy_creation_refusals` (8 invalid bodies + validity + outsider); `tests/agent` config tests (HTTP URL, intervals, attempts, missing CA; a config file cannot widen policy) | yes |
| 15 | Update signature failure | `test_updates::test_registration_refuses_...`, `::test_agent_refuses_a_release_from_a_key_it_never_pinned_and_the_rollout_pauses`, `::test_unsafe_archive_and_digest_mismatch...` | yes |
| 16 | Update rollback | `test_updates::test_rollback_returns_the_agent_to_the_previous_version`; real E2E (rollback instruction applied by the container agent) | yes |
| 17 | Offline policy expiration | unit `test_policy_rollback_is_refused_and_expiry_stops_all_work` (a still-valid signed task is refused once the policy expired); `test_flow::test_offline_agent_keeps_results_and_recovers` | yes |
| 18 | Session revocation | `test_governance_state::test_session_revocation_ends_live_sessions` | yes |
| 19 | Secret leakage | `test_security::test_no_secret_or_private_key_leaks_into_state_logs_or_audit` (no private key bytes anywhere but the 0600 key file; no token/CSR/private key in the audit trail or task output); `test_group_readable_private_key_is_refused` | yes |
| 20 | Existing application regression | whole-repository run, see `PHASE_5_COMPLETION_REPORT.md` | see report |

## Additional properties tested beyond the list
* **No execution primitive** in the agent source (AST scan), no listening socket, no persistence/self-hiding code (`tests/agent/test_agent_unit.py`).
* **Schema parity**: the agent's own validator agrees with `jsonschema` on >100 valid/invalid parameter sets over the whole catalog; keywords it does not implement are refused.
* **Concurrency (PostgreSQL)**: concurrent syncs deliver a task exactly once (a real double-delivery defect was found and fixed by this test).
* **Append-only history** on PostgreSQL (policy versions, task results) via PL/pgSQL triggers.
* **Replay and reorder** of agent requests; unknown and revoked agents are indistinguishable to the caller.
* **Health probe writes no audit events** (a real defect: the HEALTHCHECK `status` command wrote `agent.started` every minute).
* **Operator RBAC** over HTTP (viewers have no agents permission; operators cannot administer trust, policy or releases; tenants cannot see each other).
* **Browser**: administrator-only actions are hidden from an operator; the enrollment token is shown once and never written to browser storage; the diagnostic form has no free-text command-like field; request bodies contain only structured fields.

* **Installer as root** (`e2e/install_test.sh`, 20 checks): refuses non-https, missing CA, missing dependency and wrong package digest; the service user cannot modify the installed code; uninstall leaves nothing.
* **Real network partition** (container E2E): nothing delivered while cut off, self-recovery, outage events audited; an authentication rejection is not treated as an outage; reconnect backoff is bounded and jittered.

## What the tests do **not** establish
* No penetration test, fuzzing campaign or third-party review was performed.
* TLS behaviour was exercised with uvicorn's TLS stack and Python's `ssl`; no other terminator (nginx, Envoy, a cloud load balancer) was tested.
* Resource-exhaustion behaviour at scale (many agents, large bodies) is bounded by explicit limits (1.5 MB gateway body, 10 results and 20 audit events per sync, 20 open tasks per agent, 50 pending results) that are enforced in code, but flood/DoS resistance was not load-tested.
* Windows: none of this was run on Windows (`PHASE_5_WINDOWS_AGENT.md`).
