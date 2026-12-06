# Phase 6 / 4D: execution engine

Built 2026-11-25, on top of the PARTIAL Phase 6 slice described in `PHASE_6_COMPLETION_REPORT.md`. Fixes item 15/17
("no execution through 4C/4D (4D does not exist)") and the "validation reads at most 5000 events per window" limit.
This document is written to the same standard as that report: it says plainly what runs for real and what still
does not, and why.

## What this is

A Purple Team scenario (`siorf/purpleops/validation/`) can now declare `definition.module_ref = {"module_id": ...,
"module_version": ...}`, naming an **approved Phase 4C validation module** (`siorf/validation/`: signed, reviewed
modules that parameterise one of a small set of platform adapters - never code). When such a scenario's validation
is started (`ValidationRunService.start()`), and no caller-supplied `module_result_id` already satisfies it, the new
engine (`siorf/purpleops/execution/engine.py`) resolves that module, re-verifies its integrity/signature/activation
status right now, and actually runs it - for real, not a mock - through the campaign's execution gate. The run is
persisted as a `px_executions` row (migration `050_add_purple_execution.py`), and the validation's own telemetry
correlation (`evaluate()`) proceeds exactly as it already does for every other method kind: the module execution is
the *stimulus*, not a substitute for proving a defence detected it.

A scenario with **no** `module_ref` is completely unaffected: it still requires the caller to cite an existing Phase
4C result (or runs `manual_action` / `recorded_telemetry` / `passive_observation` as before). Nothing about the
pre-4D, honestly-synthetic path changed.

## Which 4C operation kinds actually execute, and where

Phase 4C defines exactly four platform adapters (`siorf/validation/adapters.py`) - not "a file-write check, a
process-exec check, a network-reachability check" (no such operation kinds exist in this codebase's module catalog;
inventing them was explicitly out of scope for this change). The engine's execution path is chosen by the adapter's
own `network` flag, never by the caller:

| Adapter (`adapter_id`) | Category | Touches the network? | Where it runs now |
|---|---|---|---|
| `software-version-check` | software/vulnerability prerequisite | No (compares a recorded version string) | In-process, same as before 4D |
| `asset-configuration-check` | identity/cloud/container/k8s/network config | No (reads already-collected inventory attributes) | In-process, same as before 4D |
| `tls-configuration-check` | TLS certificate / network config | Yes (one TLS handshake) | **Sandboxed Docker container** |
| `http-security-headers-check` | web application / security control | Yes (one GET, no redirects) | **Sandboxed Docker container** |

The two offline adapters are **not** containerised: they touch no network, filesystem beyond already-collected
inventory, or external process, so a container buys isolation against nothing that is actually at risk - only
latency. Running them in-process is the honest choice, not a shortcut; it is reported as `isolation: "in_process"`.

The two network adapters run inside a disposable container built from `docker/purple-execution-sandbox/Dockerfile`
(`docker build -t siorf/purple-execution-sandbox:1 -f docker/purple-execution-sandbox/Dockerfile .`, run from the
repo root). `docker/purple-execution-sandbox/run_module.py` is the container's fixed entrypoint: it reads one job
spec from `/job/input.json` (read-only), runs the named adapter from `siorf.validation.adapters` - the exact same
code Phase 4C's own in-process runner already executes - and writes one result to `/work/output.json`.

## Sandbox hardening

Same discipline as `siorf/binary_analysis/sandbox/runner.py` (the pattern this repo already trusts for running
untrusted/controlled code), applied by `_docker_run_prefix()` in `siorf/purpleops/execution/engine.py`:

* `--read-only` root filesystem, `--tmpfs /tmp:rw,size=16m` for anything that must write
* `--cap-drop ALL`, `--security-opt no-new-privileges`, `--ulimit core=0`
* `--memory` / `--cpus` / `--pids-limit` resource caps (`SIORF_EXECUTION_SANDBOX_*` env vars; defaults 256 MB / 0.5
  CPU / 64 PIDs)
* a non-root user (`--user <uid>:<gid>` when the host supports `os.getuid()`; the image itself also defaults to a
  non-root `runner` user)
* a wall-clock timeout enforced from OUTSIDE the container (`subprocess.run(..., timeout=...)`), not just inside it
* `--rm`: nothing from the container survives it
* the image itself contains only `siorf/validation/adapters.py` (plus the two trivial `__init__.py` files it needs)
  and the `cryptography` library that one code path (`TlsConfigAdapter`) needs for certificate parsing - nothing
  else from this platform's source tree, no shell utilities beyond what the slim Python base image already has

One deliberate difference from the binary-analysis sandbox: **this container is not given `--network none`**. A
validation scenario here is explicitly a *defensive* check ("does this get generated/detected"), not an offensive
payload, and the two sandboxed adapters exist to reach a specific, already campaign-authorised host - unlike the
binary sandbox, which needs no network at all. What destination the container may reach is enforced the same way it
already is for the in-process path today: the adapter's own `RunContext.guard(host, port)`, checked against the
exact `allowed_targets` the engine computed from the validation's campaign-authorised `target` before launching the
container. This reuses `siorf/validation/adapters.py`'s existing, already-trusted egress control rather than
inventing a second one, per the explicit instruction for this change - and per `siorf/utils/safe_http.py`'s own
precedent in this codebase: that SSRF-safe client enforces its allowlist at the application layer too, not with a
kernel firewall.

**Honest limitation**: this is a code-level, not a kernel-level, egress control. The container's Docker network
(the default bridge) can reach any address Docker itself permits; `RunContext.guard()` refuses to make a request to
anything outside `allowed_targets`, but it cannot stop a *different* process from doing so if one were ever added to
the image. Given the image contains exactly one entrypoint script and one adapter module with no code-execution
surface (no shell, no subprocess calls, no dynamic imports of anything but the adapter registry), this is considered
a reasonable isolation improvement over the status quo (running the same network call in-process on the API host,
with the API host's own, far larger, reach) rather than a complete one. A per-run kernel firewall rule (e.g. a
dedicated Docker network with `iptables`/nftables rules scoped to the authorised destination, or an egress proxy
sidecar) was **not** attempted in this slice; it is the natural next hardening step if this path sees real use.

## What is unchanged / still synthetic

* A scenario with no `module_ref` behaves exactly as it did before this change (Item 15's "no execution" gap is
  closed only for the *linked* case, which did not exist before; the PARTIAL status in the completion report for
  everything else in that row is not elevated by this change).
* The engine does not re-run Phase 4C's full precondition pipeline (`siorf.validation.preconditions`, OS/service
  availability, etc.) for a linked module - only integrity/signature/activation re-verification and the campaign
  execution gate. A module whose manifest declares preconditions 4C's own plan-based runner would check is run
  anyway if those two things pass. This is a scoping choice, not an oversight: re-implementing 4C's plan/item
  lifecycle (`vm_plans`, `vm_plan_items`) for every Purple Team validation was out of scope for this change.
* No module execution persists a `vm_results` row (Phase 4C's own append-only result table); it persists a
  `px_executions` row instead, which is Purple Team's own record, in its own tenant-scoped table. A linked module's
  execution is visible through the validation it ran for (`px_validations.execution_id`), not through Phase 4C's own
  results API.
* `RunContext.allowed_targets` is built from the validation's single `target` field (parsed for an optional
  `host:port` suffix); a module whose manifest needs more than one target, or a target that is not expressible as a
  hostname/IP string, cannot be run through this path.

## Permissions

Real execution needs the `validation:manage` permission (or platform admin) - the same permission Phase 4C already
uses to gate "register modules, build/submit plans, run approved plans" - in addition to whatever campaign role and
`purple:write` a validation already needed to create and start. A synthetic/recorded validation (no `module_ref`,
or one supplying a pre-existing result) needs no new permission; this is intentional segregation between "cite an
existing observation" and "actually run something", reusing the permission Phase 4C already drew that line with
rather than inventing a second one (`siorf/api/auth/rbac.py` is unchanged).

## Event cap (the other open item)

`siorf/purpleops/validation/service.py`'s per-validation-window telemetry read limit (`MAX_EXAMINED`) was a fixed
constant. It is now `int(os.getenv("SIORF_PURPLEOPS_EVENT_CAP", "200000"))`. The completion report's "5000" figure
did not match what was actually in the code at the start of this change (which already read `200_000`); either way,
the number is now configurable rather than hardcoded, with the default left at the platform's own documented
performance envelope (`PHASE_6_COMPLETION_REPORT.md`'s "100k events" single-host figure, doubled for headroom). This
bound is a resource limit, not a correctness one: a window that hits the cap is reported `partly read`, never
treated as proof of absence (see `evaluate()`'s `truncated` handling, unchanged by this bound becoming configurable).

## Verification actually performed

* `siorf/purpleops/execution/engine.py` and `siorf/validation/adapters.py` import cleanly natively (verified on this
  Windows host) and the **in-process execution path was run for real**, outside pytest, against a genuine asset
  record:

  ```
  status completed isolation in_process
  output {'status': 'VALIDATED', 'verification_level': 'verified_non_destructive', 'confidence': 'medium',
          'summary': '1 recorded configuration condition(s) are violated: mfa_enforced (inventory data, not a live probe)',
          'observations': [{'kind': 'fact', 'name': 'config.mfa_enforced', 'value': False, 'expected': 'eq True'}],
          'evidence': {'source': 'asset inventory attributes', 'evaluated': 1}, 'cleanup_status': 'not_required', 'error': None}
  ```

* The full pytest suite (`tests/purpleops/test_execution.py` and every other Purple Team / Phase 4C test) could
  **not** be run natively on this Windows host: `siorf.campaigns.governance`'s own dependencies (Ed25519 signing via
  `cryptography`, used throughout Phase 4A/6 for evidence/campaign signing) hit the pre-existing, documented
  Windows Application Control DLL block ("An Application Control policy has blocked this file") the moment any test
  fixture loads `cryptography`'s Rust backend - this is unrelated to this change and already true of every other
  Phase 4A/4C/6 test in this repository.
* Docker itself was also unavailable in this environment during this change ("Error response from daemon: Docker
  Desktop is unable to start"), so the sandboxed container path, the image build, and the Docker-based native-test
  workaround this repository documents (`docker run --rm --entrypoint python -v "d:\bug huinter:/src:ro" -w /src
  bughuinter-api:latest -m pytest ...`) could not be exercised either. The Docker-gated test
  (`test_engine_runs_a_network_adapter_inside_a_real_docker_container_and_enforces_the_target_allowlist`) is written
  to skip itself cleanly when this is the case (`ExecutionEngine.status()["available"] is False`) rather than fail
  or fabricate a result.
* **To actually verify the rest once Docker is available:**
  1. `docker build -t siorf/purple-execution-sandbox:1 -f docker/purple-execution-sandbox/Dockerfile .` (repo root)
  2. `docker run --rm --entrypoint python -v "d:\bug huinter:/src:ro" -w /src bughuinter-api:latest -m pytest tests/purpleops/test_execution.py tests/purpleops/test_workflow.py -q`
     (the project's own documented Docker test workaround; mount read-write, or copy the tree first, if a test in
     the run needs to write under `storage/` - `test_execution.py` itself does not)
