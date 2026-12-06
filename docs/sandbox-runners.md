# Isolated runners (CodeQL builds and PoC scripts)

Two kinds of work execute code the server did not write: building an uploaded project so
CodeQL can analyse it, and running an Exploit-DB script. Neither happens in the API or
worker containers. Each runs in a separate service built from the `sandbox-runner`
stage of the Dockerfile, which contains the toolchains and the standard-library package
`siorf/sandbox_runner` only: no application source, configuration or secrets.

## Services

| Service | Started | Network | Purpose |
| --- | --- | --- | --- |
| `codeql-runner` | by default | none | one CodeQL language per job |
| `poc-runner` | `--profile poc` | `poc_internal` (no route out) | one PoC script per job |
| `poc-egress` | `--profile poc` | `poc_internal`, `poc_egress` | proxy to the authorised target |

```
docker compose up -d --build                         # includes codeql-runner
docker compose --profile poc up -d --build           # adds the PoC runner
```

PoC execution additionally still needs `POC_EXECUTION_ENABLED=true`, an authorised target
and a preview token.

Common settings: uid 10001, `cap_drop: ALL`, `no-new-privileges`, read-only root,
tmpfs scratch space, memory / CPU / PID limits, no Docker socket, no `env_file`.
The worker checks these at start and refuses to execute jobs (the reason appears in the
scan result and in its log) if it is not PID 1, runs as root, has capabilities, a
writable root or inbox, a default route, a Docker socket or secret-like variables.

## Job exchange

The API and one runner share two size-capped tmpfs volumes.

* `inbox`: written by the API, read-only in the runner. One job at a time, published by
  atomic rename.
* `outbox`: written by the runner and treated as untrusted. The API opens results without
  following links, accepts regular files only, caps their size, strips control characters
  and rejects paths that are absolute, URLs or contain `..`.

The supervisor is PID 1. After the job's commands it kills every other process, publishes
the result and exits; `restart: always` starts a clean instance. It holds `runner.lock`
until it exits, and the API publishes the next job (and empties the outbox) only while it
can take that lock, so nothing from one job is alive when the next one becomes visible.
Job commands are additionally confined with Landlock when the kernel offers it (they
cannot open the exchange directories or signal the supervisor).

One queue per runner: concurrent scans wait for each other. Do not scale a runner service
beyond one replica on the same volumes; add a second pair of volumes instead.

## CodeQL

| Language | Build mode (in order) |
| --- | --- |
| Python, JavaScript/TypeScript, Ruby | none |
| Java, C# | none, then autobuild |
| C/C++ | autobuild, then none |
| Go | autobuild (Go has no `none` mode) |
| Kotlin, Swift | not analysed (reported) |

The sandbox has no network. A build that needs downloaded dependencies (Maven, Gradle,
NuGet, Go modules that are not vendored, a .NET target framework other than the installed
SDK) cannot succeed; the result says so per language, and analysis without a build can
miss flows through those dependencies. The result field `codeql` lists `analysed`
(with `build_mode`, `warnings`, `files_extracted`), `skipped_languages`,
`failed_languages` and `not_analysed`; the scan summary names every language that was not
analysed. When the runner is unavailable, only Python, JavaScript/TypeScript and Ruby are
analysed, inside the API.

A "successful" analysis can still cover only part of a project (for example a build that
compiles some of the files): compare `files_extracted` with `languages`.

Settings: `SIORF_SAST_TIMEOUT` (whole scan; CodeQL gets 80%), `SIORF_SAST_CODEQL_TIMEOUT`
(per language), `SIORF_SAST_CODEQL_RAM_MB`, `SIORF_SAST_CODEQL_THREADS`,
`SIORF_CODEQL_RUNNER_MEMORY` / `_CPUS` / `_WORK_SIZE`.

`SIORF_SAST_CODEQL_ALLOW_BUILD` has been removed: there is no way to build uploaded code
in the API.

## PoC scripts and network limits

The runner's network is `internal` with no host address on the bridge
(`gateway_mode_ipv4: isolated`, Docker Engine 27.1 or later; older engines may reject the
option). The only reachable peer is `poc-egress`, which admits a connection only to the
host and port of the running job's target (the URL's port, or 80 / 443 by scheme, both if
no scheme is given). It resolves the name itself, connects to the checked address and
always refuses loopback, link-local (cloud metadata), multicast and unspecified
addresses. Private targets must be listed in `SIORF_POC_EGRESS_ALLOWED_PRIVATE_NETWORKS`.

Limits:

* Only HTTP and `CONNECT` tunnels through the proxy work. Scripts that open raw TCP, UDP
  or ICMP sockets, or ignore `HTTP_PROXY` / `HTTPS_PROXY`, cannot reach the target.
* The check is per host and port. Inside a `CONNECT` tunnel the proxy does not see the TLS
  server name or HTTP `Host`, so other sites served from the same address and port (shared
  hosting, CDN) are reachable by a script that asks for them.
* Containers on the same host still share its kernel. For hostile code at higher assurance,
  run the runners on a separate host or under a VM-based runtime.

`POC_SANDBOX_COMMAND` (an operator-provided wrapper) still works and takes precedence; its
isolation is entirely the wrapper's. `POC_ALLOW_UNSANDBOXED` has been removed.

## Verification

* `tests/sandbox_runner/test_sandbox_runner.py` (Linux): protocol, hostile results, proxy,
  compose settings.
* `tests/sandbox_runner/e2e_runner.py`: run inside a container that shares the exchange
  volumes with a real runner; analyses a vulnerable sample per language and checks that a
  hostile build cannot reach the network, secrets, API files or a later job.
