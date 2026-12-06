# Container agent

Image: `agent/Dockerfile` (base `python:3.12-slim`, `cryptography` from PyPI, agent package copied read-only). The agent never listens, so the image exposes no port.

## Hardening that is verified, not just configured
Run with the flags below; `tests/agentfleet/e2e/run_e2e.ps1` starts the container exactly this way and **checks the result from the host and from inside the container**:

```
docker run --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v anaveshak-state:/var/lib/anaveshak \
  -v ./agent.json:/etc/anaveshak/agent.json:ro -v ./server_ca.pem:/etc/anaveshak/server_ca.pem:ro \
  anaveshak-agent run
```

Observed in the 2026-11-23 run (real output, `docs/phase5/e2e_result.json`):
* `id -u` = **10001** (non-root, `useradd --system`, shell `/usr/sbin/nologin`)
* `HostConfig.ReadonlyRootfs` = **true**, `CapDrop` = **["ALL"]**, `SecurityOpt` = **["no-new-privileges"]**, published ports = **{}**
* `/proc/self/status`: `CapEff 0000000000000000`, `CapBnd 0000000000000000`, `NoNewPrivs 1`
* state volume `/var/lib/anaveshak`: directory `0700`; `agent.key`, `audit.log`, `enrollment.json`, `policy.json`, `seen_tasks.json`, `pending_results.json`, `inventory_at.json` all `0600`; `agent.crt` and `ca.crt` `0644` (public)
* the agent enrolled, applied a signed policy, ran two diagnostics (self-test and OS inventory) and had its next call rejected after revocation; the inventory it reported was the real container's (`system: Linux`, `container: true`).

## Container-specific behaviour
* `in_container()` (cgroup/`/.dockerenv` based) adds the `container` platform tag; `container` agents are treated as `linux` for capability platform matching.
* The state **must** be a volume: the key and certificate are the agent's identity. Deleting the volume makes it a new, un-enrolled agent (the old identity must be revoked in the console).
* The HEALTHCHECK runs `python -m anaveshak_agent status` (local, no network); it reports unhealthy while not enrolled.
* Updates: the in-container package updater works (a staged release runs after a container restart if `agent.json` pins its publisher in `release_keys`; use `--restart on-failure` so a crashing release is retried and then abandoned), but a recreated container with a new state volume starts from the image again, and a newer image supersedes an older staged release. For containers, roll out a new image; use the package updater only for the Linux-service runtime.
* A container sees only its own namespaces: inventory and posture describe **the container**, not the host. Do not read a container agent's `host.config_posture` as the host's configuration.

## Not done
* No Kubernetes manifests, Helm chart, Pod Security profile, seccomp/AppArmor profile or image signing/scanning pipeline were produced or tested. The image is built locally (`anaveshak-agent:e2e`) and not pushed anywhere.
* No multi-arch build: only the host architecture (x86_64) was built.
