# Linux agent

## What was verified (all by running it)
1. **Unit and integration tests** on Debian-based containers (`tests/agent`, `tests/agentfleet`): Linux code paths (`/proc`, `/etc`, dpkg/apk files, POSIX modes, `resource` limits, `spawn` executor).
2. **Installer and uninstaller executed for real** as root in a clean `python:3.12-slim` container (`tests/agentfleet/e2e/install_test.sh`, 20 checks, all pass): refuses a non-https URL, a missing CA, a missing `cryptography` dependency (and creates nothing when it refuses), a package whose SHA-256 differs, and `--package` without `--sha256`; on success creates a service user with `nologin` and no home, root-owned code that the service user **cannot modify**, a `0700` state directory owned by the service user, an HTTPS-only `agent.json`, places the unit **without enabling or starting it** and **without enrolling**; the installed agent starts as that user and `status` before enrollment exits 3 and writes nothing; `uninstall.sh` removes code, config, state, unit and user and tells the operator to revoke the agent in the control plane.
3. **A real systemd service manager** (`tests/agentfleet/e2e/run_systemd_e2e.ps1`): a Debian bookworm host with systemd 252 as PID 1, the distribution's own `python3` 3.11.2 and `python3-cryptography` 38.0.4 (no pip), the agent installed by `install.sh`, enrolled, started with `systemctl enable --now` under the hardened unit, and put through the full real scenario against the control plane over HTTPS/mTLS (enrollment, policy, two diagnostics stored as evidence, refusals, signed update and rollback, certificate rotation, telemetry, revocation). The service stayed `active (running)` with `NRestarts=0`, ran as `anaveshak` with `CapEff = CapBnd = 0` and `NoNewPrivs 1`, stopped cleanly on `systemctl stop` (`Result=success`, exit 0, `agent.stopped clean`), and `uninstall.sh` then removed everything including the unit. `systemd-analyze security` rates the unit **3.0 OK**. Result copy: `docs/phase5/e2e_systemd_result.json`.
4. The same scenario in the hardened **container** runtime (`PHASE_5_CONTAINER_AGENT.md`), including a **real network partition** (`docker network disconnect/connect`): nothing was delivered while cut off, the agent reconnected on its own and ran the queued task, and recorded/shipped `agent.offline` and `agent.reconnected`.

## What was **not** verified (do not read the above as more)
* **A physical or virtual machine.** The systemd host is a privileged container (test harness only): it proves the unit and installer on a real systemd, but not behaviour with a real boot sequence, SELinux/AppArmor enforcement, `ProtectSystem`/`PrivateDevices` interplay with real device nodes, or reboot persistence of the enabled unit.
* Other distributions (RHEL/Alma/Rocky/SUSE/Arch/Alpine userlands), ARM64.
* `MemoryDenyWriteExecute` is deliberately not set (commonly breaks Python extension loading); `systemd-analyze security` lists the directives not used.

## Install (explicit; nothing automatic)
```
sudo ./install.sh --control-plane https://cp.example:8443 --ca server_ca.pem [--package anaveshak-agent-X.Y.Z.tar.gz --sha256 <hex from the signed manifest>] [--release-key release_pub.pem]
sudo -u anaveshak anaveshak-agent enroll --token <one-time token>
sudo systemctl enable --now anaveshak-agent        # a separate, deliberate step
```
The installer: requires root and `https://`; checks python3 and `cryptography`; verifies `--sha256` of a supplied package before extracting; creates the unprivileged `anaveshak` user; installs code root-owned and not group/world-writable under `/opt/anaveshak`; writes `/etc/anaveshak/agent.json`; creates `/var/lib/anaveshak` mode 0700; installs the unit **without enabling or starting it**; never enrolls. The unit sets `UMask=0077`, `NoNewPrivileges`, an empty capability set, `ProtectSystem=strict` with only `/var/lib/anaveshak` writable, `PrivateTmp`, `PrivateDevices`, kernel/cgroup/clock protections, address families `AF_INET AF_INET6 AF_UNIX`, `MemoryMax=256M`, `TasksMax=64`.

The installer also writes the root-owned command `/usr/local/bin/anaveshak-agent` (runs the installed package only; where `sudo`'s `secure_path` omits `/usr/local/bin`, as on some RHEL-family systems, use the full path). `--release-key` (repeatable) pins a release publisher key in `agent.json`; without it the agent refuses updates (see `PHASE_5_UPDATE_MANAGEMENT.md`). The command, the key pinning and update activation were added after the systemd run above and have not been exercised under systemd.

## Uninstall
`sudo ./uninstall.sh [--keep-state]` stops and disables the service, removes the unit, `/opt/anaveshak`, `/etc/anaveshak`, state (key, certificate, audit log) and the user. It does not contact the control plane: **revoke the agent in the console too.**

## Runtime behaviour worth knowing
* Reconnect after lost connectivity backs off 10 s, 20 s, 40 s, capped at 60 s with +-20 % jitter, so a recovered link is noticed within about 72 s (the earlier 300 s cap left the agent asleep for minutes after a real partition healed; found by the E2E); an auth rejection waits at least 300 s and is **not** treated as an outage. Outage and recovery are audited once each and shipped when the link returns (a defect found by the real partition run: the heartbeat fails first, so these used to be recorded only when a *sync* failed, i.e. never). Executed tasks' signed results are persisted (at most 50) and flushed after reconnect.
* Clean shutdown: SIGTERM/SIGINT stop the loop, attempt one final flush of pending results, then log `agent.stopped`.
* The health probe (`status`) is read-only and writes no audit events.
* Diagnostics run in a spawned child with the policy's timeout and output cap and POSIX CPU/address-space limits.
