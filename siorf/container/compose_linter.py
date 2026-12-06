"""Docker Compose Linter - static detection of container-escape / tenant-
isolation misconfigurations in a docker-compose file.

This is the static counterpart to a manual container-escape pentest: where a
tester would `curl --unix-socket` the Docker API or launch `--privileged`
containers by hand, this linter finds the *declaration* that enables it and
attaches a manually reproducible proof-of-concept so a reviewer can confirm
each finding independently.

Covers the docker-compose equivalents of the Kubernetes rules in
``k8s_linter`` (hostNetwork, hostPID, privileged, sensitive host mounts,
dangerous capabilities) for the Compose/`docker run` world, which the K8s
linter does not see.

Parsing uses ``yaml.safe_load`` only (never ``yaml.load``) since the file is
untrusted input. No compose content is executed.
"""

from typing import Any, Dict, List

import yaml

from siorf.container.models import ComposeFinding
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Host paths whose bind-mount into a container exposes the host or other
# tenants (mirrors k8s_linter._SENSITIVE_HOST_PATHS, extended for Compose).
_SENSITIVE_HOST_PATHS = {
    "/", "/etc", "/var/run/docker.sock", "/run/docker.sock", "/proc", "/sys",
    "/root", "/boot", "/var/lib", "/var/lib/docker", "/home", "/var/run",
}
_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}

_AUTHZ_REF = (
    "Enforce at the daemon, not a client-side wrapper: a Docker authorization "
    "plugin or a socket proxy (e.g. tecnativa/docker-socket-proxy) that rejects "
    "--privileged, --network host, --pid host and arbitrary host bind mounts."
)


def _norm_host_src(entry: Any) -> str:
    """Return the host-side source of a compose volume entry (short or long form)."""
    if isinstance(entry, str):
        # "HOST:CONTAINER[:mode]" - take the host part (handle windows drive colon crudely)
        return entry.split(":", 1)[0].strip()
    if isinstance(entry, dict):
        if entry.get("type") in (None, "bind") and entry.get("source"):
            return str(entry.get("source")).strip()
    return ""


class ComposeLinter:
    """Lints a docker-compose document for container-escape misconfigurations."""

    def lint(self, content: str) -> List[ComposeFinding]:
        try:
            doc = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML: {exc}") from exc
        if not isinstance(doc, dict):
            return []

        services = doc.get("services")
        # Support both v2/v3 ({services: {...}}) and the legacy top-level map.
        if not isinstance(services, dict):
            services = {k: v for k, v in doc.items() if isinstance(v, dict) and (
                "image" in v or "build" in v or "volumes" in v or "privileged" in v
            )}

        findings: List[ComposeFinding] = []
        for name, svc in (services or {}).items():
            if not isinstance(svc, dict):
                continue
            findings.extend(self._lint_service(str(name), svc))
        return findings

    def count_documents(self, content: str) -> int:
        try:
            doc = yaml.safe_load(content)
        except yaml.YAMLError:
            return 0
        if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
            return len(doc["services"])
        return 1 if isinstance(doc, dict) else 0

    # ------------------------------------------------------------------ rules
    def _lint_service(self, name: str, svc: Dict[str, Any]) -> List[ComposeFinding]:
        out: List[ComposeFinding] = []
        img = str(svc.get("image") or svc.get("build") or "<service>")
        run = f"docker compose run {name}"  # illustrative

        # F-01 — Docker socket bind-mounted into the container
        for i, vol in enumerate(svc.get("volumes") or []):
            src = _norm_host_src(vol)
            if src in ("/var/run/docker.sock", "/run/docker.sock"):
                out.append(ComposeFinding(
                    rule_id="docker_socket_mount", severity="critical", service=name,
                    description=(
                        f"Service '{name}' bind-mounts the host Docker socket "
                        f"({src}). Anything in the container controls the host "
                        "daemon and can launch further containers with ANY flag "
                        "- a full host-takeover primitive, and a client-side "
                        "`docker` wrapper does not restrict the raw API."
                    ),
                    path=f"services.{name}.volumes[{i}]", snippet=str(vol),
                    impact=(
                        "Full control of the host Docker daemon from inside the "
                        "workspace: create privileged/host-namespace containers, "
                        "read every other tenant's bind-mounted data, pivot to host root."
                    ),
                    remediation=_AUTHZ_REF + " Do not mount the socket into tenant workspaces at all.",
                    references=[
                        "https://docs.docker.com/engine/security/#docker-daemon-attack-surface",
                        "https://github.com/Tecnativa/docker-socket-proxy",
                    ],
                    poc={
                        "summary": "Confirm the socket is reachable and the daemon has no authz plugin.",
                        "confirm": [
                            "ls -l /var/run/docker.sock   # vulnerable if mode is srw-rw-rw- (world-writable)",
                            "curl -s --unix-socket /var/run/docker.sock http://localhost/version",
                            "curl -s --unix-socket /var/run/docker.sock http://localhost/info | grep -i authorization",
                        ],
                        "expected": "A JSON version/info response proves the raw API is reachable, bypassing any `docker` wrapper. \"Authorization\":null (or no Plugins.Authorization) means no daemon-side control.",
                        "exploit": [
                            "# AUTHORIZED TEST ONLY - proves host takeover; do not run on production:",
                            "curl -s --unix-socket /var/run/docker.sock -X POST -H 'Content-Type: application/json' "
                            "http://localhost/containers/create -d '{\"Image\":\"alpine\",\"Cmd\":[\"cat\",\"/host/etc/hostname\"],"
                            "\"HostConfig\":{\"Binds\":[\"/:/host:ro\"]}}'",
                        ],
                        "destructive": False,
                        "manual_steps": [
                            "1. Open a normal shell inside the workspace container.",
                            "2. Run the `confirm` commands - a version/info response = raw API reachable.",
                            "3. If permitted, run the `exploit` create+start to prove arbitrary container launch.",
                        ],
                    },
                ))

            # F-04 / F-05 — sensitive host path bind-mounted
            base = src.rstrip("/") or "/"
            if src and (src in _SENSITIVE_HOST_PATHS or base in _SENSITIVE_HOST_PATHS):
                if src in ("/var/run/docker.sock", "/run/docker.sock"):
                    continue  # already reported above as the socket rule
                ro = isinstance(vol, str) and vol.rstrip().endswith(":ro")
                out.append(ComposeFinding(
                    rule_id="sensitive_host_bind_mount",
                    severity="high" if ro else "critical", service=name,
                    description=(
                        f"Service '{name}' bind-mounts sensitive host path '{src}'"
                        f"{' (read-only)' if ro else ''} - exposes the host "
                        "filesystem and other tenants' workspace/SSH directories."
                    ),
                    path=f"services.{name}.volumes[{i}]", snippet=str(vol),
                    impact=(
                        "Read (or write) host files and enumerate other tenants' "
                        "data; even read-only, usernames, keys and workspace "
                        "contents of co-tenants become visible."
                    ),
                    remediation="Restrict bind-mount sources to an allowlist scoped to this tenant's own workspace directory; deny arbitrary host paths at the daemon/socket-proxy level.",
                    poc={
                        "summary": "List the mounted host path from inside the container.",
                        "confirm": [
                            f"ls -la /host 2>/dev/null || ls -la '{src}'  # the mount target inside the container",
                            "ls -la /host/var/lib/ai-workspace/workspaces/ 2>/dev/null   # other tenants",
                            "ls -la /host/var/lib/ai-workspace/ssh/ 2>/dev/null           # SSH keys",
                        ],
                        "expected": "Directory listings of host paths / other tenants' workspaces confirm cross-tenant exposure.",
                        "exploit": [],
                        "destructive": False,
                        "manual_steps": [
                            "1. Shell into the container.",
                            f"2. List the target of the '{src}' mount and walk into other users' directories.",
                        ],
                    },
                ))

        # F-02 — host network namespace
        if str(svc.get("network_mode") or "").lower() == "host":
            out.append(self._simple(
                name, "host_network_mode", "critical",
                f"Service '{name}' uses network_mode: host - shares the host's real network namespace (public interfaces, loopback services, no container-scoped view).",
                f"services.{name}.network_mode", "network_mode: host",
                impact="Reach host-only/loopback services, see the host's real public IP/MAC, and sniff/bind on host interfaces.",
                remediation="Block NetworkMode=host for tenant containers at the daemon/authorization-plugin level.",
                poc={
                    "summary": "A host-network container sees the host's real interfaces.",
                    "confirm": [
                        f"docker run --rm --network host {img if ':' in img else 'alpine'} ip addr",
                        "ip addr   # from inside the host-network container: host public IPv4/IPv6, not a 172.x container view",
                    ],
                    "expected": "The container's `ip addr` shows the host's real public interface config, not a container-scoped 172.x address.",
                    "exploit": [], "destructive": False,
                    "manual_steps": ["1. Launch the service / a container with --network host.", "2. Run `ip addr` inside - host interfaces = confirmed."],
                },
            ))

        # F-03 — host PID namespace
        if str(svc.get("pid") or "").lower() == "host":
            out.append(self._simple(
                name, "host_pid_mode", "critical",
                f"Service '{name}' uses pid: host - shares the host PID namespace and can see/signal every host process.",
                f"services.{name}.pid", "pid: host",
                impact="See the host's full process tree (PID 1 = /sbin/init), read other processes' memory/cmdline, signal/kill host processes.",
                remediation="Block PidMode=host for tenant containers at the daemon/authorization-plugin level.",
                poc={
                    "summary": "A host-PID container sees the host init as PID 1.",
                    "confirm": [
                        f"docker run --rm --pid host {img if ':' in img else 'alpine'} ps -p 1 -o pid,comm=",
                        "ps -p 1 -o comm=   # from inside: /sbin/init or systemd, not the container's entrypoint",
                    ],
                    "expected": "PID 1 resolves to /sbin/init|systemd (the host init), confirming host process-tree visibility.",
                    "exploit": [], "destructive": False,
                    "manual_steps": ["1. Launch a container with --pid host.", "2. `ps -p 1 -o comm=` - host init = confirmed."],
                },
            ))

        # host IPC / userns
        if str(svc.get("ipc") or "").lower() == "host":
            out.append(self._simple(
                name, "host_ipc_mode", "high",
                f"Service '{name}' uses ipc: host - shares the host IPC namespace (shared memory of host/other containers).",
                f"services.{name}.ipc", "ipc: host",
                impact="Access host and co-tenant shared-memory segments.",
                remediation="Block IpcMode=host at the daemon level.",
                poc={"summary": "Shared host IPC namespace.", "confirm": ["ipcs -m   # host shared memory segments visible"],
                     "expected": "Host shared-memory segments are listed.", "exploit": [], "destructive": False,
                     "manual_steps": ["Run `ipcs -m` inside the ipc:host container."]},
            ))
        if str(svc.get("userns_mode") or "").lower() == "host":
            out.append(self._simple(
                name, "host_userns_mode", "high",
                f"Service '{name}' uses userns_mode: host - disables user-namespace remapping, so container root maps to host root.",
                f"services.{name}.userns_mode", "userns_mode: host",
                impact="Container root == host root (if combined with host mounts/caps), removing the rootless UID-mapping protection.",
                remediation="Keep user-namespace remapping enabled; deny userns_mode=host for tenants.",
                poc={"summary": "No userns remap.", "confirm": ["cat /proc/self/uid_map   # '0 0 ...' means no remap (container root = host root)"],
                     "expected": "uid_map starting '0 0' indicates container root maps directly to host root.", "exploit": [], "destructive": False,
                     "manual_steps": ["Inspect /proc/self/uid_map inside the container."]},
            ))

        # privileged
        if svc.get("privileged") is True:
            out.append(self._simple(
                name, "privileged_container", "critical",
                f"Service '{name}' runs privileged - all capabilities, device access and most namespace protections disabled.",
                f"services.{name}.privileged", "privileged: true",
                impact="Near-equivalent to host root: mount host devices/disks, load kernel modules, escape to host.",
                remediation="Never run tenant containers privileged; block Privileged=true at the daemon level.",
                poc={
                    "summary": "A privileged container can see host block devices.",
                    "confirm": [
                        "cat /proc/self/status | grep CapEff   # privileged = 0000003fffffffff (all caps)",
                        "ls -l /dev/sd* /dev/nvme* 2>/dev/null  # host block devices present",
                    ],
                    "expected": "Full CapEff bitmap and host block devices visible confirm privileged mode.",
                    "exploit": ["# AUTHORIZED ONLY: mount the host disk read-only to prove host-fs access",
                                "mkdir -p /mnt/host && mount -o ro /dev/sda1 /mnt/host 2>/dev/null && ls /mnt/host"],
                    "destructive": False,
                    "manual_steps": ["1. Shell into the privileged container.", "2. Check CapEff and /dev host devices."],
                },
            ))

        # dangerous capabilities
        caps = set(str(c).upper().replace("CAP_", "") for c in (svc.get("cap_add") or []))
        dangerous = caps & _DANGEROUS_CAPS
        if dangerous:
            out.append(self._simple(
                name, "dangerous_capability_added", "high",
                f"Service '{name}' adds dangerous capabilities: {', '.join(sorted(dangerous))} - several enable container escape (e.g. SYS_ADMIN, DAC_READ_SEARCH).",
                f"services.{name}.cap_add", f"cap_add: {sorted(dangerous)}",
                impact="Depending on the capability: mount filesystems, read any file, trace processes, load modules - escape primitives.",
                remediation="Drop ALL capabilities and add back only the minimum required; deny SYS_ADMIN/SYS_MODULE/etc for tenants.",
                poc={"summary": "Confirm the capability is effective.", "confirm": ["grep CapEff /proc/self/status   # decode with: capsh --decode=<hex>"],
                     "expected": "The dangerous capability appears in the decoded CapEff set.", "exploit": [], "destructive": False,
                     "manual_steps": ["Decode /proc/self/status CapEff with `capsh --decode=`."]},
            ))

        # security_opt unconfined
        for opt in (svc.get("security_opt") or []):
            o = str(opt).lower().replace(" ", "")
            if o in ("apparmor:unconfined", "apparmor=unconfined", "seccomp:unconfined", "seccomp=unconfined") or o.endswith("unconfined"):
                out.append(self._simple(
                    name, "unconfined_security_profile", "high",
                    f"Service '{name}' disables a mandatory security profile ({opt}) - removes the seccomp/AppArmor syscall sandbox.",
                    f"services.{name}.security_opt", str(opt),
                    impact="Dangerous syscalls (e.g. for namespace/mount manipulation) that the default profile blocks become available.",
                    remediation="Keep the default seccomp and AppArmor/SELinux profiles enabled for tenant containers.",
                    poc={"summary": "Confirm the profile is unconfined.", "confirm": ["grep Seccomp /proc/self/status   # 0 = disabled",
                         "cat /proc/self/attr/current 2>/dev/null   # 'unconfined' for AppArmor"],
                         "expected": "Seccomp: 0 or AppArmor 'unconfined' confirms the sandbox is off.", "exploit": [], "destructive": False,
                         "manual_steps": ["Check /proc/self/status Seccomp and /proc/self/attr/current."]},
                ))
        return out

    def _simple(self, service, rule_id, severity, description, path, snippet,
                impact, remediation, poc) -> ComposeFinding:
        return ComposeFinding(
            rule_id=rule_id, severity=severity, service=service, description=description,
            path=path, snippet=snippet, impact=impact, remediation=remediation,
            references=["https://docs.docker.com/engine/security/"], poc=poc,
        )
