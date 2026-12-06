"""The ONLY operations this agent can perform. Each is a fixed, read-only, non-destructive function:

* no subprocess / os.system / shell anywhere (tests scan the package source for them);
* no capability accepts a path, a command or a script: every location read is a constant in this file;
* nothing is written outside the agent's own state directory (and only by self_test, to a temp file it deletes);
* outputs are plain JSON-able dicts and are size-capped by the executor.
Windows: inventory, posture, control and service checks read fixed registry values and local sockets through `winhost` (read-only). The /proc, /etc and dpkg based checks are Linux-only and are
reported as not applicable on Windows (and the reverse). Checking a process by name is not available on Windows.
"""
from __future__ import annotations

import os
import platform
import re
import socket
import stat
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional

from anaveshak_agent import winhost

MAX_READ = 2_000_000


def is_windows() -> bool:
    return os.name == "nt"


def _read(path: str, limit: int = MAX_READ) -> Optional[str]:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def _proc_int(path: str) -> Optional[int]:
    t = _read(path, 64)
    try:
        return int(t.strip()) if t is not None else None
    except ValueError:
        return None


def in_container() -> bool:
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    cg = _read("/proc/1/cgroup", 4096) or ""
    return any(x in cg for x in ("docker", "kubepods", "containerd", "libpod"))


# ------------------------------------------------------------------ capabilities
def agent_self_test(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    kp, cp = ctx["key_path"], ctx["cert_path"]
    out["identity_ok"] = os.path.exists(kp) and os.path.exists(cp)
    if os.name == "posix" and os.path.exists(kp):
        out["key_file_private"] = not (stat.S_IMODE(os.stat(kp).st_mode) & 0o077)
    else:
        out["key_file_private"] = None                   # on Windows the installer restricts the folder's access list; the agent cannot read it back without native calls
    out["certificate_days_remaining"] = certificate_health(ctx, {}).get("days_remaining") if os.path.exists(cp) else None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".selftest.", dir=ctx["state_dir"])
        os.close(fd)
        os.unlink(tmp)
        out["state_dir_writable"] = True
    except OSError:
        out["state_dir_writable"] = False
    skew = ctx.get("server_skew")
    out["clock_skew_seconds"] = round(skew, 1) if isinstance(skew, (int, float)) else None
    out["clock_skew_ok"] = (abs(skew) < 120) if isinstance(skew, (int, float)) else None
    out["ok"] = bool(out["identity_ok"] and out["state_dir_writable"] and out["key_file_private"] is not False and out["clock_skew_ok"] is not False)
    return out


def os_inventory(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    if is_windows():
        return {**winhost.os_details(), "architecture": platform.machine(), "hostname": socket.gethostname()[:100], "system": platform.system(), "container": in_container(), "python": platform.python_version()}
    osr = {}
    for line in (_read("/etc/os-release", 8192) or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if k in ("NAME", "VERSION", "VERSION_ID", "ID", "PRETTY_NAME"):
                osr[k] = v.strip().strip('"')
    return {"os_name": osr.get("NAME") or platform.system(), "os_version": osr.get("VERSION_ID") or platform.release(), "os_pretty": osr.get("PRETTY_NAME"), "kernel": platform.release(),
            "architecture": platform.machine(), "hostname": socket.gethostname()[:100], "system": platform.system(), "container": in_container(), "python": platform.python_version()}


def software_inventory(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    limit = int(params.get("limit", 500))
    if is_windows():
        return winhost.installed_software(limit)
    pkgs: List[Dict[str, str]] = []
    manager = None
    dpkg = _read("/var/lib/dpkg/status", 20_000_000)
    apk = _read("/lib/apk/db/installed", 20_000_000)
    if dpkg:
        manager = "dpkg"
        cur: Dict[str, str] = {}
        for line in dpkg.splitlines() + [""]:
            if not line.strip():
                if cur.get("Package") and "installed" in cur.get("Status", "") and "not-installed" not in cur.get("Status", ""):
                    pkgs.append({"name": cur["Package"], "version": cur.get("Version", "")})
                cur = {}
            elif ":" in line and not line.startswith(" "):
                k, v = line.split(":", 1)
                if k in ("Package", "Version", "Status"):
                    cur[k] = v.strip()
    elif apk:
        manager = "apk"
        name = ver = None
        for line in apk.splitlines() + [""]:
            if line.startswith("P:"):
                name = line[2:]
            elif line.startswith("V:"):
                ver = line[2:]
            elif not line.strip():
                if name:
                    pkgs.append({"name": name, "version": ver or ""})
                name = ver = None
    else:
        manager = "python-importlib"
        try:
            from importlib import metadata
            for d in metadata.distributions():
                n = d.metadata["Name"] if d.metadata else None
                if n:
                    pkgs.append({"name": n, "version": d.version or ""})
        except Exception:
            pass
    pkgs.sort(key=lambda p: p["name"].lower())
    return {"package_manager": manager, "count": len(pkgs), "packages": pkgs[:limit], "truncated": len(pkgs) > limit}


def _sshd_option(name: str) -> Optional[str]:
    t = _read("/etc/ssh/sshd_config", 200_000)
    if t is None:
        return None
    val = None
    for line in t.splitlines():
        s = line.strip()
        if s.startswith("#") or not s:
            continue
        parts = s.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == name.lower() and val is None:     # sshd honours the FIRST occurrence
            val = parts[1].strip().lower()
    return val or ""


def config_posture(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    res: Dict[str, Any] = {}
    for c in params["checks"]:
        if is_windows() or c.startswith("win_"):
            res[c] = winhost.posture(c) if is_windows() else {"present": False, "value": None, "compliant": None, "note": "not applicable on this operating system"}
            continue
        if c == "ssh_root_login":
            v = _sshd_option("PermitRootLogin")
            res[c] = {"present": v is not None, "value": v or None, "compliant": None if v is None else (v in ("no", "prohibit-password", "without-password", "forced-commands-only")),
                      "note": "no /etc/ssh/sshd_config on this host" if v is None else ("option not set: the OpenSSH default applies" if v == "" else None)}
        elif c == "ssh_password_auth":
            v = _sshd_option("PasswordAuthentication")
            res[c] = {"present": v is not None, "value": v or None, "compliant": None if v is None else (v == "no"), "note": "no /etc/ssh/sshd_config on this host" if v is None else None}
        elif c == "tmp_world_writable":
            try:
                m = os.stat("/tmp").st_mode
                ww = bool(m & stat.S_IWOTH)
                res[c] = {"present": True, "mode": oct(stat.S_IMODE(m)), "world_writable": ww, "sticky": bool(m & stat.S_ISVTX), "compliant": (not ww) or bool(m & stat.S_ISVTX)}
            except OSError:
                res[c] = {"present": False, "compliant": None}
        elif c == "kernel_aslr":
            v = _proc_int("/proc/sys/kernel/randomize_va_space")
            res[c] = {"present": v is not None, "value": v, "compliant": None if v is None else v == 2}
        elif c == "ip_forwarding":
            v = _proc_int("/proc/sys/net/ipv4/ip_forward")
            res[c] = {"present": v is not None, "value": v, "compliant": None if v is None else v == 0}
    return {"checks": res, "compliant": sum(1 for r in res.values() if r.get("compliant") is True), "non_compliant": sum(1 for r in res.values() if r.get("compliant") is False),
            "unknown": sum(1 for r in res.values() if r.get("compliant") is None)}


def certificate_health(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    from cryptography import x509
    with open(ctx["cert_path"], "rb") as f:
        c = x509.load_pem_x509_certificate(f.read())
    now = ctx.get("now") or time.time()
    from anaveshak_agent.protocol import cert_not_after, cert_not_before
    na = cert_not_after(c)
    out = {"not_before": cert_not_before(c), "not_after": na, "days_remaining": round((na - now) / 86400, 2), "subject": c.subject.rfc4514_string(),
           "key_type": type(c.public_key()).__name__.replace("_", "").replace("PublicKey", ""), "expired": na <= now}
    if os.path.exists(ctx.get("ca_path", "")):
        with open(ctx["ca_path"], "rb") as f:
            ca = x509.load_pem_x509_certificate(f.read())
        out["ca_days_remaining"] = round((cert_not_after(ca) - now) / 86400, 2)
    return out


def net_reachability(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    host, port, to = str(params["host"]), int(params["port"]), float(params.get("timeout_seconds", 5))
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=to)
        s.close()                                                                  # no byte is sent
        return {"host": host, "port": port, "reachable": True, "latency_ms": round((time.time() - t0) * 1000, 1), "error": None}
    except (OSError, socket.timeout) as exc:
        return {"host": host, "port": port, "reachable": False, "latency_ms": None, "error": type(exc).__name__}


def port_scan(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    """TCP connect-only to each requested port on ONE host. No byte is ever sent; a refused/filtered/timed-out port is simply reported closed."""
    host, ports, to = str(params["host"]), params["ports"], float(params.get("timeout_seconds", 3))
    results: List[Dict[str, Any]] = []
    for port in ports:
        t0 = time.time()
        try:
            s = socket.create_connection((host, int(port)), timeout=to)
            s.close()
            results.append({"port": int(port), "open": True, "latency_ms": round((time.time() - t0) * 1000, 1), "error": None})
        except (OSError, socket.timeout) as exc:
            results.append({"port": int(port), "open": False, "latency_ms": None, "error": type(exc).__name__})
    return {"host": host, "results": results, "open_count": sum(1 for r in results if r["open"])}


def service_health(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    if is_windows():
        if "process_name" in params:                                    # listing processes needs native calls, which the agent does not make: unknown, never "not running"
            return {"process_name": params["process_name"], "running": None, "matches": None, "note": "checking a process by name is not available on Windows; check its TCP port instead"}
        return winhost.tcp_listening(int(params["tcp_port"]))
    if "process_name" in params:
        name, n = params["process_name"], 0
        try:
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    c = _read(f"/proc/{pid}/comm", 64)
                    if c is not None and c.strip() == name[:15]:
                        n += 1
        except OSError:
            pass
        return {"process_name": name, "running": n > 0, "matches": n}
    port, found = int(params["tcp_port"]), False
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in (_read(f, 2_000_000) or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":
                try:
                    if int(parts[1].rsplit(":", 1)[1], 16) == port:
                        found = True
                except (ValueError, IndexError):
                    continue
    return {"tcp_port": port, "listening": found, "matches": 1 if found else 0}


def process_inventory(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only process list from /proc (Linux). Each entry: pid, comm, a
    truncated cmdline and the real uid. No native calls, no subprocess - just
    reads fixed /proc files, matching this agent's read-only contract."""
    limit = int(params.get("limit", 500))
    if is_windows():
        return {"processes": [], "count": None, "note": "process listing is not available on Windows without native calls; check a service by its TCP port instead"}
    procs: List[Dict[str, Any]] = []
    try:
        pids = sorted((p for p in os.listdir("/proc") if p.isdigit()), key=int)
    except OSError:
        pids = []
    for pid in pids:
        comm = (_read(f"/proc/{pid}/comm", 64) or "").strip()
        if not comm:
            continue
        cmdline = (_read(f"/proc/{pid}/cmdline", 4096) or "").replace("\x00", " ").strip()
        uid: Optional[int] = None
        for line in (_read(f"/proc/{pid}/status", 8192) or "").splitlines():
            if line.startswith("Uid:"):
                try:
                    uid = int(line.split()[1])
                except (IndexError, ValueError):
                    uid = None
                break
        procs.append({"pid": int(pid), "comm": comm[:64], "cmdline": cmdline[:256], "uid": uid})
        if len(procs) >= limit:
            break
    return {"processes": procs, "count": len(procs)}


def listening_sockets(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only inventory of LISTEN sockets from /proc/net/{tcp,tcp6} (Linux).
    Reports local port + family; no byte is sent, nothing is connected to."""
    if is_windows():
        return {"listening": [], "count": None, "note": "socket inventory is not available on Windows without native calls; check a specific TCP port via host.service_health"}
    seen = set()
    out: List[Dict[str, Any]] = []
    for family, path in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6")):
        for line in (_read(path, 2_000_000) or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) > 9 and parts[3] == "0A":  # 0A = TCP_LISTEN
                try:
                    port = int(parts[1].rsplit(":", 1)[1], 16)
                except (ValueError, IndexError):
                    continue
                key = (family, port)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"family": family, "port": port, "inode": parts[9] if len(parts) > 9 else None})
    out.sort(key=lambda r: r["port"])
    return {"listening": out, "count": len(out)}


def credential_exposure(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only audit of credential-store files: presence + permissions
    (world/group readable) of SSH/cloud/docker/kube creds. NEVER reads key
    contents - stat only. Flags exposure an attacker could abuse; steals nothing."""
    if is_windows():
        return {"stores": [], "exposed_count": None, "note": "credential-store audit is Linux-only here"}
    home = os.path.expanduser("~")
    targets = [
        ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa",
        ".aws/credentials", ".netrc", ".docker/config.json",
        ".config/gcloud/credentials.db", ".kube/config", ".git-credentials",
    ]
    stores: List[Dict[str, Any]] = []
    exposed = 0
    for rel in targets:
        path = os.path.join(home, rel)
        try:
            st = os.stat(path)
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        world = bool(mode & 0o004)
        group = bool(mode & 0o040)
        is_private_key = rel.startswith(".ssh/id_")
        if (world or group) and is_private_key:
            exposed += 1
        stores.append({
            "path": path, "present": True, "mode": oct(mode),
            "world_readable": world, "group_readable": group,
            "private_key": is_private_key,
            "exposed": bool((world or group) and is_private_key),
        })
    return {"stores": stores, "count": len(stores), "exposed_count": exposed}


def security_control_check(ctx: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    res: Dict[str, Any] = {}
    spec = {"aslr": ("/proc/sys/kernel/randomize_va_space", lambda v: v == 2), "ptrace_scope": ("/proc/sys/kernel/yama/ptrace_scope", lambda v: v >= 1),
            "rp_filter": ("/proc/sys/net/ipv4/conf/all/rp_filter", lambda v: v >= 1), "syn_cookies": ("/proc/sys/net/ipv4/tcp_syncookies", lambda v: v == 1)}
    for c in params["controls"]:
        if is_windows() or c.startswith("win_"):
            res[c] = winhost.control(c) if is_windows() else {"present": False, "value": None, "recommended": False, "compliant": None, "note": "not applicable on this operating system"}
            continue
        path, ok = spec[c]
        v = _proc_int(path)
        res[c] = {"present": v is not None, "value": v, "recommended": v is not None and ok(v), "compliant": None if v is None else ok(v)}
    return {"controls": res, "compliant": sum(1 for r in res.values() if r["compliant"] is True), "non_compliant": sum(1 for r in res.values() if r["compliant"] is False),
            "unknown": sum(1 for r in res.values() if r["compliant"] is None)}


REGISTRY: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = {
    "agent.self_test": agent_self_test, "host.os_inventory": os_inventory, "host.software_inventory": software_inventory, "host.config_posture": config_posture,
    "agent.certificate_health": certificate_health, "net.reachability": net_reachability, "net.port_scan": port_scan, "host.service_health": service_health, "security.control_check": security_control_check,
    "host.process_inventory": process_inventory, "host.listening_sockets": listening_sockets,
    "host.credential_exposure": credential_exposure,
}


def run_capability(capability_id: str, params: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Entry point executed inside the isolated child process. Unknown ids are impossible by construction (the policy engine already refused them) and are refused again here."""
    fn = REGISTRY.get(capability_id)
    if fn is None:
        raise ValueError("unknown capability")
    return fn(ctx, params)
