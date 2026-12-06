"""Runner-side isolation: self-check, process containment and Landlock confinement (Linux)."""

from __future__ import annotations

import ctypes
import os
import re
import signal
import time
from pathlib import Path
from typing import List, Mapping

PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38

_SECRET_ENV = re.compile(
    r"(DATABASE|POSTGRES|REDIS|JWT|SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|ENCRYPTION|CREDENTIAL|STRIPE|SMTP|AWS_)",
    re.IGNORECASE,
)

# Landlock (ABI numbers and rights from linux/landlock.h; syscall numbers are the same on all 64-bit ABIs used here).
_SYS_CREATE, _SYS_ADD_RULE, _SYS_RESTRICT = 444, 445, 446
_FS_READ_EXEC = 1 | 4 | 8  # EXECUTE, READ_FILE, READ_DIR
_READ_ONLY_PATHS = ("/usr", "/opt", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/sys")
_WRITABLE_PATHS = ("/work", "/tmp", "/dev", "/home/anaveshak")


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def make_undumpable() -> None:
    """Processes of the same user can then neither ptrace the supervisor nor reach it through /proc."""
    _libc().prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)


def self_check(kind: str, exchange: Path, environ: Mapping[str, str]) -> List[str]:
    """Why this process must not execute untrusted code; empty when the container is isolated as designed."""
    problems: List[str] = []
    if os.getpid() != 1:
        problems.append("the worker is not PID 1 of its own container")
    if os.getuid() == 0:
        problems.append("running as root")
    status = Path("/proc/self/status").read_text(encoding="ascii")
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    if int(fields.get("CapEff", "1").strip(), 16) != 0:
        problems.append("effective capabilities are not empty (cap_drop: ALL)")
    if fields.get("NoNewPrivs", "").strip() != "1":
        problems.append("no-new-privileges is not set")
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        problems.append("the root filesystem is writable (read_only: true)")
    if os.path.exists("/var/run/docker.sock") or os.path.exists("/run/docker.sock"):
        problems.append("a Docker socket is mounted")
    if not os.statvfs(exchange / "inbox").f_flag & os.ST_RDONLY:
        problems.append("the job inbox is writable (mount it :ro)")
    leaked = sorted(name for name in environ if _SECRET_ENV.search(name))
    if leaked:
        problems.append(f"secret-like environment variables are present: {', '.join(leaked[:5])}")
    interfaces = sorted(p.name for p in Path("/sys/class/net").iterdir() if p.is_dir())
    if kind == "codeql":
        # Tunnel placeholders such as tunl0 exist in every namespace; an interface that is up does not.
        up = [i for i in interfaces if i != "lo" and _interface_up(i)]
        if up:
            problems.append(f"network interfaces are up ({', '.join(up)}); use network_mode: none")
    for line in Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]:
        columns = line.split()
        if len(columns) > 1 and columns[1] == "00000000":
            problems.append("a default network route exists")
            break
    return problems


def _interface_up(name: str) -> bool:
    try:
        return bool(int(Path(f"/sys/class/net/{name}/flags").read_text(encoding="ascii").strip(), 16) & 1)
    except (OSError, ValueError):
        return True


def kill_all_other_processes() -> None:
    """As PID 1: SIGKILL every other process in the container and reap until none is left."""
    if os.getpid() != 1:
        raise RuntimeError("refusing to signal every process: not PID 1 of a container")
    deadline = time.monotonic() + 30
    while True:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            return
        if time.monotonic() > deadline:
            os._exit(3)  # the container's exit kills whatever is left
        time.sleep(0.05)


def landlock_abi() -> int:
    try:
        return max(0, _libc().syscall(_SYS_CREATE, None, 0, 1))
    except (OSError, AttributeError):
        return 0


def landlock_confine() -> bool:
    """Restrict this process and its children to system paths (read-only) and the scratch directories.

    Defence in depth on top of the container settings: job code cannot open the exchange
    directories and (ABI 6+) cannot signal the supervisor. False when the kernel lacks it.
    """
    abi = landlock_abi()
    if abi < 1:
        return False
    libc = _libc()
    all_fs = (1 << 13) - 1
    if abi >= 2:
        all_fs |= 1 << 13  # REFER
    if abi >= 3:
        all_fs |= 1 << 14  # TRUNCATE
    if abi >= 5:
        all_fs |= 1 << 15  # IOCTL_DEV

    class Ruleset(ctypes.Structure):
        _fields_ = [("fs", ctypes.c_uint64), ("net", ctypes.c_uint64), ("scoped", ctypes.c_uint64)]

    class PathBeneath(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    attr = Ruleset(all_fs, 0, 3 if abi >= 6 else 0)  # scoped: abstract unix sockets, signals
    size = 24 if abi >= 6 else (16 if abi >= 4 else 8)
    ruleset = libc.syscall(_SYS_CREATE, ctypes.byref(attr), size, 0)
    if ruleset < 0:
        return False
    try:
        read_exec = _FS_READ_EXEC
        for paths, access in ((_READ_ONLY_PATHS, read_exec), (_WRITABLE_PATHS, all_fs)):
            for path in paths:
                try:
                    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue
                rule = PathBeneath(access, fd)
                added = libc.syscall(_SYS_ADD_RULE, ruleset, 1, ctypes.byref(rule), 0)
                os.close(fd)
                if added != 0:
                    return False
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        return libc.syscall(_SYS_RESTRICT, ruleset, 0) == 0
    finally:
        os.close(ruleset)
