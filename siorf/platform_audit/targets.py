"""Audit targets: where an audit run's source tree comes from.

A run audits exactly one *target*:

* ``self``   - this platform's own repository (the original behaviour, always allowed);
* ``git``    - a public ``https://`` repository, shallow-cloned into a private work directory;
* ``upload`` - a ZIP archive the user uploads (so local folders work even when the API runs in Docker);
* ``path``   - a folder on the API host, only when it lies under an operator-configured allowed root.

Everything here treats the target as hostile input: the audit itself is static (nothing in the target is ever
imported or executed), and this module makes sure that *getting* the files cannot reach outside the work directory,
the allowed roots, or the public internet.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import socket
import stat
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

TARGET_TYPES = ("self", "git", "upload", "path")
_MB = 1024 * 1024


class TargetError(Exception):
    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


# ---- configuration (read at call time so tests and operators can change the environment) -------------------------
def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, "") or default))
    except ValueError:
        return default


def max_upload_bytes() -> int:
    return _int_env("PLATFORM_AUDIT_MAX_UPLOAD_MB", 100) * _MB


def max_unpacked_bytes() -> int:
    return _int_env("PLATFORM_AUDIT_MAX_UNPACKED_MB", 500) * _MB


def max_clone_bytes() -> int:
    return _int_env("PLATFORM_AUDIT_MAX_CLONE_MB", 500) * _MB


def clone_timeout() -> int:
    return _int_env("PLATFORM_AUDIT_CLONE_TIMEOUT", 180)


MAX_ARCHIVE_FILES = 100_000


def workdir() -> Path:
    base = os.getenv("PLATFORM_AUDIT_WORKDIR") or str(Path(tempfile.gettempdir()) / "siorf-platform-audit")
    p = Path(base).resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def allowed_roots() -> List[Path]:
    """Server folders a ``path`` target may live under. Empty (the default) disables folder targets."""
    out: List[Path] = []
    for raw in (os.getenv("PLATFORM_AUDIT_ALLOWED_ROOTS") or "").split(os.pathsep):
        raw = raw.strip()
        if raw:
            try:
                p = Path(raw).resolve()
            except OSError:
                continue
            if p.is_dir() and p != Path(p.anchor):          # never allow a filesystem root as an allowed root
                out.append(p)
    return out


def git_hosts_allowlist() -> List[str]:
    return [h.strip().lower() for h in (os.getenv("PLATFORM_AUDIT_GIT_HOSTS") or "").split(",") if h.strip()]


def git_available() -> bool:
    return shutil.which("git") is not None


def capabilities() -> Dict[str, Any]:
    """What the UI may offer. Contains no filesystem paths of the server beyond the operator-chosen allowed roots' names."""
    roots = allowed_roots()
    return {"types": {"self": True, "git": git_available(), "upload": True, "path": bool(roots)},
            "allowed_root_names": [r.name or str(r) for r in roots],
            "git_hosts_allowlist": git_hosts_allowlist(),
            "limits": {"max_upload_mb": max_upload_bytes() // _MB, "max_unpacked_mb": max_unpacked_bytes() // _MB,
                       "max_clone_mb": max_clone_bytes() // _MB, "clone_timeout_s": clone_timeout()}}


# ---- validation --------------------------------------------------------------------------------------------------
def clean_label(name: str) -> str:
    """A display name derived from user input: base name only, restricted characters, bounded length."""
    base = re.split(r"[\\/]", (name or "").strip())[-1]
    base = re.sub(r"\.(zip|git)$", "", base, flags=re.I)
    base = re.sub(r"[^A-Za-z0-9._\- ]", "_", base).strip(" ._")
    return (base or "target")[:80]


def validate_ref(ref: Optional[str]) -> Optional[str]:
    if ref is None or not str(ref).strip():
        return None
    ref = str(ref).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/\-]{0,99}", ref) or ".." in ref or ref.endswith(("/", ".lock")):
        raise TargetError("Branch or tag name contains characters that are not allowed")
    return ref


def _host_is_public(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetError(f"Cannot resolve host '{host}'") from exc
    addrs = {i[4][0].split("%")[0] for i in infos}
    return bool(addrs) and all(ipaddress.ip_address(a).is_global for a in addrs)


def validate_git_url(url: str) -> str:
    """Accept only credential-free https URLs to public hosts. Blocks file:, ssh:, ext:: and internal addresses."""
    url = (url or "").strip()
    if not url or len(url) > 300 or any(c in url for c in " \t\r\n\0"):
        raise TargetError("A valid https:// repository URL is required")
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise TargetError("Only https:// repository URLs are supported")
    if u.username or u.password:
        raise TargetError("Do not put credentials in the URL; only public repositories can be audited this way")
    if u.port not in (None, 443):
        raise TargetError("Only the default https port is allowed")
    host = u.hostname.lower()
    allow = git_hosts_allowlist()
    if allow and host not in allow:
        raise TargetError(f"Host '{host}' is not in the operator's allowed git hosts")
    if (os.getenv("PLATFORM_AUDIT_ALLOW_PRIVATE_GIT_HOSTS") or "").lower() not in ("1", "true", "yes") and not _host_is_public(host):
        raise TargetError(f"Host '{host}' resolves to a private or internal address and is blocked")
    return f"https://{host}{u.path}".rstrip("/")             # query and fragment are dropped


def validate_path_target(raw: str) -> Path:
    roots = allowed_roots()
    if not roots:
        raise TargetError("Server-folder targets are disabled: the operator has not configured PLATFORM_AUDIT_ALLOWED_ROOTS", 403)
    raw = (raw or "").strip()
    if not raw or "\0" in raw:
        raise TargetError("A folder path is required")
    try:
        p = Path(raw).resolve()
    except (OSError, RuntimeError) as exc:
        raise TargetError("Folder path could not be resolved") from exc
    if not any(p == r or r in p.parents for r in roots):
        raise TargetError("That folder is outside the allowed audit roots", 403)
    if not p.is_dir():
        raise TargetError("Folder does not exist or is not a directory", 404)
    return p


def scope_key(target_type: str, ref: Optional[str], branch: Optional[str] = None) -> str:
    """Identity of *what* is audited. Triage decisions are only inherited between runs with the same scope key."""
    if target_type == "self":
        return "self"
    if target_type == "git":
        return f"git:{(ref or '').lower()}" + (f"@{branch}" if branch else "")
    return f"{target_type}:{ref or ''}"


# ---- materialising the source tree -------------------------------------------------------------------------------
def run_dir(run_id: str) -> Path:
    return workdir() / re.sub(r"[^A-Za-z0-9\-]", "", run_id)


def cleanup_run_dir(run_id: str) -> None:
    shutil.rmtree(run_dir(run_id), ignore_errors=True)


def gc_workdirs(max_age_seconds: int = 24 * 3600) -> int:
    """Remove stale per-run work directories (a crashed process never leaves source trees behind for long)."""
    n, cutoff = 0, time.time() - max_age_seconds
    for d in workdir().iterdir():
        try:
            if d.is_dir() and d.stat().st_mtime < cutoff:
                shutil.rmtree(d, ignore_errors=True)
                n += 1
        except OSError:
            continue
    return n


def _dir_size(path: Path) -> int:
    total = 0
    for dp, _dn, fns in os.walk(path):
        for fn in fns:
            try:
                total += os.lstat(os.path.join(dp, fn)).st_size
            except OSError:
                pass
    return total


async def clone_git(url: str, ref: Optional[str], dest: Path, should_cancel: Optional[Callable[[], bool]] = None) -> None:
    """Shallow, hook-less, submodule-less clone with a wall-clock timeout and a size ceiling. Raises TargetError."""
    if not git_available():
        raise TargetError("git is not installed on the server", 501)
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.symlinks=false",
           "-c", "core.hooksPath=" + os.devnull, "-c", "credential.helper=", "clone", "--depth", "1", "--no-tags",
           "--single-branch", "--no-recurse-submodules", "--quiet"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", url, str(dest)]
    env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(dest.parent), "LC_ALL": "C"}
    for k in ("SYSTEMROOT", "TEMP", "TMP", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"):
        if k in os.environ:
            env[k] = os.environ[k]
    proc = await asyncio.create_subprocess_exec(*cmd, env=env, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
    deadline, limit = time.monotonic() + clone_timeout(), max_clone_bytes()
    try:
        while True:
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
                break
            except asyncio.TimeoutError:
                if should_cancel and should_cancel():
                    raise TargetError("Cancelled", 499)
                if time.monotonic() > deadline:
                    raise TargetError(f"Clone timed out after {clone_timeout()}s", 504)
                if dest.exists() and await asyncio.to_thread(_dir_size, dest) > limit:
                    raise TargetError(f"Repository is larger than the {limit // _MB} MB limit", 413)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        shutil.rmtree(dest, ignore_errors=True)
        raise
    if proc.returncode != 0:
        err = (await proc.stderr.read()).decode("utf-8", "replace") if proc.stderr else ""
        shutil.rmtree(dest, ignore_errors=True)
        low = err.lower()
        if "not found" in low or ("repository" in low and "does not exist" in low) or "could not read username" in low or "authentication" in low:
            raise TargetError("Repository not found or not public", 404)
        if "remote branch" in low:
            raise TargetError("That branch or tag does not exist in the repository", 404)
        raise TargetError("git clone failed" + (f": {err.strip().splitlines()[-1][:200]}" if err.strip() else ""), 502)
    shutil.rmtree(dest / ".git" / "hooks", ignore_errors=True)          # nothing from the target may ever be executed
    if await asyncio.to_thread(_dir_size, dest) > limit:
        shutil.rmtree(dest, ignore_errors=True)
        raise TargetError(f"Repository is larger than the {limit // _MB} MB limit", 413)


def extract_zip(archive: Path, dest: Path) -> Dict[str, int]:
    """Safe extraction: no path traversal, no symlinks/devices, bounded file count and unpacked size (zip-bomb guard)."""
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError) as exc:
        raise TargetError("That file is not a valid ZIP archive") from exc
    dest.mkdir(parents=True, exist_ok=True)
    root, files, total, limit = dest.resolve(), 0, 0, max_unpacked_bytes()
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_FILES:
            raise TargetError(f"Archive has more than {MAX_ARCHIVE_FILES} entries")
        if sum(i.file_size for i in infos) > limit:
            raise TargetError(f"Archive unpacks to more than {limit // _MB} MB")
        for info in infos:
            name = info.filename.replace("\\", "/")
            mode = (info.external_attr >> 16) & 0xFFFF
            if info.is_dir() or name.endswith("/"):
                continue
            if mode and (stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)):
                continue                                                   # links/devices are never materialised
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/") or "\0" in name:
                raise TargetError("Archive contains an unsafe path")
            out = (root / name).resolve()
            try:
                out.relative_to(root)
            except ValueError:
                raise TargetError("Archive contains an unsafe path") from None
            out.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(out, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    total += len(chunk)
                    if total > limit or written > max(info.file_size, 0) + 1024:     # header lied about the size
                        raise TargetError(f"Archive unpacks to more than {limit // _MB} MB")
                    dst.write(chunk)
            files += 1
    if files == 0:
        raise TargetError("Archive contains no files")
    # A zip of a folder usually has a single top-level directory: audit inside it so paths read naturally.
    entries = [e for e in root.iterdir()]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0].rename(root / ".__unwrap__")     # rename first: a child may share the wrapper's name
        for child in inner.iterdir():
            shutil.move(str(child), str(root / child.name))
        inner.rmdir()
    return {"files": files, "bytes": total}
