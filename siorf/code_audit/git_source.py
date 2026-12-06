"""Git source ingestion for code audit.

Which repositories may be cloned (all callers):

* ``https``, ``ssh`` and ``git`` URLs whose host resolves to public addresses only
  (the policy of ``siorf.platform_audit.targets.validate_git_url``).
* Internal git servers (private GitLab and the like) need an explicit opt-in:
  ``SIORF_CODE_AUDIT_GIT_PRIVATE_HOSTS``, comma separated host names
  (``gitlab.corp.example`` or ``gitlab.corp.example:8443``) and/or CIDR networks
  (``10.20.0.0/16``). Link-local (cloud metadata), multicast and unspecified
  addresses are refused even when listed.
* The platform-audit settings ``PLATFORM_AUDIT_GIT_HOSTS`` (host allow-list for
  https) and ``PLATFORM_AUDIT_ALLOW_PRIVATE_GIT_HOSTS`` apply here too.
* Local paths and ``file://`` only with ``allow_local_paths``
  (``SIORF_CODE_AUDIT_GIT_ALLOW_LOCAL_PATHS``).

HTTP redirects are not followed (a redirect could leave the checked host), and
symlinks in the repository are never materialised or read.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, NamedTuple, Optional
from urllib.parse import unquote, urlparse

from siorf.platform_audit import targets as git_targets

PRIVATE_GIT_HOSTS_ENV = "SIORF_CODE_AUDIT_GIT_PRIVATE_HOSTS"
_DEFAULT_PORTS = {"https": 443, "ssh": 22, "git": 9418}
# Everything else in the server's environment (database passwords, API keys) stays out of git.
_ENV_PASSTHROUGH = (
    "PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
    "GIT_SSH", "GIT_SSH_COMMAND", "SSH_AUTH_SOCK",
)


class GitSourceError(ValueError):
    """Raised when a Git source cannot be safely fetched."""


@dataclass
class GitSourceSnapshot:
    zip_bytes: bytes
    filename: str
    resolved_ref: str


class _Source(NamedTuple):
    url: str
    protocol: str                      # the only git transport this clone may use
    resolve_pin: Optional[str] = None  # "host:port:addr,..." so git connects to the checked addresses


def _private_entries() -> List[str]:
    return [e.strip().lower() for e in os.getenv(PRIVATE_GIT_HOSTS_ENV, "").split(",") if e.strip()]


def _resolve(host: str, port: int) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise GitSourceError(f"Cannot resolve host '{host}'") from exc
    return list(dict.fromkeys(info[4][0].split("%")[0] for info in infos))


def _is_listed_private(host: str, port: int, addresses: List[str]) -> bool:
    networks = []
    for entry in _private_entries():
        if entry in (host, f"{host}:{port}", f"[{host}]:{port}"):
            return True
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return bool(addresses) and all(any(ipaddress.ip_address(a) in n for n in networks) for a in addresses)


def _check_remote(value: str, scheme: str) -> _Source:
    if len(value) > 2000 or "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
        raise GitSourceError("repo_url contains characters that are not allowed")
    parsed = urlparse(value)
    try:
        host = (parsed.hostname or "").lower()
        port = parsed.port or _DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise GitSourceError("repo_url is malformed") from exc
    if not host or host.startswith("-") or unquote(parsed.username or "").startswith("-"):
        raise GitSourceError("repo_url must name a repository host")
    if parsed.password or (scheme != "ssh" and parsed.username):
        raise GitSourceError("Do not include credentials in repo_url; use private_token instead")
    addresses = _resolve(host, port)
    if any(ip.is_link_local or ip.is_multicast or ip.is_unspecified
           for ip in (ipaddress.ip_address(a) for a in addresses)):
        raise GitSourceError(f"Host '{host}' resolves to a link-local or otherwise forbidden address")
    if not _is_listed_private(host, port, addresses):
        opt_in = f"Internal git servers must be listed in {PRIVATE_GIT_HOSTS_ENV}."
        if scheme == "https":
            try:
                value = git_targets.validate_git_url(value)
            except git_targets.TargetError as exc:
                raise GitSourceError(f"{exc}. {opt_in}") from exc
            private_ok = os.getenv("PLATFORM_AUDIT_ALLOW_PRIVATE_GIT_HOSTS", "").lower() in ("1", "true", "yes")
        else:
            private_ok = False
        if not private_ok and not all(ipaddress.ip_address(a).is_global for a in addresses):
            raise GitSourceError(f"Host '{host}' resolves to a private or internal address and is blocked. {opt_in}")
    pin = None
    if scheme == "https" and ":" not in host:
        pin = f"{host}:{port}:" + ",".join(f"[{a}]" if ":" in a else a for a in addresses)
    return _Source(value, scheme, pin)


def _validate_git_url(repo_url: str, allow_local_paths: bool) -> _Source:
    value = (repo_url or "").strip()
    if not value:
        raise GitSourceError("repo_url is required")
    if allow_local_paths:
        path = Path(value).expanduser().resolve()
        if path.exists():
            return _Source(str(path), "file")
    scheme = urlparse(value).scheme
    if scheme in _DEFAULT_PORTS:
        return _check_remote(value, scheme)
    if scheme == "file" and allow_local_paths:
        return _Source(value, "file")
    if scheme == "file":
        raise GitSourceError("file:// and local paths are disabled for Git code audit ingestion")
    if scheme:
        raise GitSourceError("Only https, ssh, git, or explicitly allowed local paths are supported")
    raise GitSourceError("Local paths are disabled for Git code audit ingestion")


def _git_env(home: Path, source: _Source, token: str) -> dict:
    env = {k: os.environ[k] for k in _ENV_PASSTHROUGH if k in os.environ}
    env.update({
        "HOME": str(home), "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    })
    if token:
        # Passed through the environment so the token is neither in the process list nor in the cloned .git/config.
        parsed = urlparse(source.url)
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.{parsed.scheme}://{parsed.netloc}/.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
        })
    return env


def _redact(value: str, token: Optional[str]) -> str:
    token = (token or "").strip()
    if token:
        value = value.replace(token, "***")
    return value


def _safe_subpath(root: Path, monorepo_path: Optional[str]) -> Path:
    if not monorepo_path:
        return root
    rel = Path(monorepo_path.replace("\\", "/"))
    if rel.is_absolute() or ".." in rel.parts:
        raise GitSourceError("Invalid monorepo_path")
    selected = (root / rel).resolve()
    if root.resolve() not in selected.parents and selected != root.resolve():
        raise GitSourceError("monorepo_path escapes repository root")
    if not selected.exists() or not selected.is_dir():
        raise GitSourceError("monorepo_path was not found in the cloned repository")
    return selected


def _zip_tree(root: Path, max_zip_size_bytes: int) -> bytes:
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
    tmp.close()
    zip_path = Path(tmp.name)
    try:
        resolved_root = root.resolve()
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for folder, _dirs, names in os.walk(root, followlinks=False):
                for name in names:
                    path = Path(folder) / name
                    # A link would copy whatever server file it points at into the snapshot.
                    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(resolved_root):
                        continue
                    archive.write(path, path.relative_to(root).as_posix())
                    if zip_path.stat().st_size > max_zip_size_bytes:
                        raise GitSourceError(f"Cloned repository zip exceeds {max_zip_size_bytes} bytes")
        return zip_path.read_bytes()
    finally:
        try:
            zip_path.unlink(missing_ok=True)
        except Exception:
            pass


async def clone_git_source_to_zip(
    repo_url: str,
    *,
    ref: Optional[str] = None,
    clone_depth: Optional[int] = 1,
    timeout_seconds: float = 120.0,
    max_zip_size_bytes: int = 100 * 1024 * 1024,
    allow_local_paths: bool = False,
    private_token: Optional[str] = None,
    monorepo_path: Optional[str] = None,
) -> GitSourceSnapshot:
    source = _validate_git_url(repo_url, allow_local_paths=allow_local_paths)
    safe_url = source.url
    token = (private_token or "").strip()
    if token and (source.protocol != "https" or any(c in token for c in "\r\n\0")):
        raise GitSourceError("Private token ingestion is supported for HTTPS Git URLs only")
    if ref and any(ch in ref for ch in ("\n", "\r", "\x00")):
        raise GitSourceError("Invalid ref")

    git_bin = shutil.which("git")
    if not git_bin:
        raise GitSourceError("git executable is not available on this host")

    with tempfile.TemporaryDirectory(prefix="siorf-code-audit-git-") as tmp:
        dst = Path(tmp) / "repo"
        env = _git_env(Path(tmp), source, token)
        options = [
            "protocol.allow=never", f"protocol.{source.protocol}.allow=always", "core.symlinks=false",
            f"core.hooksPath={os.devnull}", "credential.helper=", "http.followRedirects=false",
        ]
        if source.resolve_pin:
            options.append(f"http.curloptResolve={source.resolve_pin}")
        cmd = [git_bin, *(part for option in options for part in ("-c", option)), "clone", "--no-recurse-submodules"]
        if clone_depth and clone_depth > 0:
            cmd.extend(["--depth", str(clone_depth)])
        if ref:
            cmd.extend(["--branch", ref])
        urls = [safe_url]
        # Servers such as GitLab redirect "group/repo" to "group/repo.git"; try that on the same checked host.
        if source.protocol == "https" and not safe_url.rstrip("/").endswith(".git"):
            urls.append(safe_url.rstrip("/") + ".git")
        for url in urls:
            try:
                proc = subprocess.run(
                    [*cmd, "--", url, str(dst)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=timeout_seconds,
                    check=False,
                    shell=False,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise GitSourceError(f"git clone timed out after {timeout_seconds}s") from exc
            stderr = proc.stderr.decode("utf-8", errors="ignore")
            if proc.returncode == 0 or not any(s in stderr.lower() for s in ("redirect", "error: 301", "error: 302")):
                break
            shutil.rmtree(dst, ignore_errors=True)
        if proc.returncode != 0:
            raise GitSourceError(f"git clone failed: {_redact(stderr[-800:], private_token)}")

        rev = subprocess.run(
            [git_bin, "-C", str(dst), "rev-parse", "--short=12", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=min(timeout_seconds, 30.0),
            check=False,
            shell=False,
            env=env,
        )
        resolved_ref = rev.stdout.decode("utf-8", errors="ignore").strip() or (ref or "HEAD")
        repo_name = Path(urlparse(safe_url).path or safe_url).name.replace(".git", "") or "repository"
        zip_root = _safe_subpath(dst, monorepo_path)
        return GitSourceSnapshot(
            zip_bytes=_zip_tree(zip_root, max_zip_size_bytes=max_zip_size_bytes),
            filename=f"{repo_name}-{resolved_ref}.zip",
            resolved_ref=resolved_ref,
        )
