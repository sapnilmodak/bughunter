"""Optional gitleaks adapter for SIORF secrets scanning.

Mirrors the ``siorf.sast.semgrep_adapter`` contract: when the ``gitleaks``
binary is on PATH, extracts an uploaded repo zip to a temp dir and runs
gitleaks over it (git-history mode when a ``.git`` directory is present,
``--no-git`` filesystem mode otherwise), then normalizes the JSON report into
the SIORF secret-finding shape used by ``siorf.secrets_scan.engine``. When
gitleaks is unavailable it returns ``{available: false, reason: ...}`` without
raising, so the native regex+entropy engine stays the baseline.

gitleaks ships its own embedded ruleset, so this works fully offline.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# gitleaks reports no severity; map notable rule families to one, else "high"
# (an exposed credential is high-impact by default).
_CRITICAL_HINTS = ("private-key", "private_key", "-key", "aws", "gcp", "azure", "rsa")


def gitleaks_available() -> Dict[str, Any]:
    """Probe whether the gitleaks CLI can be invoked."""
    binary = shutil.which("gitleaks")
    if not binary:
        return {"available": False, "reason": "gitleaks CLI not found on PATH"}
    try:
        probe = subprocess.run(
            [binary, "version"], capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"gitleaks not runnable: {exc}"}
    if probe.returncode != 0:
        return {"available": False, "reason": f"gitleaks version exited {probe.returncode}"}
    return {"available": True, "binary": binary, "version": (probe.stdout or "").strip()}


def _redact(secret: str) -> str:
    """Show only the shape of a secret, never the full value."""
    s = (secret or "").strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}…{s[-4:]} ({len(s)} chars)"


def _severity_for(rule_id: str) -> str:
    low = (rule_id or "").lower()
    if any(h in low for h in _CRITICAL_HINTS):
        return "critical"
    return "high"


def _extract_zip(target: Path, dest: Path) -> None:
    with zipfile.ZipFile(target) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if info.is_dir() or ".." in name.split("/"):
                continue
            zf.extract(info, dest)


# ── Neutralising the uploaded repository ─────────────────────────────────────
# gitleaks runs `git log -p`. An uploaded .git/config (textconv, external diff,
# fsmonitor, pager, includes), info/attributes or hooks would run commands, so
# git history is only read from a directory rebuilt out of pure data files.

_SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
_REF_CONTENT = re.compile(rf"^(?:{_SHA}|ref: refs/[^\s\\]+)\s*$")
_OBJECT_FILE = re.compile(
    r"^(?:[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})|pack/pack-[0-9a-f]+\.(?:pack|idx|rev))$"
)
# Files by which the scanned upload could switch findings off.
_SUPPRESSION_FILES = (".gitleaks.toml", ".gitleaksignore")


def _copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def _rebuild_git_dir(src: Path, work: Path) -> bool:
    """Replace ``src/.git`` with objects and refs only. False if no usable history remains."""
    uploaded = work / "uploaded.git"
    git_dir = src / ".git"
    shutil.move(str(git_dir), str(uploaded))
    (git_dir / "objects").mkdir(parents=True)
    (git_dir / "refs").mkdir()

    sha256 = False
    for path in uploaded.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(uploaded).as_posix()
        if rel.startswith("objects/"):
            if _OBJECT_FILE.match(rel[len("objects/"):]):  # drops objects/info (alternates)
                sha256 = sha256 or len(path.name) == 62
                _copy_file(path, git_dir / rel)
        elif rel == "HEAD" or rel.startswith(("refs/heads/", "refs/tags/", "refs/remotes/")) or rel == "refs/stash":
            if path.stat().st_size <= 1024 and _REF_CONTENT.match(path.read_text("utf-8", errors="replace")):
                _copy_file(path, git_dir / rel)
        elif rel in ("packed-refs", "shallow"):
            _copy_file(path, git_dir / rel)
    shutil.rmtree(uploaded, ignore_errors=True)

    if not (git_dir / "HEAD").is_file():
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
    config = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
    if sha256:
        config = config.replace("= 0", "= 1") + "[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(config, encoding="ascii")
    return True


def _neutralise_upload(src: Path) -> None:
    """Rename suppression files (still scanned as content) and drop working-tree attribute files."""
    for path in list(src.rglob("*")):
        name = path.name.lower()
        if path.is_file() and name in _SUPPRESSION_FILES:
            path.rename(path.with_name(f"uploaded{path.name}.txt"))
        elif path.is_file() and name == ".gitattributes":
            path.unlink()  # could mark files binary and hide them from the history diff


def _scan_env(src: Path, work: Path) -> Dict[str, str]:
    """No server secrets, no system or user git configuration, no repository discovery."""
    home = work / "home"
    home.mkdir(exist_ok=True)
    keep = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({
        "HOME": str(home), "XDG_CONFIG_HOME": str(home), "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1", "GIT_CEILING_DIRECTORIES": str(work),
    })
    if (src / ".git").is_dir():
        env.update({"GIT_DIR": str(src / ".git"), "GIT_WORK_TREE": str(src)})
    return env


def _history_readable(env: Dict[str, str], cwd: Path) -> bool:
    git = shutil.which("git")
    if not git:
        return False
    try:
        probe = subprocess.run([git, "log", "--all", "-n", "1", "--format=%H"], env=env, cwd=str(cwd),
                               capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0 and bool(probe.stdout.strip())


def _parse_gitleaks_report(raw: str) -> List[Dict[str, Any]]:
    """Normalize gitleaks JSON output into SIORF secret-finding dicts."""
    try:
        items = json.loads(raw or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []

    findings: List[Dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        rule_id = str(it.get("RuleID") or it.get("Rule") or "gitleaks")
        commit = str(it.get("Commit") or "")
        findings.append({
            "rule_id": rule_id,
            "category": rule_id,
            "file": str(it.get("File") or ""),
            "line": int(it.get("StartLine") or 0),
            "severity": _severity_for(rule_id),
            "description": str(it.get("Description") or rule_id),
            "redacted_snippet": _redact(str(it.get("Secret") or it.get("Match") or "")),
            "confidence": "high",
            "source": "git_history" if commit else "working_tree",
            "commit_sha": commit or None,
            "commit_date": str(it.get("Date") or "") or None,
            "author": str(it.get("Author") or "") or None,
            "engine": "gitleaks",
            "entropy": it.get("Entropy"),
        })
    return findings


def run_gitleaks_scan(
    zip_bytes: bytes,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Extract the repo zip and run gitleaks over it.

    Returns ``{available, engine, findings, ...}``; degrades to
    ``available: false`` + ``reason`` when the gitleaks CLI is not usable.
    """
    config = config or {}
    probe = gitleaks_available()
    if not probe.get("available"):
        return {"available": False, "reason": probe.get("reason", "gitleaks unavailable"),
                "findings": [], "engine": "gitleaks"}

    binary = probe["binary"]
    timeout_seconds = float(config.get("timeout_seconds", 1800.0))

    work: Optional[Path] = None
    try:
        work = Path(tempfile.mkdtemp(prefix="siorf-gitleaks-"))
        src = work / "src"
        src.mkdir(parents=True, exist_ok=True)
        zip_path = work / "upload.zip"
        zip_path.write_bytes(zip_bytes)
        _extract_zip(zip_path, src)

        report = work / "report.json"
        _neutralise_upload(src)
        has_git = (src / ".git").is_dir() and _rebuild_git_dir(src, work)
        env = _scan_env(src, work)
        if has_git and not _history_readable(env, work):
            has_git = False  # scan the files instead of reporting an empty history as clean
        cmd = [
            binary, "detect",
            "--source", str(src),
            "--report-format", "json",
            "--report-path", str(report),
            "--exit-code", "0",   # findings are not a process failure
            "--no-banner",
            "--gitleaks-ignore-path", str(work / "no-ignore-file"),
        ]
        if not has_git:
            cmd.append("--no-git")
        custom_config = config.get("config_path") or os.getenv("SIORF_GITLEAKS_CONFIG")
        if custom_config and Path(str(custom_config)).is_file():
            cmd.extend(["--config", str(custom_config)])

        try:
            completed = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False,
                env=env, cwd=str(work),
            )
        except subprocess.TimeoutExpired:
            return {"available": True, "engine": "gitleaks", "findings": [],
                    "error": f"gitleaks timed out after {timeout_seconds}s"}
        except FileNotFoundError:
            return {"available": False, "reason": "gitleaks binary disappeared during invocation",
                    "findings": [], "engine": "gitleaks"}

        raw = report.read_text(encoding="utf-8", errors="replace") if report.exists() else "[]"
        findings = _parse_gitleaks_report(raw)
        if completed.returncode not in (0, 1) and not findings:
            logger.warning("gitleaks exit %s: %s", completed.returncode, (completed.stderr or "")[:300])
        return {
            "available": True,
            "engine": "gitleaks",
            "version": probe.get("version"),
            "git_history": has_git,
            "findings": findings,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("gitleaks pass failed: %s", exc)
        return {"available": False, "reason": str(exc), "findings": [], "engine": "gitleaks"}
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
