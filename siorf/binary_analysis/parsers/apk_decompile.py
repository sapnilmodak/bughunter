"""
Full APK decompilation (jadx) - the heavy, opt-in path that turns a DEX back
into Java source, then scans ALL of that source for secrets and endpoints the
bytecode-string pass can miss.

This is read-only and defensive: it reconstructs the app's own code so an
analyst can read every hardcoded value and logic path. jadx is already in the
image. Bounded hard: APK size cap, subprocess timeout, and a cap on how many
.java files are read back, with a self-cleaning temp dir.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List

from siorf.recon.js_extract import extract_secrets_from_js
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_URL_RE = __import__("re").compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
_MAX_APK_BYTES = 200 * 1024 * 1024
_MAX_JAVA_FILES = 4000
_MAX_JAVA_BYTES = 1024 * 1024


def jadx_available() -> Dict[str, Any]:
    binary = shutil.which("jadx")
    if not binary:
        return {"available": False, "reason": "jadx not found on PATH"}
    return {"available": True, "binary": binary}


def decompile_apk(data: bytes, *, timeout_seconds: float = 240.0) -> Dict[str, Any]:
    """Decompile an APK with jadx and scan the recovered Java for secrets +
    endpoints. Returns a summary; never raises for a bad/oversized APK."""
    probe = jadx_available()
    if not probe.get("available"):
        return {"available": False, "reason": probe.get("reason"), "decompiled": False}
    if len(data) > _MAX_APK_BYTES:
        return {"available": True, "decompiled": False,
                "error": f"APK too large to decompile ({len(data)} bytes > {_MAX_APK_BYTES})"}

    workdir = tempfile.mkdtemp(prefix="jadx-")
    apk_path = os.path.join(workdir, "target.apk")
    out_dir = os.path.join(workdir, "out")
    try:
        with open(apk_path, "wb") as fh:
            fh.write(data)
        cmd = [probe["binary"], apk_path, "-d", out_dir, "--no-debug-info", "-j", "2"]
        try:
            completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            return {"available": True, "decompiled": False, "error": f"jadx timed out after {timeout_seconds}s"}

        sources_root = os.path.join(out_dir, "sources")
        scan_root = sources_root if os.path.isdir(sources_root) else out_dir
        result = _scan_sources(scan_root)
        # jadx returns non-zero on partial decompiles but still writes sources.
        result.update({
            "available": True,
            "decompiled": result["java_file_count"] > 0,
            "jadx_returncode": completed.returncode,
            "stderr": (completed.stderr or "")[:500] if completed.returncode not in (0,) else "",
        })
        return result
    except Exception as exc:  # noqa: BLE001
        logger.debug("jadx decompile failed: %s", exc)
        return {"available": True, "decompiled": False, "error": f"decompile failed: {exc}"}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _scan_sources(root: str) -> Dict[str, Any]:
    """Walk decompiled .java files; collect provider secrets + endpoints."""
    secrets: List[Dict[str, Any]] = []
    seen_secret = set()
    endpoints: set = set()
    files_scanned = 0
    truncated = False
    sample_files: List[str] = []

    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if not name.endswith(".java"):
                continue
            if files_scanned >= _MAX_JAVA_FILES:
                truncated = True
                break
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > _MAX_JAVA_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            files_scanned += 1
            rel = os.path.relpath(path, root)
            if len(sample_files) < 60:
                sample_files.append(rel)
            for s in extract_secrets_from_js(text, source=rel, include_generic=False):
                key = (s.kind, s.redacted)
                if key not in seen_secret:
                    seen_secret.add(key)
                    secrets.append({"kind": s.kind, "redacted": s.redacted, "source": rel, "confidence": s.confidence})
            for u in _URL_RE.findall(text):
                endpoints.add(u[:200])
        if files_scanned >= _MAX_JAVA_FILES:
            truncated = True
            break

    return {
        "java_file_count": files_scanned,
        "secrets": secrets[:500],
        "endpoints": sorted(endpoints)[:2000],
        "sample_files": sample_files,
        "truncated": truncated,
    }
