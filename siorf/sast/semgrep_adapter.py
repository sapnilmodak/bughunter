"""
Optional Semgrep adapter for SIORF SAST.

When the ``semgrep`` binary is on PATH (or the ``semgrep`` Python package is
importable), runs Semgrep with ``--json`` against a filesystem path or zip
extract and normalizes results into the SIORF SAST finding shape used by
``siorf.sast.engine``. When Semgrep is unavailable, returns
``{available: false, reason: ...}`` without raising — callers decide whether
to fall back to the pattern-based engine.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
}

_BUILTIN_RULES = Path(__file__).resolve().parent / "rules" / "python_injection.yml"


def semgrep_available() -> Dict[str, Any]:
    """
    Probe whether Semgrep can be invoked.

    Returns:
        ``{available: True, binary: path}`` or
        ``{available: False, reason: str}``.
    """
    binary = shutil.which("semgrep")
    if binary:
        return {"available": True, "binary": binary, "cmd_prefix": [binary]}

    try:
        import semgrep  # noqa: F401
    except ImportError:
        return {
            "available": False,
            "reason": "semgrep not found on PATH and not importable as a Python package",
        }

    # The CLI wrapper may be missing or broken (e.g. a `#!` shebang that breaks
    # when the interpreter path contains spaces, common on Windows). Fall back
    # to invoking the package module with the current interpreter, which is
    # equivalent to the `semgrep` console script, if it actually runs.
    module_prefix = [sys.executable, "-m", "semgrep"]
    try:
        probe = subprocess.run(
            [*module_prefix, "--version"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "reason": f"semgrep package present but not runnable via `-m semgrep`: {exc}",
        }
    if probe.returncode == 0:
        return {"available": True, "binary": sys.executable, "cmd_prefix": module_prefix}

    return {
        "available": False,
        "reason": "semgrep Python package is installed but neither the CLI nor "
        "`python -m semgrep` is runnable",
    }


def _builtin_rules_path() -> Optional[Path]:
    if _BUILTIN_RULES.is_file():
        return _BUILTIN_RULES
    return None


def _resolve_scan_root(
    target: Union[str, Path],
    extract_dir: Optional[Path] = None,
) -> Path:
    """
    Return a directory to scan. If ``target`` is a .zip, extract into
    ``extract_dir`` (or a new temp dir) and return that path.
    """
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Semgrep scan target does not exist: {path}")

    if path.is_dir():
        return path

    if path.suffix.lower() == ".zip":
        dest = extract_dir or Path(tempfile.mkdtemp(prefix="siorf-semgrep-"))
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if info.is_dir() or ".." in name.split("/"):
                    continue
                zf.extract(info, dest)
        return dest

    # Single file: scan its parent with an implicit path filter via cwd root.
    return path.parent if path.is_file() else path


def _trace_points(node: Any) -> List[tuple]:
    """
    Semgrep dataflow_trace nodes come as ``["CliLoc", [location, content]]``,
    ``["CliCall", [[location, content], [...intermediate...], name]]`` or, for
    intermediate_vars, a list of ``{"location": ..., "content": ...}``.
    Returns [(location_dict, content)].
    """
    out: List[tuple] = []
    if isinstance(node, dict) and isinstance(node.get("location"), dict):
        out.append((node["location"], node.get("content")))
    elif isinstance(node, list):
        if len(node) == 2 and node[0] == "CliLoc" and isinstance(node[1], list) and len(node[1]) == 2:
            if isinstance(node[1][0], dict):
                out.append((node[1][0], node[1][1]))
        elif len(node) == 2 and node[0] == "CliCall" and isinstance(node[1], list) and node[1]:
            first = node[1][0]
            if isinstance(first, list) and len(first) == 2 and isinstance(first[0], dict):
                out.append((first[0], first[1]))
        else:
            for item in node[:10]:
                out.extend(_trace_points(item))
    return out


def _parse_semgrep_results(
    payload: Dict[str, Any],
    scan_root: Path,
) -> List[Dict[str, Any]]:
    """Normalize Semgrep JSON ``results`` into SIORF SAST finding dicts.

    ``audit`` marks results of Semgrep's review-prompt rules (see below).
    """
    findings: List[Dict[str, Any]] = []
    root_str = str(scan_root)

    for item in payload.get("results") or []:
        check_id = str(item.get("check_id") or "")
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        # Semgrep's "audit" rules (e.g. use-defusedxml on every xml import,
        # dangerous-subprocess-use on every list-form subprocess) flag patterns
        # for manual review regardless of taint - high-noise and low-
        # precision. They are marked, not dropped, so the engine can list them
        # apart from the findings that are counted.
        subcats = metadata.get("subcategory") or []
        if isinstance(subcats, str):
            subcats = [subcats]
        audit = ".audit." in check_id or "audit" in [str(s).lower() for s in subcats]

        severity_raw = str(extra.get("severity") or "WARNING").upper()
        severity = _SEVERITY_MAP.get(severity_raw, "medium")

        rel_path = str(item.get("path") or "")
        if rel_path.startswith(root_str):
            rel_path = rel_path[len(root_str):].lstrip("/\\")
        rel_path = rel_path.replace("\\", "/")

        start_line = int((item.get("start") or {}).get("line") or 0)
        end_line = int((item.get("end") or {}).get("line") or start_line)
        check_id = str(item.get("check_id") or "unknown")
        cwe = metadata.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        cwe = str(cwe or "")
        category = str(metadata.get("category") or "sast")
        # Taint-mode rules report the source->sink trace they matched.
        trace = extra.get("dataflow_trace") or {}
        trace_steps: List[Dict[str, Any]] = []
        for key in ("taint_source", "intermediate_vars", "taint_sink"):
            for loc, content in _trace_points(trace.get(key)):
                trace_steps.append({
                    "role": key,
                    "line": int((loc.get("start") or {}).get("line") or 0),
                    "content": str(content or "")[:200],
                })

        findings.append({
            "rule_id": check_id,
            "audit": audit,
            "cwe": cwe,
            "category": category,
            "file": rel_path,
            "line": start_line,
            "end_line": end_line,
            "language": "Python" if ".py" in rel_path.lower() else "",
            "severity": severity,
            "description": str(extra.get("message") or check_id),
            "snippet": str(extra.get("lines") or "")[:500],
            "confidence": str(metadata.get("confidence") or "medium").lower(),
            "source": "semgrep",
            "has_dataflow_trace": bool(trace),
            "dataflow_steps": trace_steps,
            "evidence": {
                "rule_id": check_id,
                "cwe": cwe,
                "file": rel_path,
                "line": start_line,
                "end_line": end_line,
                "snippet": str(extra.get("lines") or "")[:500],
                "owasp": metadata.get("owasp"),
            },
        })

    return findings


def run_semgrep_scan(
    target: Union[str, Path],
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Run Semgrep against a directory or zip archive.

    Args:
        target: Filesystem path to a directory, source file, or .zip archive.
        config: Optional overrides:
            - ``ruleset`` / ``config``: Semgrep ``--config`` value (default:
              built-in ``python_injection.yml``, else ``auto``).
            - ``timeout_seconds``: wall-clock timeout for the subprocess
              (default 180).
            - ``semgrep_timeout``: per-rule timeout passed to Semgrep
              (default 120).
            - ``extra_args``: additional CLI args (list of str).

    Returns:
        Dict with ``available``, and on success ``findings`` (precision rules),
        ``audit_findings`` (review-prompt rules), ``files_scanned``, ``errors``,
        ``engine``. When unavailable: ``available: false`` +
        ``reason``.
    """
    config = config or {}
    probe = semgrep_available()
    if not probe.get("available"):
        return {
            "available": False,
            "reason": probe.get("reason", "semgrep unavailable"),
            "findings": [],
            "engine": "semgrep",
        }

    cmd_prefix = probe.get("cmd_prefix") or [probe["binary"]]
    ruleset = config.get("ruleset") or config.get("config")
    if not ruleset:
        builtin = _builtin_rules_path()
        ruleset = str(builtin) if builtin else "auto"
    # Normalize to a list so multiple registry rulesets each become a
    # separate `--config` flag (Semgrep unions them).
    rulesets = ruleset if isinstance(ruleset, (list, tuple)) else [ruleset]
    rulesets = [str(r) for r in rulesets if str(r).strip()] or ["auto"]
    config_args: List[str] = []
    for r in rulesets:
        config_args.extend(["--config", r])

    timeout_seconds = float(config.get("timeout_seconds", 180.0))
    rule_timeout = str(int(config.get("semgrep_timeout", 120)))
    extra_args = list(config.get("extra_args") or [])

    extract_dir: Optional[Path] = None
    created_extract = False
    try:
        target_path = Path(target)
        if target_path.is_file() and target_path.suffix.lower() == ".zip":
            extract_dir = Path(tempfile.mkdtemp(prefix="siorf-semgrep-"))
            created_extract = True
            scan_root = _resolve_scan_root(target_path, extract_dir=extract_dir)
        else:
            scan_root = _resolve_scan_root(target_path)

        cmd = [
            *cmd_prefix,
            *config_args,
            "--json",
            "--quiet",
            "--timeout", rule_timeout,
            *extra_args,
            str(scan_root),
        ]

        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "available": True,
                "engine": "semgrep",
                "findings": [],
                "error": f"semgrep timed out after {timeout_seconds}s",
                "files_scanned": 0,
            }
        except FileNotFoundError:
            return {
                "available": False,
                "reason": "semgrep binary disappeared from PATH during invocation",
                "findings": [],
                "engine": "semgrep",
            }

        # Semgrep exits 0 (clean) or 1 (findings); other codes are hard errors.
        if completed.returncode not in (0, 1):
            stderr_snip = (completed.stderr or "")[:500]
            logger.warning("semgrep exited %s: %s", completed.returncode, stderr_snip)
            return {
                "available": True,
                "engine": "semgrep",
                "findings": [],
                "error": f"semgrep exit {completed.returncode}: {stderr_snip}",
                "files_scanned": 0,
            }

        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            return {
                "available": True,
                "engine": "semgrep",
                "findings": [],
                "error": f"semgrep produced non-JSON output: {exc}",
                "files_scanned": 0,
            }

        findings = _parse_semgrep_results(payload, scan_root)
        paths_info = payload.get("paths") or {}
        return {
            "available": True,
            "engine": "semgrep",
            "ruleset": rulesets,
            "findings": [f for f in findings if not f["audit"]],
            "audit_findings": [f for f in findings if f["audit"]],
            "files_scanned": len(paths_info.get("scanned") or []),
            "files_skipped": len(paths_info.get("skipped") or []),
            "errors": payload.get("errors") or [],
        }
    finally:
        if created_extract and extract_dir is not None:
            shutil.rmtree(extract_dir, ignore_errors=True)
