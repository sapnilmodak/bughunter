"""sqlmap adapter for the SIORF web scanner.

Runs sqlmap (the industry-standard SQL-injection tool: deep technique coverage,
tamper/WAF-bypass, DBMS fingerprinting) against a URL and normalizes confirmed
injection points into SIORF findings. Each finding ships a manually
reproducible PoC: the exact sqlmap command plus the injection type/payload, so
a human can re-run it and confirm.

Degrades gracefully when the `sqlmap` CLI is absent.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_PARAM_RE = re.compile(r"^Parameter:\s*(.+)$")
_TYPE_RE = re.compile(r"^\s*Type:\s*(.+)$")
_TITLE_RE = re.compile(r"^\s*Title:\s*(.+)$")
_PAYLOAD_RE = re.compile(r"^\s*Payload:\s*(.+)$")


def sqlmap_available() -> Dict[str, Any]:
    binary = shutil.which("sqlmap")
    if not binary:
        return {"available": False, "reason": "sqlmap CLI not found on PATH"}
    try:
        p = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"sqlmap not runnable: {exc}"}
    return {"available": True, "binary": binary, "version": (p.stdout or "").strip()}


def _parse_injections(stdout: str) -> List[Dict[str, Any]]:
    """Parse sqlmap's human output into one record per injectable parameter."""
    injections: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for line in stdout.splitlines():
        m = _PARAM_RE.match(line.strip())
        if m:
            if current:
                injections.append(current)
            current = {"parameter": m.group(1).strip(), "types": []}
            continue
        if current is None:
            continue
        mt = _TYPE_RE.match(line)
        if mt:
            current["types"].append({"type": mt.group(1).strip()})
            continue
        if current["types"]:
            mtitle = _TITLE_RE.match(line)
            if mtitle:
                current["types"][-1]["title"] = mtitle.group(1).strip()
            mpay = _PAYLOAD_RE.match(line)
            if mpay:
                current["types"][-1]["payload"] = mpay.group(1).strip()
    if current:
        injections.append(current)
    return injections


def run_sqlmap_scan(target_url: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run sqlmap against a URL and return normalized findings with PoC."""
    config = config or {}
    probe = sqlmap_available()
    if not probe.get("available"):
        return {"available": False, "reason": probe.get("reason", "sqlmap unavailable"), "findings": [], "engine": "sqlmap"}

    binary = probe["binary"]
    level = str(int(config.get("level", 1)))
    risk = str(int(config.get("risk", 1)))
    timeout_seconds = float(config.get("timeout_seconds", 900.0))
    out_dir = tempfile.mkdtemp(prefix="siorf-sqlmap-")
    base_cmd = [
        binary, "-u", target_url, "--batch", "--disable-coloring",
        "--flush-session", "--level", level, "--risk", risk,
        "--random-agent", f"--output-dir={out_dir}",
        "--answers=redirect=Y,crack=N,dict=N",
    ]
    if config.get("crawl"):
        base_cmd.extend(["--crawl", str(int(config["crawl"]))])
    if config.get("tamper"):
        base_cmd.extend(["--tamper", str(config["tamper"])])
    extra = config.get("extra_args") or []
    base_cmd.extend([str(a) for a in extra])

    try:
        completed = subprocess.run(base_cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False)
    except subprocess.TimeoutExpired:
        return {"available": True, "engine": "sqlmap", "findings": [], "error": f"sqlmap timed out after {timeout_seconds}s"}
    except FileNotFoundError:
        return {"available": False, "reason": "sqlmap disappeared during invocation", "findings": [], "engine": "sqlmap"}
    finally:
        try:
            shutil.rmtree(out_dir, ignore_errors=True)
        except OSError:
            pass

    stdout = completed.stdout or ""
    vulnerable = "the following injection point" in stdout.lower() or "is vulnerable" in stdout.lower()
    injections = _parse_injections(stdout) if vulnerable else []
    # The exact command a human re-runs to confirm (redacted of output-dir).
    repro_cmd = " ".join([binary, "-u", target_url, "--batch", "--level", level, "--risk", risk, "--random-agent"])

    findings: List[Dict[str, Any]] = []
    for inj in injections:
        types = inj.get("types") or []
        titles = ", ".join(t.get("title", t.get("type", "")) for t in types)
        payload = next((t.get("payload") for t in types if t.get("payload")), "")
        findings.append({
            "rule_id": "sql_injection",
            "name": f"SQL injection in parameter '{inj.get('parameter')}'",
            "severity": "critical",
            "cwe": "CWE-89",
            "parameter": inj.get("parameter"),
            "injection_types": types,
            "description": f"sqlmap confirmed SQL injection in '{inj.get('parameter')}' ({titles}).",
            "engine": "sqlmap",
            "remediation": "Use parameterized queries/prepared statements; never build SQL from untrusted input. Apply least-privilege DB accounts.",
            "poc": {
                "summary": f"sqlmap confirmed injection in '{inj.get('parameter')}'.",
                "confirm": [repro_cmd],
                "expected": "sqlmap reports 'the following injection point(s)' for this parameter - the same payload reproduces it.",
                "payload": payload,
                "manual_steps": [
                    "1. Run the sqlmap command below from an authorized host.",
                    "2. Confirm sqlmap reports the injection point + type.",
                    f"3. (Optional) Prove data access safely: append --banner or --current-user to the command.",
                ],
                "exploit": [f"{repro_cmd} --banner --current-user --current-db  # AUTHORIZED: proves DB access, read-only"],
                "destructive": False,
            },
        })

    return {
        "available": True,
        "engine": "sqlmap",
        "version": probe.get("version"),
        "vulnerable": vulnerable,
        "findings": findings,
        "stderr": (completed.stderr or "")[:400] if completed.returncode not in (0, 1) else "",
    }
