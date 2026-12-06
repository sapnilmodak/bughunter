"""Nuclei adapter for the SIORF web scanner.

Runs ProjectDiscovery's nuclei (9000+ maintained templates: CVEs going back
years, misconfigurations, exposures, default-creds, takeovers) against a URL
and normalizes each match into a SIORF finding that carries a *manually
reproducible* proof-of-concept - including the exact `curl` command nuclei
itself emits, plus the matched request/response - so a human can confirm the
bug by hand and paste a PoC straight into a bug-bounty report.

Degrades gracefully: if the `nuclei` binary is absent it returns
``{available: False, reason: ...}`` and the homegrown engines continue.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_SEV_MAP = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical", "unknown": "info"}

# Where the nuclei templates live. Default is under the persistent SIORF
# storage volume (/app/storage/...), NOT nuclei's own $HOME/nuclei-templates:
# the home dir is baked into the image and wiped on every container recreate,
# so templates downloaded there vanish on the next deploy and scans silently
# fall back to "0 templates matched" - which is exactly the "scan finds
# nothing big" bug this adapter exists to avoid. The storage volume survives
# recreates, so templates provisioned once stay put.
_DEFAULT_TEMPLATES_DIR = "/app/storage/nuclei-templates"


def _templates_dir() -> str:
    return os.getenv("SIORF_NUCLEI_TEMPLATES_DIR", _DEFAULT_TEMPLATES_DIR)


def _count_templates(path: str) -> int:
    p = Path(path)
    if not p.is_dir():
        return 0
    n = 0
    for _ in p.rglob("*.yaml"):
        n += 1
        if n >= 1:  # we only need "non-empty"; stop counting cheaply past a point
            # keep counting a little for observability but cap the walk cost
            if n >= 200:
                break
    return n


def ensure_nuclei_templates(binary: Optional[str] = None, timeout_seconds: float = 600.0) -> Dict[str, Any]:
    """Guarantee a usable nuclei template set under the persistent storage dir.

    Returns ``{"dir": <path>, "count": <int>, "provisioned": <bool>, ...}``.
    If the directory is already populated this is a cheap no-op. If it is empty
    and auto-provisioning is not disabled, it runs ``nuclei -update-templates``
    into that directory (best-effort, non-fatal) so the first scan after a
    fresh deploy already has the full template set instead of none.
    """
    tdir = _templates_dir()
    count = _count_templates(tdir)
    if count > 0:
        return {"dir": tdir, "count": count, "provisioned": False, "available": True}

    if str(os.getenv("SIORF_NUCLEI_AUTO_UPDATE", "true")).lower() == "false":
        return {"dir": tdir, "count": 0, "provisioned": False, "available": False,
                "reason": "templates dir empty and auto-update disabled"}

    binary = binary or shutil.which("nuclei")
    if not binary:
        return {"dir": tdir, "count": 0, "provisioned": False, "available": False,
                "reason": "nuclei binary not found on PATH"}

    try:
        Path(tdir).mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [binary, "-update-templates", "-update-template-dir", tdir, "-disable-update-check", "-no-color"],
            capture_output=True, text=True, timeout=timeout_seconds, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("nuclei template provisioning failed: %s", exc)
        return {"dir": tdir, "count": _count_templates(tdir), "provisioned": False,
                "available": False, "reason": f"template download failed: {exc}"}

    count = _count_templates(tdir)
    return {"dir": tdir, "count": count, "provisioned": count > 0, "available": count > 0}


def nuclei_available() -> Dict[str, Any]:
    binary = shutil.which("nuclei")
    if not binary:
        return {"available": False, "reason": "nuclei binary not found on PATH"}
    try:
        p = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"nuclei not runnable: {exc}"}
    ver = (p.stderr or p.stdout or "").strip().splitlines()[-1] if (p.stderr or p.stdout) else ""
    return {"available": True, "binary": binary, "version": ver}


def _finding_from_line(obj: Dict[str, Any]) -> Dict[str, Any]:
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    classif = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    sev = _SEV_MAP.get(str(info.get("severity") or "info").lower(), "info")
    cve = classif.get("cve-id") or []
    cwe = classif.get("cwe-id") or []
    if isinstance(cve, list):
        cve = cve[0] if cve else ""
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else ""
    matched = obj.get("matched-at") or obj.get("host") or ""
    curl_cmd = obj.get("curl-command") or ""
    request = obj.get("request") or ""
    response = (obj.get("response") or "")[:1500]
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]

    return {
        "rule_id": str(obj.get("template-id") or "nuclei"),
        "name": str(info.get("name") or obj.get("template-id") or ""),
        "severity": sev,
        "cve": str(cve or ""),
        "cwe": (f"CWE-{cwe}" if str(cwe).isdigit() else str(cwe or "")),
        "cvss": classif.get("cvss-score"),
        "category": (info.get("tags") or ["nuclei"])[0] if isinstance(info.get("tags"), list) else "nuclei",
        "tags": info.get("tags") or [],
        "matched_at": str(matched),
        "description": str(info.get("description") or info.get("name") or ""),
        "references": [str(r) for r in refs][:8],
        "remediation": str(info.get("remediation") or ""),
        "engine": "nuclei",
        "template_url": str(obj.get("template-url") or ""),
        "extracted": obj.get("extracted-results") or [],
        # Manually reproducible PoC: nuclei's own curl command + evidence.
        "poc": {
            "summary": f"nuclei template '{obj.get('template-id')}' matched at {matched}.",
            "confirm": [c for c in [curl_cmd] if c] or [f"nuclei -u {matched} -id {obj.get('template-id')} -v"],
            "expected": "The request returns the matcher condition (status/word/regex/dsl) that the template asserts - re-running the curl reproduces it.",
            "request": request[:1500],
            "response": response,
            "manual_steps": [
                "1. Run the curl command below (or the nuclei -id re-run) from an authorized host.",
                "2. Confirm the response matches what the template asserts (see 'expected').",
                "3. Capture request+response as PoC evidence for the report.",
            ],
            "exploit": [],
            "destructive": False,
        },
    }


def run_nuclei_scan(target_url: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run nuclei against a single URL and return normalized findings w/ PoC."""
    config = config or {}
    probe = nuclei_available()
    if not probe.get("available"):
        return {"available": False, "reason": probe.get("reason", "nuclei unavailable"), "findings": [], "engine": "nuclei"}

    binary = probe["binary"]
    timeout_seconds = float(config.get("timeout_seconds", 1800.0))
    severities = config.get("severity") or "low,medium,high,critical"
    rate_limit = str(int(config.get("rate_limit", 150)))

    # Make sure templates actually exist before scanning. Without this the
    # binary runs with zero templates and every scan reports "no template
    # matched" - the silent "scan finds nothing big" failure. Provision into
    # the persistent storage dir (survives container recreate) and point the
    # scan at it explicitly with -t so we never depend on nuclei's own
    # recreate-wiped $HOME/nuclei-templates default.
    templates = ensure_nuclei_templates(binary)
    tdir = templates.get("dir")

    cmd = [
        binary, "-u", target_url, "-jsonl", "-silent", "-no-color",
        "-irr",                      # include request/response in output
        "-severity", str(severities),
        "-rate-limit", rate_limit,
        "-timeout", str(int(config.get("http_timeout", 10))),
        "-disable-update-check",
    ]
    if templates.get("count"):
        cmd.extend(["-t", str(tdir)])
    tags = config.get("tags")
    if tags:
        cmd.extend(["-tags", str(tags)])
    extra = config.get("extra_args") or []
    cmd.extend([str(a) for a in extra])

    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False)
    except subprocess.TimeoutExpired:
        return {"available": True, "engine": "nuclei", "findings": [], "error": f"nuclei timed out after {timeout_seconds}s"}
    except FileNotFoundError:
        return {"available": False, "reason": "nuclei disappeared during invocation", "findings": [], "engine": "nuclei"}

    findings: List[Dict[str, Any]] = []
    for line in (completed.stdout or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            findings.append(_finding_from_line(obj))
        except Exception as exc:  # noqa: BLE001
            logger.debug("nuclei line parse failed: %s", exc)

    return {
        "available": True,
        "engine": "nuclei",
        "version": probe.get("version"),
        "findings": findings,
        "templates_matched": len(findings),
        "templates_dir": tdir,
        "templates_loaded": templates.get("count", 0),
        "templates_warning": (
            "" if templates.get("count")
            else "nuclei ran with ZERO templates - detection disabled; "
                 "check SIORF_NUCLEI_TEMPLATES_DIR / egress for -update-templates"
        ),
        "stderr": (completed.stderr or "")[:400] if completed.returncode not in (0, 1) else "",
    }
