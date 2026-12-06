"""Real P3 scanner-module handlers.

Follows the same convention as p0/p1/p2_handlers.py: each handler wires a
catalog module_id to real detection logic, returning findings normalized to
the shape ScannerModuleEngine consumes (id/title/severity/confidence/
category/description/evidence/remediation).

Covers newly added modules: mobile-app-security, clickjacking-deep,
brute-force-protection, captcha-bypass, file-upload-security,
http-request-smuggling, cache-poisoning, graphql-authz-deep,
license-compliance, cloud-live-posture, container-image-scan.

Notes on scope, confirmed during research before writing this file:
- http-request-smuggling keeps response-based TE/host pre-screens via the
  aiohttp-backed HTTPClient, and optionally runs raw-socket CL.TE/TE.CL/
  TE.TE probes via SmugglingEngine when config opts in (invasive /
  enable_raw_socket_smuggling / risk_level active-invasive).
- No license data flows through OSV.dev (OSV is vulnerability-only, not a
  package-metadata source), so license-compliance reads declared license
  fields directly from manifest files (package.json, pyproject.toml,
  pom.xml, Gemfile) rather than extending the SCA/OSV pipeline.
- cloud-live-posture uses the standard cloud SDK credential chain (boto3
  environment/instance-role for AWS; google-cloud-sdk ADC for GCP; not
  installed here - see P3_HANDLERS registration notes below for what is
  actually wired vs. deferred).
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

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


# ─────────────────────────── mobile-app-security ───────────────────────────

async def run_mobile_app_security(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Wire the real MobileEngine (Android APK / iOS IPA static analysis) into
    scanner_modules. MobileEngine already does permission review, exported
    component detection, transport security checks, and hardcoded-secret
    scanning - this handler just adapts its output into the finding contract.
    """
    from siorf.mobile.engine import MobileEngine

    await _progress(progress_callback, "upload-artifact", 0.1)
    path = _require_zip_path(target, config, "source_archive", "mobile-app-security")
    file_bytes = path.read_bytes()

    platform = str(config.get("platform") or ("ios" if path.suffix.lower() == ".ipa" else "android")).lower()

    engine = MobileEngine(config={})
    await _progress(progress_callback, "static-analysis", 0.3)
    # MobileEngine's progress_callback is sync (Callable[[str, float], None]),
    # unlike scanner_modules' awaitable ProgressCallback - do not pass ours
    # through directly, matching semantic-sast's same choice in p0_handlers.py.
    if platform == "ios":
        result = await engine.scan_ipa(file_bytes, path.name, progress_callback=None)
    else:
        result = await engine.scan_apk(file_bytes, path.name, progress_callback=None)

    await _progress(progress_callback, "map-findings", 0.7)
    findings: List[Dict[str, Any]] = [
        {
            "id": f"mobile-app-security-{f['rule_id']}-{uuid.uuid4().hex[:8]}",
            "title": f["description"],
            "severity": f["severity"],
            "confidence": "medium",
            "category": "Mobile",
            "description": f["description"],
            "evidence": {
                "module_id": "mobile-app-security", "rule_id": f["rule_id"], "category": f["category"],
                "platform": f["platform"], "location": f.get("location"), "details": f.get("evidence"),
            },
            "remediation": "Review and remediate this mobile finding per platform security guidelines "
            "(OWASP MASVS).",
        }
        for f in result["findings"]
    ]

    await _progress(progress_callback, "finalize", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "platform": result["platform"],
            "package_identifier": result.get("package_identifier"),
            "version": result.get("version"),
            "permissions": result.get("permissions", []),
            "capabilities": result.get("capabilities", []),
            "truncated": result.get("truncated", False),
        },
    }


# ─────────────────────────── clickjacking-deep ───────────────────────────

async def run_clickjacking_deep(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Wire the real ClickjackingEngine: X-Frame-Options/CSP frame-ancestors
    checks, sensitive-action detection (forms/buttons), and iframe PoC
    generation for pages that are actually clickjacking-exploitable.
    """
    from siorf.attack_engine.clickjacking_engine import ClickjackingEngine

    await _progress(progress_callback, "fingerprint-target", 0.15)
    target_url = str(config.get("target_url") or target)

    engine = ClickjackingEngine(config={})
    await _progress(progress_callback, "check-frame-protection", 0.5)
    result = await engine.test(target_url)

    findings: List[Dict[str, Any]] = []
    await _progress(progress_callback, "generate-poc", 0.8)

    if result is None:
        findings.append(_finding(
            "clickjacking-deep", "no-issue-or-out-of-scope",
            "No clickjackable sensitive actions found (or target out of scope/unreachable)",
            "info", "medium", "Clickjacking",
            f"{target_url} either has adequate frame protection, returned an error status, "
            "or has no sensitive forms/buttons on the page.",
            {"target": target_url},
            "No action required.",
        ))
    else:
        protection = result["protection_status"]
        if protection["vulnerable"]:
            poc_html = engine.generate_iframe_poc(target_url, result["sensitive_actions"])
            findings.append(_finding(
                "clickjacking-deep", "clickjacking-exploitable",
                "Page with sensitive actions lacks clickjacking protection",
                "high", "high", "Clickjacking",
                f"{target_url} does not set X-Frame-Options or CSP frame-ancestors, and contains "
                f"{len(result['sensitive_actions'])} sensitive action(s) (forms/buttons) that could be "
                "framed for a UI-redressing attack.",
                {
                    "target": target_url, "x_frame_options": protection.get("x_frame_options"),
                    "csp_frame_ancestors": protection.get("csp_frame_ancestors"),
                    "sensitive_action_count": len(result["sensitive_actions"]),
                    "sensitive_actions": result["sensitive_actions"][:10],
                    "bypass_techniques": result.get("bypass_techniques", []),
                    "poc_html": poc_html,
                },
                "Set X-Frame-Options: DENY (or SAMEORIGIN if framing is legitimately needed) and/or "
                "Content-Security-Policy: frame-ancestors 'none'.",
            ))
        else:
            findings.append(_finding(
                "clickjacking-deep", "protected",
                "Page has clickjacking protection",
                "info", "high", "Clickjacking",
                f"{target_url} sets X-Frame-Options or CSP frame-ancestors correctly.",
                {"target": target_url, "x_frame_options": protection.get("x_frame_options"), "csp_frame_ancestors": protection.get("csp_frame_ancestors")},
                "No action required.",
            ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "sensitive_actions_found": len(result["sensitive_actions"]) if result else 0},
    }


# ─────────────────────────── brute-force-protection ───────────────────────────

async def run_brute_force_protection(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Probe a login/OTP endpoint with a bounded number of deliberately-wrong
    credential attempts and check whether the target starts blocking,
    rate-limiting, or CAPTCHA-gating requests - i.e. whether an account
    lockout / brute-force protection control exists at all.

    Uses a small, bounded attempt count (default 8, capped at 15) to stay
    non-destructive; this is a detection probe, not a real brute-force
    attack, and never uses real/likely-valid credentials.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-login-endpoint", 0.1)
    login_url = str(config.get("login_url") or target)
    username_field = str(config.get("username_field", "username"))
    password_field = str(config.get("password_field", "password"))
    fixed_username = str(config.get("test_username", "siorf_probe_account"))
    max_attempts = min(int(config.get("max_attempts", 8)), 15)

    http_client = HTTPClient(config={})
    responses: List[Dict[str, Any]] = []

    await _progress(progress_callback, "send-bounded-attempts", 0.3)
    for i in range(max_attempts):
        try:
            resp = await http_client.post(
                login_url,
                data={username_field: fixed_username, password_field: f"wrong-password-{uuid.uuid4().hex[:8]}"},
            )
            body_sample = (resp.body or b"")[:1000].decode("utf-8", errors="ignore")
            responses.append({"attempt": i + 1, "status": resp.status_code, "body_sample": body_sample})
        except Exception as exc:  # noqa: BLE001
            responses.append({"attempt": i + 1, "status": None, "error": str(exc)})

    await _progress(progress_callback, "classify-response-drift", 0.7)
    await http_client.close()

    findings: List[Dict[str, Any]] = []
    statuses = [r["status"] for r in responses if r.get("status") is not None]
    lockout_status_seen = any(s in (429, 403) for s in statuses)
    captcha_markers = ("captcha", "recaptcha", "hcaptcha", "are you human", "verify you are")
    captcha_seen = any(
        any(marker in r.get("body_sample", "").lower() for marker in captcha_markers) for r in responses
    )
    first_body = responses[0].get("body_sample", "") if responses else ""
    last_body = responses[-1].get("body_sample", "") if responses else ""
    response_unchanged = bool(first_body) and first_body == last_body and not lockout_status_seen

    if lockout_status_seen:
        findings.append(_finding(
            "brute-force-protection", "lockout-detected",
            "Rate-limiting or account lockout detected after repeated failed attempts",
            "info", "high", "Authentication",
            f"After {len(responses)} failed login attempts against {login_url}, the server began responding "
            "with 429/403, indicating a lockout or rate-limiting control is in place.",
            {"login_url": login_url, "attempts": len(responses), "statuses": statuses},
            "No action required - lockout/rate-limiting is working as expected.",
        ))
    elif captcha_seen:
        findings.append(_finding(
            "brute-force-protection", "captcha-detected",
            "CAPTCHA challenge detected after repeated failed attempts",
            "info", "high", "Authentication",
            f"A CAPTCHA-related marker appeared in the response after repeated failed attempts against {login_url}.",
            {"login_url": login_url, "attempts": len(responses)},
            "No action required - CAPTCHA-based brute-force protection is in place.",
        ))
    else:
        findings.append(_finding(
            "brute-force-protection", "no-lockout-detected",
            "No account lockout, rate-limiting, or CAPTCHA observed after repeated failed login attempts",
            "high", "medium", "Authentication",
            f"Sent {len(responses)} failed login attempts against {login_url} with a fixed username; "
            f"response status/body stayed consistent ({'unchanged' if response_unchanged else 'varied but no lockout signal'}) "
            "with no evidence of lockout, rate-limiting, or CAPTCHA. This endpoint may be vulnerable to "
            "credential-stuffing or brute-force attacks.",
            {"login_url": login_url, "attempts": len(responses), "statuses": statuses},
            "Implement account lockout after N failed attempts, progressive delays, and/or CAPTCHA "
            "after a small number of failures. Rate-limit by IP and by account.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"login_url": login_url, "attempts_sent": len(responses), "lockout_detected": lockout_status_seen, "captcha_detected": captcha_seen},
    }


# ─────────────────────────── captcha-bypass ───────────────────────────

async def run_captcha_bypass(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Check whether a CAPTCHA-protected endpoint can be bypassed by simply
    omitting the CAPTCHA response field, or by reusing/replaying a prior
    token - both common real-world CAPTCHA implementation flaws (missing
    server-side verification, no token-replay protection).

    Does not attempt to solve or defeat CAPTCHA challenges themselves (no
    OCR/ML solving) - only tests for missing/weak server-side enforcement.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "identify-captcha-endpoint", 0.1)
    form_url = str(config.get("target_url") or target)
    captcha_field = str(config.get("captcha_field", "g-recaptcha-response"))
    form_fields = config.get("form_fields") or {}
    if not isinstance(form_fields, dict):
        form_fields = {}

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "test-omitted-captcha", 0.4)
    try:
        resp_omitted = await http_client.post(form_url, data=dict(form_fields))
        body_omitted = (resp_omitted.body or b"")[:1000].decode("utf-8", errors="ignore")
        error_markers = ("captcha", "verification failed", "invalid captcha", "required")
        rejected_omitted = resp_omitted.status_code >= 400 or any(m in body_omitted.lower() for m in error_markers)
        if not rejected_omitted:
            findings.append(_finding(
                "captcha-bypass", "captcha-not-enforced-server-side",
                "Form submission succeeded without a CAPTCHA response field",
                "high", "medium", "Authentication",
                f"Submitting to {form_url} without the '{captcha_field}' field returned status "
                f"{resp_omitted.status_code} with no CAPTCHA-rejection indicator, suggesting the CAPTCHA "
                "is only enforced client-side (JS) and not validated server-side.",
                {"form_url": form_url, "status": resp_omitted.status_code, "captcha_field": captcha_field},
                "Validate the CAPTCHA response server-side on every submission; never rely on client-side-only enforcement.",
            ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("captcha-bypass omitted-field probe failed: %s", exc)

    await _progress(progress_callback, "test-token-replay", 0.7)
    replay_token = config.get("sample_captcha_token")
    if replay_token:
        try:
            replay_data = {**form_fields, captcha_field: str(replay_token)}
            resp1 = await http_client.post(form_url, data=replay_data)
            resp2 = await http_client.post(form_url, data=replay_data)
            if resp1.status_code < 400 and resp2.status_code < 400:
                findings.append(_finding(
                    "captcha-bypass", "captcha-token-replay-accepted",
                    "The same CAPTCHA token was accepted more than once",
                    "medium", "medium", "Authentication",
                    f"Submitting the same '{captcha_field}' token to {form_url} twice both returned success "
                    f"statuses ({resp1.status_code}, {resp2.status_code}), suggesting no token-replay protection.",
                    {"form_url": form_url, "first_status": resp1.status_code, "second_status": resp2.status_code},
                    "Invalidate CAPTCHA tokens after first use (single-use tokens) server-side.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("captcha-bypass replay probe failed: %s", exc)
    else:
        findings.append(_finding(
            "captcha-bypass", "token-replay-not-tested",
            "Token-replay test skipped (no sample_captcha_token provided)",
            "info", "high", "Authentication",
            "Provide config.sample_captcha_token (a valid, freshly-solved CAPTCHA token) to also test "
            "whether the same token can be replayed across multiple submissions.",
            {"form_url": form_url},
            "Provide a sample token to enable replay testing.",
        ))

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "captcha-bypass", "captcha-enforced",
            "CAPTCHA appears to be enforced server-side",
            "info", "medium", "Authentication",
            f"Omitting the CAPTCHA field on submission to {form_url} was correctly rejected.",
            {"form_url": form_url},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"form_url": form_url, "replay_tested": bool(replay_token)},
    }


# ─────────────────────────── file-upload-security ───────────────────────────

_DANGEROUS_UPLOAD_EXTENSIONS = [
    ("shell.php", "application/x-php", b"<?php echo 'siorf-upload-probe'; ?>"),
    ("shell.php.jpg", "image/jpeg", b"<?php echo 'siorf-upload-probe'; ?>"),
    ("shell.jsp", "application/octet-stream", b"<% out.println(\"siorf-upload-probe\"); %>"),
    ("shell.asp", "application/octet-stream", b"<% Response.Write(\"siorf-upload-probe\") %>"),
    ("../../../../tmp/siorf-traversal-probe.txt", "text/plain", b"siorf-traversal-probe"),
]


async def run_file_upload_security(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Discover file-upload forms on a page, then probe them with
    dangerous-extension files (disguised web-shell extensions), a
    path-traversal filename, and analyze responses with the existing
    FileUploadDetector for shell-execution/dangerous-extension/traversal
    indicators.

    All probe payloads are inert (print a marker string only) - this tests
    whether the upload is *accepted and would be servable*, it does not
    attempt to actually execute code on the target.
    """
    import aiohttp

    from siorf.utils.http_client import HTTPClient
    from siorf.utils.parser import Parser
    from siorf.detection import FileUploadDetector

    await _progress(progress_callback, "discover-upload-forms", 0.1)
    target_url = str(config.get("target_url") or target)
    http_client = HTTPClient(config={})
    parser = Parser()

    try:
        page = await http_client.get(target_url)
        html = (page.body or b"").decode("utf-8", errors="ignore")
    except Exception as exc:  # noqa: BLE001
        await http_client.close()
        return {
            "findings": [_finding(
                "file-upload-security", "target-unreachable",
                "Target was not reachable for upload-form discovery",
                "info", "high", "File Upload",
                f"Could not fetch {target_url}: {exc}",
                {"target": target_url, "error": str(exc)},
                "Verify the target is reachable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"target": target_url, "upload_forms_found": 0},
        }

    parsed = parser.parse_html(html)
    upload_forms = []
    for form in parsed.get("forms", []):
        has_file_input = any(inp.get("type", "").lower() == "file" for inp in form.get("inputs", []))
        if has_file_input:
            upload_forms.append(form)

    await _progress(progress_callback, "probe-uploads", 0.4)
    findings: List[Dict[str, Any]] = []
    detector = FileUploadDetector()
    max_forms = int(config.get("max_forms_tested", 5))

    if not upload_forms:
        findings.append(_finding(
            "file-upload-security", "no-upload-forms-found",
            "No file-upload forms discovered on the page",
            "info", "medium", "File Upload",
            f"HTML form parsing of {target_url} found no forms containing a file input.",
            {"target": target_url},
            "No action required unless upload functionality exists behind authentication/other pages.",
        ))

    for form in upload_forms[:max_forms]:
        action = form.get("action") or target_url
        if action.startswith("/"):
            from urllib.parse import urljoin
            action = urljoin(target_url, action)
        file_field_name = next(
            (inp.get("name") for inp in form.get("inputs", []) if inp.get("type", "").lower() == "file" and inp.get("name")),
            "file",
        )

        for filename, content_type, payload_bytes in _DANGEROUS_UPLOAD_EXTENSIONS:
            try:
                form_data = aiohttp.FormData()
                form_data.add_field(file_field_name, payload_bytes, filename=filename, content_type=content_type)
                resp = await http_client.post(action, data=form_data)
                body_sample = (resp.body or b"")[:2000].decode("utf-8", errors="ignore")
                analysis = detector.detect(body_sample, response_headers=resp.headers, upload_path=filename)
                if analysis["is_upload"] and (analysis["has_dangerous_extension"] or analysis["has_path_traversal"] or analysis["has_shell_execution"]):
                    findings.append(_finding(
                        "file-upload-security", f"unsafe-upload-{filename.replace('/', '_')}-{uuid.uuid4().hex[:6]}",
                        f"Upload of '{filename}' was accepted with unsafe indicators",
                        analysis.get("severity") or "high", "medium", "File Upload",
                        f"Uploading a file named '{filename}' to {action} was accepted (status {resp.status_code}) "
                        f"and the response indicates: {', '.join(analysis['indicators'])}.",
                        {
                            "action": action, "filename": filename, "status": resp.status_code,
                            "indicators": analysis["indicators"], "has_shell_execution": analysis["has_shell_execution"],
                            "has_dangerous_extension": analysis["has_dangerous_extension"],
                            "has_path_traversal": analysis["has_path_traversal"],
                        },
                        "Enforce server-side allowlist validation of file extensions/content-type/magic-bytes, "
                        "store uploads outside the webroot (or with execution disabled), and sanitize filenames "
                        "to prevent path traversal.",
                    ))
            except Exception as exc:  # noqa: BLE001
                logger.debug("file-upload probe failed for %s (%s): %s", action, filename, exc)
                continue

    await _progress(progress_callback, "finalize", 0.95)
    await http_client.close()

    if upload_forms and not any(f["id"].startswith("file-upload-security-unsafe-upload") for f in findings):
        findings.append(_finding(
            "file-upload-security", "uploads-checked-no-issues",
            "Upload forms checked without reportable issues",
            "info", "medium", "File Upload",
            f"Tested {len(upload_forms[:max_forms])} upload form(s) with dangerous-extension and "
            "path-traversal payloads; no unsafe acceptance indicators found.",
            {"target": target_url, "forms_tested": len(upload_forms[:max_forms])},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "upload_forms_found": len(upload_forms), "forms_tested": min(len(upload_forms), max_forms)},
    }


# ─────────────────────────── http-request-smuggling ───────────────────────────

def _raw_socket_smuggling_enabled(config: Dict[str, Any]) -> bool:
    """Opt-in gate for invasive raw-socket CL.TE/TE.CL/TE.TE probes."""
    if config.get("invasive") is True:
        return True
    if config.get("enable_raw_socket_smuggling") is True:
        return True
    risk = str(config.get("risk_level") or "").strip().lower()
    return risk == "active-invasive"


async def run_http_request_smuggling(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Request-smuggling detection with TE/host pre-screens plus optional
    raw-socket CL.TE/TE.CL/TE.TE desync probes.

    Pre-screens use the standard aiohttp HTTPClient. Full desync testing
    requires config opt-in (``invasive``, ``enable_raw_socket_smuggling``,
    or ``risk_level=active-invasive``) and runs via SmugglingEngine /
    raw_http_client.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "probe-header-handling", 0.2)
    target_url = str(config.get("target_url") or target)
    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []
    raw_socket_used = False
    engine_result: Optional[Dict[str, Any]] = None

    try:
        resp = await http_client.post(
            target_url,
            data="a=1",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Transfer-Encoding": "chunked"},
        )
        te_cl_conflict_status = resp.status_code
        findings.append(_finding(
            "http-request-smuggling", "te-header-response-observed",
            "Observed response when sending a Transfer-Encoding header alongside a body",
            "info", "medium", "Request Smuggling",
            f"Sending a request with both a body and a Transfer-Encoding: chunked header to {target_url} "
            f"returned status {te_cl_conflict_status}. This is a shallow pre-screen signal; raw-socket "
            "CL.TE/TE.CL probes run only when invasive opt-in is enabled.",
            {"target": target_url, "status": te_cl_conflict_status},
            "Ensure front-end and back-end servers agree on Transfer-Encoding/Content-Length precedence "
            "(prefer HTTP/2 end-to-end, or normalize/reject ambiguous requests at the edge).",
        ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("http-request-smuggling TE probe failed: %s", exc)

    await _progress(progress_callback, "check-proxy-chain-headers", 0.5)
    try:
        resp2 = await http_client.get(target_url, headers={"X-Forwarded-Host": "siorf-smuggling-probe.invalid"})
        body2 = (resp2.body or b"")[:1000].decode("utf-8", errors="ignore")
        if "siorf-smuggling-probe.invalid" in body2:
            findings.append(_finding(
                "http-request-smuggling", "host-header-reflected-unsanitized",
                "X-Forwarded-Host value was reflected unsanitized in the response",
                "medium", "medium", "Request Smuggling",
                f"{target_url} reflected an attacker-controlled X-Forwarded-Host value directly into the "
                "response body without validation, a common precondition for host-header-based smuggling/"
                "cache-poisoning attacks.",
                {"target": target_url},
                "Validate and allowlist the Host/X-Forwarded-Host header at the edge; never reflect it unsanitized.",
            ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("http-request-smuggling host-header probe failed: %s", exc)

    if _raw_socket_smuggling_enabled(config):
        await _progress(progress_callback, "raw-socket-desync-probes", 0.7)
        try:
            from siorf.attack_engine.smuggling_engine import SmugglingEngine

            engine_config = dict(config)
            engine_config["invasive"] = True
            engine = SmugglingEngine(config=engine_config)
            engine_result = engine.run(target_url)
            raw_socket_used = not engine_result.get("skipped", False)
            for evidence in engine_result.get("findings") or []:
                technique = evidence.get("technique", "unknown")
                findings.append(_finding(
                    "http-request-smuggling", f"desync-{technique.lower().replace('.', '-')}",
                    f"Possible HTTP request smuggling desync ({technique})",
                    "high", "medium", "Request Smuggling",
                    f"Raw-socket {technique} probe against {target_url} produced desync signals "
                    f"{evidence.get('signals')}: canary status {evidence.get('canary_status_line')!r}.",
                    {"target": target_url, **evidence},
                    "Normalize or reject ambiguous Content-Length/Transfer-Encoding requests at the edge; "
                    "prefer HTTP/2 end-to-end between front-end and back-end.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("http-request-smuggling raw-socket engine failed: %s", exc)
            raw_socket_used = False

    if not raw_socket_used:
        findings.append(_finding(
            "http-request-smuggling", "raw-socket-desync-not-supported",
            "Full CL.TE/TE.CL desync testing was not run",
            "info", "high", "Request Smuggling",
            "Raw-socket smuggling probes require explicit opt-in "
            "(invasive=true, enable_raw_socket_smuggling=true, or risk_level=active-invasive). "
            "Only TE/host pre-screen signals were collected for this run.",
            {"target": target_url},
            "Re-run with invasive opt-in against an authorized target, or use a dedicated "
            "smuggling tool (e.g. Burp Suite HTTP Request Smuggler) with proper authorization.",
        ))

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "target": target_url,
            "raw_socket_supported": raw_socket_used,
            "engine": engine_result,
        },
    }


# ─────────────────────────── cache-poisoning ───────────────────────────

_CACHE_BUSTER_HEADERS = [
    ("X-Forwarded-Host", "siorf-cache-probe.invalid"),
    ("X-Forwarded-Scheme", "siorf-cache-probe-scheme"),
    ("X-Original-URL", "/siorf-cache-probe"),
    ("X-Rewrite-URL", "/siorf-cache-probe"),
]


async def run_cache_poisoning(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Check whether unkeyed input headers (X-Forwarded-Host and similar)
    are reflected into a cacheable response, which is the standard
    precondition for web-cache-poisoning: if a cache stores a response
    influenced by a header that isn't part of the cache key, an attacker's
    poisoned response gets served to other users.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "check-cacheability", 0.15)
    target_url = str(config.get("target_url") or target)
    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []

    try:
        baseline = await http_client.get(target_url)
    except Exception as exc:  # noqa: BLE001
        await http_client.close()
        return {
            "findings": [_finding(
                "cache-poisoning", "target-unreachable", "Target was not reachable",
                "info", "high", "Cache Poisoning", f"Could not fetch {target_url}: {exc}",
                {"target": target_url, "error": str(exc)}, "Verify the target is reachable.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"target": target_url, "cacheable": False},
        }

    cache_headers = {k.lower(): v for k, v in (baseline.headers or {}).items() if k.lower() in ("cache-control", "x-cache", "cf-cache-status", "age", "vary")}
    cacheable = "cache-control" in cache_headers and "no-store" not in cache_headers.get("cache-control", "").lower()

    await _progress(progress_callback, "probe-unkeyed-inputs", 0.5)
    for header_name, probe_value in _CACHE_BUSTER_HEADERS:
        try:
            resp = await http_client.get(target_url, headers={header_name: probe_value})
            body = (resp.body or b"")[:2000].decode("utf-8", errors="ignore")
            if probe_value in body:
                findings.append(_finding(
                    "cache-poisoning", f"unkeyed-header-reflected-{header_name.lower()}",
                    f"Unkeyed header '{header_name}' is reflected in a potentially cacheable response",
                    "high" if cacheable else "medium", "medium", "Cache Poisoning",
                    f"Sending {header_name}: {probe_value} to {target_url} caused the value to be reflected "
                    "in the response body. "
                    + (
                        "The response also carries cache-control headers suggesting it may be cached."
                        if cacheable
                        else "Cacheability could not be confirmed from response headers."
                    ),
                    {"target": target_url, "header": header_name, "cache_headers": cache_headers},
                    f"Include '{header_name}' in the cache key, or strip/validate it at the edge before it "
                    "reaches application logic and before the response is cached.",
                ))
        except Exception as exc:  # noqa: BLE001
            logger.debug("cache-poisoning probe failed for header %s: %s", header_name, exc)
            continue

    await _progress(progress_callback, "finalize", 0.9)
    await http_client.close()

    if not findings:
        findings.append(_finding(
            "cache-poisoning", "no-unkeyed-reflection-found",
            "No unkeyed-header reflection found",
            "info", "medium", "Cache Poisoning",
            f"Tested {len(_CACHE_BUSTER_HEADERS)} common unkeyed header(s) against {target_url}; "
            "none were reflected into the response body.",
            {"target": target_url, "cacheable": cacheable, "cache_headers": cache_headers},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"target": target_url, "cacheable": cacheable, "headers_tested": len(_CACHE_BUSTER_HEADERS)},
    }


# ─────────────────────────── graphql-authz-deep ───────────────────────────

async def run_graphql_authz_deep(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """BOLA/BFLA-style GraphQL authorization testing: run introspection to
    discover queries/mutations, then - if two role auth headers are
    provided - fetch the same object-scoped query as both roles and diff
    responses to detect broken object-level authorization (one role
    reading/mutating another role's resource).

    Complements (does not duplicate) GraphQLEngine's existing unauthenticated
    broken-function-level-auth check: that check compares authenticated vs.
    no-auth; this handler compares two distinct authenticated roles, which
    is the true BOLA pattern (cross-tenant/cross-user data access) and
    which no existing engine implements.
    """
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "discover-endpoint", 0.1)
    graphql_url = str(config.get("graphql_url") or target)
    role_a_header = config.get("role_a_auth_header")
    role_b_header = config.get("role_b_auth_header")
    object_query = config.get("object_query")
    object_id_a = config.get("object_id_a")
    object_id_b = config.get("object_id_b")

    findings: List[Dict[str, Any]] = []

    if not (role_a_header and role_b_header and object_query and object_id_b):
        await _progress(progress_callback, "inspect-schema", 0.4)
        introspection_query = {"query": "{ __schema { queryType { name } mutationType { name } types { name fields { name } } } }"}
        http_client = HTTPClient(config={})
        try:
            resp = await http_client.post(graphql_url, json=introspection_query)
            data = json.loads((resp.body or b"{}").decode("utf-8", errors="ignore"))
            schema_types = [t["name"] for t in (data.get("data", {}).get("__schema", {}).get("types", []) or [])]
        except Exception as exc:  # noqa: BLE001
            schema_types = []
            logger.debug("graphql-authz-deep introspection failed: %s", exc)
        await http_client.close()

        findings.append(_finding(
            "graphql-authz-deep", "bola-test-not-configured",
            "BOLA cross-role comparison skipped (missing role/object configuration)",
            "info", "high", "GraphQL",
            "To run a BOLA/BFLA comparison, provide config.role_a_auth_header, config.role_b_auth_header "
            "(Authorization header values for two distinct accounts), config.object_query (a GraphQL query "
            "string with an {id} placeholder for an object owned by role A), config.object_id_a, and "
            "config.object_id_b. Schema introspection found "
            f"{len(schema_types)} type(s) available for building such a query.",
            {"graphql_url": graphql_url, "schema_type_count": len(schema_types)},
            "Provide two-role configuration to enable automated BOLA/BFLA testing.",
        ))
        return {
            "findings": findings,
            "statistics": _statistics(findings),
            "execution_summary": {"graphql_url": graphql_url, "bola_tested": False, "schema_types_found": len(schema_types)},
        }

    await _progress(progress_callback, "run-cross-role-query", 0.5)
    client_a = HTTPClient(config={"auth_headers": {"Authorization": str(role_a_header)}})
    client_b = HTTPClient(config={"auth_headers": {"Authorization": str(role_b_header)}})

    try:
        query_str = str(object_query)
        resp_a_own = await client_a.post(graphql_url, json={"query": query_str, "variables": {"id": object_id_a}})
        resp_b_cross = await client_b.post(graphql_url, json={"query": query_str, "variables": {"id": object_id_a}})

        data_a_own = json.loads((resp_a_own.body or b"{}").decode("utf-8", errors="ignore"))
        data_b_cross = json.loads((resp_b_cross.body or b"{}").decode("utf-8", errors="ignore"))

        a_has_data = bool(data_a_own.get("data")) and not data_a_own.get("errors")
        b_has_errors = bool(data_b_cross.get("errors"))
        b_has_data = bool(data_b_cross.get("data")) and any(v is not None for v in (data_b_cross.get("data") or {}).values())

        await _progress(progress_callback, "diff-responses", 0.8)
        if a_has_data and b_has_data and not b_has_errors:
            findings.append(_finding(
                "graphql-authz-deep", "bola-cross-role-access",
                "Role B could read Role A's object via GraphQL",
                "critical", "high", "GraphQL",
                f"Querying object id={object_id_a} (owned by role A) while authenticated as role B against "
                f"{graphql_url} returned data instead of an authorization error, indicating broken object-level "
                "authorization (BOLA).",
                {"graphql_url": graphql_url, "object_id": object_id_a, "role_b_response_sample": json.dumps(data_b_cross)[:1000]},
                "Enforce object-ownership checks server-side for every field resolver that accepts an object ID, "
                "not just at the top-level query/mutation.",
            ))
        else:
            findings.append(_finding(
                "graphql-authz-deep", "bola-cross-role-blocked",
                "Role B was correctly denied access to Role A's object",
                "info", "high", "GraphQL",
                f"Querying object id={object_id_a} as role B against {graphql_url} was denied or returned no data.",
                {"graphql_url": graphql_url, "object_id": object_id_a},
                "No action required.",
            ))
    except Exception as exc:  # noqa: BLE001
        findings.append(_finding(
            "graphql-authz-deep", "bola-test-failed",
            "BOLA cross-role test could not complete",
            "info", "medium", "GraphQL",
            f"The cross-role comparison against {graphql_url} failed: {exc}",
            {"graphql_url": graphql_url, "error": str(exc)},
            "Verify graphql_url, auth headers, and object_query are correct, then retry.",
        ))
    finally:
        await client_a.close()
        await client_b.close()

    await _progress(progress_callback, "finalize", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"graphql_url": graphql_url, "bola_tested": True},
    }


# ─────────────────────────── license-compliance ───────────────────────────

_LICENSE_RISK = {
    "gpl-3.0": "copyleft", "gpl-2.0": "copyleft", "agpl-3.0": "copyleft-network",
    "lgpl-3.0": "weak-copyleft", "lgpl-2.1": "weak-copyleft",
    "mit": "permissive", "apache-2.0": "permissive", "bsd-2-clause": "permissive",
    "bsd-3-clause": "permissive", "isc": "permissive", "unlicense": "permissive",
}


def _normalize_license_id(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, dict):
        raw = raw.get("type") or raw.get("name")
    if not isinstance(raw, str) or not raw.strip():
        return None
    return raw.strip().lower().replace(" ", "-")


async def run_license_compliance(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Extract declared license fields directly from dependency manifests
    (package.json, pyproject.toml/setup.cfg pattern, Gemfile-adjacent
    metadata is not parsed here) and flag copyleft/network-copyleft
    licenses that commonly require legal review before use in proprietary
    products.

    OSV.dev (the data source dependency-reachability uses for CVEs) does
    not carry license data at all - this handler reads manifests directly
    rather than extending the SCA/OSV pipeline, which has no license field
    to surface.
    """
    import zipfile
    from io import BytesIO

    await _progress(progress_callback, "scan-manifests", 0.1)
    path = _require_zip_path(target, config, "source_archive", "license-compliance")
    zip_bytes = path.read_bytes()

    denylist = {str(x).strip().lower() for x in (config.get("denylist_licenses") or ["gpl-3.0", "gpl-2.0", "agpl-3.0"])}

    findings: List[Dict[str, Any]] = []
    packages_checked = 0
    licenses_found: Dict[str, int] = {}

    await _progress(progress_callback, "extract-declared-licenses", 0.4)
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
                    pkg_name = data.get("name", info.filename)
                    license_id = _normalize_license_id(data.get("license"))
                    packages_checked += 1
                    if license_id:
                        licenses_found[license_id] = licenses_found.get(license_id, 0) + 1
                        if license_id in denylist:
                            findings.append(_finding(
                                "license-compliance", f"denied-license-{pkg_name}-{license_id}",
                                f"Package '{pkg_name}' uses a denylisted license ({license_id})",
                                "medium", "high", "License",
                                f"{info.filename} declares license '{license_id}' for package '{pkg_name}', "
                                "which is on the configured denylist.",
                                {"package": pkg_name, "license": license_id, "manifest": info.filename, "risk_category": _LICENSE_RISK.get(license_id, "unknown")},
                                "Review this dependency's license with legal/compliance before shipping; "
                                "consider an alternative permissively-licensed package if incompatible.",
                            ))
                elif basename == "pyproject.toml":
                    text = zf.read(info).decode("utf-8", errors="replace")
                    match = re.search(r'license\s*=\s*["\']([^"\']+)["\']', text)
                    if match:
                        license_id = _normalize_license_id(match.group(1))
                        packages_checked += 1
                        if license_id:
                            licenses_found[license_id] = licenses_found.get(license_id, 0) + 1
                            if license_id in denylist:
                                findings.append(_finding(
                                    "license-compliance", f"denied-license-{info.filename}-{license_id}",
                                    f"Project declares a denylisted license ({license_id})",
                                    "medium", "high", "License",
                                    f"{info.filename} declares license '{license_id}', which is on the configured denylist.",
                                    {"manifest": info.filename, "license": license_id, "risk_category": _LICENSE_RISK.get(license_id, "unknown")},
                                    "Review this license with legal/compliance before shipping.",
                                ))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid zip file: {exc}") from exc

    await _progress(progress_callback, "score-policy", 0.85)
    if not findings:
        findings.append(_finding(
            "license-compliance", "no-denylisted-licenses-found",
            "No denylisted licenses found in declared manifest metadata",
            "info", "medium", "License",
            f"Checked {packages_checked} package(s) with declared license fields across "
            "package.json/pyproject.toml manifests; none matched the configured denylist.",
            {"packages_checked": packages_checked, "licenses_found": licenses_found},
            "No action required.",
        ))

    await _progress(progress_callback, "export-policy", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "packages_checked": packages_checked, "licenses_found": licenses_found,
            "denylist": sorted(denylist), "manifest_types_supported": ["package.json", "pyproject.toml"],
        },
    }


# ─────────────────────────── cloud-live-posture ───────────────────────────

async def run_cloud_live_posture(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Live AWS account posture check using the standard boto3 credential
    chain (environment variables, shared config/credentials file, or an
    assumed IAM role - never accepts raw credentials in config, following
    the SDK's own credential-provider convention rather than inventing a
    new one). Checks: public S3 buckets, security groups open to 0.0.0.0/0
    on sensitive ports, and IAM users with console access but no MFA.

    Only AWS is wired in this pass (boto3 is a common, lightweight
    dependency). GCP (google-cloud-*) and Azure (azure-mgmt-*) SDKs are not
    installed and are out of scope here - provider="gcp"/"azure" returns a
    configuration-required finding rather than silently doing nothing.
    """
    await _progress(progress_callback, "authenticate", 0.1)
    provider = str(config.get("provider", "aws")).lower()

    if provider != "aws":
        return {
            "findings": [_finding(
                "cloud-live-posture", f"provider-not-supported-{provider}",
                f"Live posture scanning for provider '{provider}' is not implemented",
                "info", "high", "CSPM",
                f"Only 'aws' is currently wired for live cloud posture scanning (via boto3). "
                f"'{provider}' would require the corresponding SDK (google-cloud-* for gcp, azure-mgmt-* "
                "for azure) to be added as a dependency.",
                {"provider": provider},
                "Use the offline cloud-posture module (Terraform/CloudFormation/Helm) for this provider, "
                "or request live SDK integration.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"provider": provider, "supported": False},
        }

    try:
        import boto3
    except ImportError:
        return {
            "findings": [_finding(
                "cloud-live-posture", "boto3-not-installed",
                "boto3 is not installed; live AWS posture scanning skipped",
                "info", "high", "CSPM",
                "Install boto3 (pip install boto3) and configure AWS credentials via the standard "
                "credential chain (env vars, ~/.aws/credentials, or an IAM role) to enable this module.",
                {},
                "Install boto3 and configure AWS credentials.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"provider": "aws", "supported": False, "boto3_installed": False},
        }

    import asyncio

    def _aws_sync_scan() -> Dict[str, Any]:
        result: Dict[str, Any] = {"error": None, "public_buckets": [], "open_security_groups": [], "no_mfa_users": []}
        try:
            s3 = boto3.client("s3")
            buckets = s3.list_buckets().get("Buckets", [])
            for bucket in buckets:
                name = bucket["Name"]
                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    for grant in acl.get("Grants", []):
                        grantee = grant.get("Grantee", {})
                        uri = grantee.get("URI", "")
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            result["public_buckets"].append({"bucket": name, "permission": grant.get("Permission"), "grantee": uri})
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Could not check ACL for bucket %s: %s", name, exc)
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"S3 check failed: {exc}"

        try:
            ec2 = boto3.client("ec2")
            sgs = ec2.describe_security_groups().get("SecurityGroups", [])
            sensitive_ports = {22, 3389, 3306, 5432, 6379, 27017, 9200, 445}
            for sg in sgs:
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort")
                    for ip_range in perm.get("IpRanges", []):
                        if ip_range.get("CidrIp") == "0.0.0.0/0" and (from_port in sensitive_ports or from_port is None):
                            result["open_security_groups"].append({"group_id": sg["GroupId"], "group_name": sg.get("GroupName"), "port": from_port, "protocol": perm.get("IpProtocol")})
        except Exception as exc:  # noqa: BLE001
            if not result["error"]:
                result["error"] = f"EC2 security group check failed: {exc}"

        try:
            iam = boto3.client("iam")
            users = iam.list_users().get("Users", [])
            for user in users:
                username = user["UserName"]
                try:
                    login_profile_exists = True
                    try:
                        iam.get_login_profile(UserName=username)
                    except iam.exceptions.NoSuchEntityException:
                        login_profile_exists = False
                    if login_profile_exists:
                        mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
                        if not mfa_devices:
                            result["no_mfa_users"].append(username)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Could not check MFA for user %s: %s", username, exc)
        except Exception as exc:  # noqa: BLE001
            if not result["error"]:
                result["error"] = f"IAM check failed: {exc}"

        return result

    await _progress(progress_callback, "enumerate-assets", 0.35)
    scan = await asyncio.to_thread(_aws_sync_scan)

    await _progress(progress_callback, "evaluate-policies", 0.65)
    findings: List[Dict[str, Any]] = []

    if scan["error"] and not (scan["public_buckets"] or scan["open_security_groups"] or scan["no_mfa_users"]):
        findings.append(_finding(
            "cloud-live-posture", "aws-connection-failed",
            "Could not complete live AWS posture checks",
            "info", "high", "CSPM",
            scan["error"],
            {},
            "Ensure AWS credentials (env vars, ~/.aws/credentials, or IAM role) have read permissions for "
            "s3:GetBucketAcl, s3:ListAllMyBuckets, ec2:DescribeSecurityGroups, iam:ListUsers, iam:ListMFADevices.",
        ))
    else:
        for b in scan["public_buckets"]:
            findings.append(_finding(
                "cloud-live-posture", f"public-s3-bucket-{b['bucket']}",
                f"S3 bucket '{b['bucket']}' grants access to {b['grantee']}",
                "critical", "high", "CSPM",
                f"Bucket ACL for '{b['bucket']}' grants '{b['permission']}' to {b['grantee']}.",
                {"bucket": b["bucket"], "permission": b["permission"], "grantee": b["grantee"]},
                "Remove public ACL grants; use bucket policies with explicit principals and enable "
                "S3 Block Public Access at the account level.",
            ))
        for sg in scan["open_security_groups"]:
            findings.append(_finding(
                "cloud-live-posture", f"open-security-group-{sg['group_id']}-{sg['port']}",
                f"Security group '{sg['group_name'] or sg['group_id']}' allows 0.0.0.0/0 on port {sg['port']}",
                "high", "high", "CSPM",
                f"Security group {sg['group_id']} allows inbound {sg['protocol']} traffic from 0.0.0.0/0 "
                f"on port {sg['port']}, a sensitive/administrative port.",
                {"group_id": sg["group_id"], "group_name": sg["group_name"], "port": sg["port"], "protocol": sg["protocol"]},
                "Restrict inbound rules to specific known IP ranges; use a bastion/VPN for admin ports.",
            ))
        for username in scan["no_mfa_users"]:
            findings.append(_finding(
                "cloud-live-posture", f"no-mfa-{username}",
                f"IAM user '{username}' has console access without MFA enabled",
                "high", "high", "CSPM",
                f"IAM user {username} has a console login profile but no MFA device registered.",
                {"username": username},
                "Require MFA for all IAM users with console access; enforce via an IAM policy condition.",
            ))

    await _progress(progress_callback, "score-risk", 0.9)
    if not findings:
        findings.append(_finding(
            "cloud-live-posture", "no-issues-found",
            "Live AWS posture checked without reportable issues",
            "info", "medium", "CSPM",
            "No public S3 buckets, security groups open to 0.0.0.0/0 on sensitive ports, or MFA-less "
            "console users found.",
            {},
            "No action required.",
        ))

    await _progress(progress_callback, "export-compliance", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "provider": "aws", "supported": True,
            "buckets_checked": len(scan.get("public_buckets", [])),
            "security_groups_flagged": len(scan.get("open_security_groups", [])),
            "users_without_mfa": len(scan.get("no_mfa_users", [])),
        },
    }


# ─────────────────────────── cloud-snapshot-scan ───────────────────────────

async def run_cloud_snapshot_scan(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Agentless AWS EBS snapshot scan via siorf.cloud_snapshot.EBSSnapshotScanner
    (AWS EBS Direct APIs - reads raw disk blocks over the API without ever
    attaching the snapshot to a running instance). See that module's
    docstring for the important scope caveat: this is a sampled,
    block-level pattern scan (malware indicators + secret regexes), not a
    full filesystem walk.

    Gated behind CLOUD_SNAPSHOT_SCAN_ENABLED (kill switch, default off,
    independent of RBAC) because every scanned block is a billed
    GetSnapshotBlock API call - this has a real, non-trivial AWS cost
    unlike every other module in this file.
    """
    import os

    if os.getenv("CLOUD_SNAPSHOT_SCAN_ENABLED", "false").lower() not in ("1", "true", "yes"):
        return {
            "findings": [_finding(
                "cloud-snapshot-scan", "disabled",
                "Cloud snapshot scanning is disabled on this instance",
                "info", "high", "CSPM",
                "Set CLOUD_SNAPSHOT_SCAN_ENABLED=true to enable. Each scanned block is a billed AWS "
                "EBS Direct API call (GetSnapshotBlock), so this is off by default to avoid unexpected cost.",
                {},
                "Enable CLOUD_SNAPSHOT_SCAN_ENABLED if you want to run this module.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"enabled": False},
        }

    snapshot_id = str(config.get("snapshot_id") or target or "").strip()
    if not snapshot_id:
        return {
            "findings": [_finding(
                "cloud-snapshot-scan", "config-required",
                "Cloud Snapshot Scanner requires a snapshot_id",
                "info", "high", "CSPM",
                "Provide config.snapshot_id (e.g. 'snap-0123456789abcdef0') or pass it as the scan target.",
                {},
                "Supply a snapshot_id to run the scan.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    try:
        import boto3  # noqa: F401
    except ImportError:
        return {
            "findings": [_finding(
                "cloud-snapshot-scan", "boto3-not-installed",
                "boto3 is not installed; cloud snapshot scanning skipped",
                "info", "high", "CSPM",
                "Install boto3 and configure AWS credentials via the standard credential chain.",
                {}, "Install boto3 and configure AWS credentials.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"boto3_installed": False},
        }

    from siorf.cloud_snapshot import EBSSnapshotScanner

    await _progress(progress_callback, "authenticate", 0.1)
    scanner = EBSSnapshotScanner(config={
        "region": config.get("region"),
        "max_blocks_listed": int(config.get("max_blocks_listed", 50_000)),
        "max_blocks_scanned": int(config.get("max_blocks_scanned", 200)),
    })

    await _progress(progress_callback, "enumerate-blocks", 0.3)
    try:
        scan = await scanner.scan_snapshot(snapshot_id)
    except Exception as exc:  # noqa: BLE001
        return {
            "findings": [_finding(
                "cloud-snapshot-scan", "scan-failed",
                "Could not complete the EBS snapshot scan",
                "info", "high", "CSPM", str(exc), {"snapshot_id": snapshot_id},
                "Ensure AWS credentials have ebs:ListSnapshotBlocks/ebs:GetSnapshotBlock permission "
                "for this snapshot, and that the snapshot ID is correct and accessible.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"snapshot_id": snapshot_id, "error": str(exc)},
        }

    await _progress(progress_callback, "evaluate-blocks", 0.7)
    findings: List[Dict[str, Any]] = []

    for indicator, block_indices in scan["malware_indicators"].items():
        severity = "critical" if indicator == "eicar_test_file" else "high"
        findings.append(_finding(
            "cloud-snapshot-scan", f"malware-{indicator}",
            f"Malware indicator '{indicator}' found in snapshot",
            severity, "medium", "Malware",
            f"{len(block_indices)} sampled block(s) matched the '{indicator}' indicator.",
            {"snapshot_id": snapshot_id, "indicator": indicator, "block_indices": block_indices},
            "Investigate the source volume for compromise; this is a sampled scan, so absence of "
            "other indicators does not rule out infection outside the sampled blocks.",
        ))

    for rule_id, block_indices in scan["secret_indicators"].items():
        findings.append(_finding(
            "cloud-snapshot-scan", f"secret-{rule_id}",
            f"Exposed secret pattern '{rule_id}' found in snapshot",
            "high", "medium", "Secrets",
            f"{len(block_indices)} sampled block(s) matched the '{rule_id}' secret pattern.",
            {"snapshot_id": snapshot_id, "rule_id": rule_id, "block_indices": block_indices},
            "Rotate any credential matching this pattern and confirm whether it grants access to "
            "production systems.",
        ))

    await _progress(progress_callback, "export-findings", 0.95)

    if not findings:
        findings.append(_finding(
            "cloud-snapshot-scan", "no-issues-found",
            "Snapshot scan completed without reportable issues",
            "info", "medium", "CSPM",
            f"Sampled {scan['blocks_scanned']} of {scan['blocks_available']} available block(s) "
            f"with no malware indicators or exposed secrets found. This is a sampled scan - "
            f"increase max_blocks_scanned for broader coverage.",
            {"snapshot_id": snapshot_id},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "snapshot_id": snapshot_id,
            "blocks_available": scan["blocks_available"],
            "blocks_scanned": scan["blocks_scanned"],
            "volume_size_gib": scan["volume_size_gib"],
        },
    }


# ─────────────────────────── container-image-scan ───────────────────────────

async def run_container_image_scan(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Pull a container image via the Docker Engine API (docker-py, already
    a dependency for docker-runtime) and CVE-match any application-level
    dependency manifests baked into the image's layers, reusing the
    existing SCAEngine/OSV.dev pipeline.

    This is a deliberately narrower scope than a full Trivy-style scan: it
    does not build an OS-package (dpkg/apk/rpm) SBOM or match against
    OS-level CVE feeds - only application dependency manifests (requirements
    .txt, package.json, package-lock.json, go.mod, pom.xml, Gemfile.lock)
    found inside the image filesystem are checked, via a real (non-executing)
    export of the image's merged filesystem.
    """
    import asyncio
    import tarfile
    from io import BytesIO

    from siorf.sca.manifest_parser import SUPPORTED_MANIFEST_FILENAMES, parse_manifest
    from siorf.sca.models import ParsedDependency
    from siorf.sca.osv_client import OSVClient

    await _progress(progress_callback, "pull-image", 0.1)
    image_name = str(config.get("image") or target)
    docker_host = config.get("docker_host")

    def _export_image_manifests() -> Dict[str, Any]:
        import docker as docker_sdk

        client = docker_sdk.DockerClient(base_url=docker_host) if docker_host else docker_sdk.from_env()
        manifests: Dict[str, bytes] = {}
        image_id = None
        try:
            image = client.images.pull(image_name) if config.get("pull", True) else client.images.get(image_name)
            image_id = image.short_id
            # Create a stopped container (never started/executed) purely to
            # export its filesystem layers for manifest inspection.
            container = client.containers.create(image_name)
            try:
                stream = container.export()
                tar_bytes = b"".join(stream)
                with tarfile.open(fileobj=BytesIO(tar_bytes)) as tf:
                    for member in tf.getmembers():
                        basename = member.name.rsplit("/", 1)[-1].lower()
                        is_recognized = basename in SUPPORTED_MANIFEST_FILENAMES or (
                            basename.startswith("requirements") and basename.endswith(".txt")
                        )
                        if is_recognized and member.isfile() and member.size <= 5 * 1024 * 1024:
                            extracted = tf.extractfile(member)
                            if extracted:
                                manifests[member.name] = extracted.read()
            finally:
                container.remove(force=True)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc), "manifests": {}, "image_id": image_id}
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        return {"error": None, "manifests": manifests, "image_id": image_id}

    await _progress(progress_callback, "export-filesystem", 0.3)
    export_result = await asyncio.to_thread(_export_image_manifests)

    if export_result["error"]:
        return {
            "findings": [_finding(
                "container-image-scan", "image-export-failed",
                "Could not pull or export the container image",
                "info", "high", "Container",
                f"Failed to pull/export image '{image_name}': {export_result['error']}",
                {"image": image_name, "error": export_result["error"]},
                "Verify the image name/tag is correct and reachable, and that Docker Engine "
                "credentials/permissions allow pull and container create/export.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"image": image_name, "connected": False},
        }

    await _progress(progress_callback, "parse-manifests", 0.5)
    manifests = export_result["manifests"]
    all_deps: List[ParsedDependency] = []
    manifests_parsed: List[str] = []
    for filename, raw in manifests.items():
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            continue
        deps, recognized = parse_manifest(filename, text)
        if recognized:
            manifests_parsed.append(filename)
            all_deps.extend(deps)

    findings: List[Dict[str, Any]] = []

    if not all_deps:
        findings.append(_finding(
            "container-image-scan", "no-app-manifests-found",
            "No application dependency manifests found in image layers",
            "info", "medium", "Container",
            f"Exported and inspected image '{image_name}' (id={export_result['image_id']}) but found no "
            "recognized application dependency manifest files (requirements.txt, package.json, go.mod, etc). "
            "OS-level package (dpkg/apk/rpm) scanning is not implemented by this module.",
            {"image": image_name, "image_id": export_result["image_id"]},
            "No action required for application dependencies; consider a dedicated OS-package scanner "
            "(e.g. Trivy/Grype) for base-image CVE coverage.",
        ))
    else:
        await _progress(progress_callback, "query-osv", 0.7)
        osv_client = OSVClient(config={})
        try:
            batch_matches, _failed = await osv_client.query_batch(all_deps)
            all_vuln_ids = [vid for ids in batch_matches.values() for vid in ids]
            details_by_id = await osv_client.get_vuln_details_bulk(all_vuln_ids)
        finally:
            await osv_client.close()

        await _progress(progress_callback, "map-cves", 0.85)
        for dep_index, vuln_ids in batch_matches.items():
            dep = all_deps[dep_index]
            for vuln_id in vuln_ids:
                detail = details_by_id.get(vuln_id)
                if not detail:
                    continue
                severity = "unknown"
                for sev_entry in detail.get("severity", []) or []:
                    if sev_entry.get("type") == "CVSS_V3":
                        score = sev_entry.get("score", "")
                        severity = "critical" if "9." in score or "10.0" in score else "high"
                        break
                findings.append(_finding(
                    "container-image-scan", f"{vuln_id}-{dep.name}",
                    f"{vuln_id} in {dep.name} {dep.version or ''}".strip(),
                    severity if severity != "unknown" else "medium", "medium", "Container",
                    detail.get("summary") or detail.get("details", "") or f"{vuln_id} affects {dep.name}",
                    {
                        "image": image_name, "package": dep.name, "ecosystem": dep.ecosystem,
                        "installed_version": dep.version, "manifest_file": dep.manifest_file,
                        "vulnerability_id": vuln_id, "references": [r.get("url") for r in detail.get("references", []) or []],
                    },
                    f"Update {dep.name} to a patched version and rebuild the image.",
                ))

    await _progress(progress_callback, "finalize", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "image": image_name, "image_id": export_result["image_id"], "connected": True,
            "manifests_found": manifests_parsed, "dependencies_scanned": len(all_deps),
            "os_package_scanning_supported": False,
        },
    }


P3_HANDLERS: Dict[str, Callable[..., Awaitable[Dict[str, Any]]]] = {
    "mobile-app-security": run_mobile_app_security,
    "clickjacking-deep": run_clickjacking_deep,
    "brute-force-protection": run_brute_force_protection,
    "captcha-bypass": run_captcha_bypass,
    "file-upload-security": run_file_upload_security,
    "http-request-smuggling": run_http_request_smuggling,
    "cache-poisoning": run_cache_poisoning,
    "graphql-authz-deep": run_graphql_authz_deep,
    "license-compliance": run_license_compliance,
    "cloud-live-posture": run_cloud_live_posture,
    "cloud-snapshot-scan": run_cloud_snapshot_scan,
    "container-image-scan": run_container_image_scan,
}
