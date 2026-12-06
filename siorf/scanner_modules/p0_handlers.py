"""Real P0 scanner-module handlers.

Each handler wires a catalog module_id to an existing, real engine.
Findings are normalized to the scanner-module finding shape, so the
API/DB/UI layers use one production workflow.
"""

from __future__ import annotations

import os
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from siorf.utils.logger import Logger

ProgressCallback = Optional[Callable[[str, float], Awaitable[None]]]

logger = Logger.get_logger(__name__)


def _severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.85:
        return "critical"
    if confidence >= 0.7:
        return "high"
    if confidence >= 0.5:
        return "medium"
    return "low"


def _normalize_engine_finding(raw: Any, module_id: str, category: str, target: str) -> Dict[str, Any]:
    """Convert a siorf.core.models.Finding (or dict) into the scanner-module finding shape."""
    if hasattr(raw, "__dict__"):
        data = dict(raw.__dict__)
    elif isinstance(raw, dict):
        data = raw
    else:
        data = {"description": str(raw)}

    confidence = data.get("confidence", 0.6)
    severity = data.get("severity") or _severity_from_confidence(
        confidence if isinstance(confidence, (int, float)) else 0.6
    )
    vuln = data.get("vulnerability") or data.get("vuln_type") or "finding"
    endpoint = data.get("endpoint") or target

    return {
        "id": data.get("id") or f"{module_id}-{abs(hash((endpoint, vuln, data.get('parameter'))))}",
        "title": f"{vuln.replace('_', ' ').title()} at {endpoint}",
        "severity": severity,
        "confidence": "high" if isinstance(confidence, (int, float)) and confidence >= 0.7 else "medium",
        "category": category,
        "description": f"{vuln} detected on {endpoint} (parameter: {data.get('parameter')})",
        "evidence": {
            "module_id": module_id,
            "target": target,
            "endpoint": endpoint,
            "method": data.get("method", "GET"),
            "parameter": data.get("parameter"),
            "payload": data.get("payload"),
            "confidence_score": confidence,
            "details": data.get("evidence", {}),
        },
        "remediation": "Review and validate this finding; apply input validation/output encoding or access control fixes as appropriate.",
    }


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


def _query_parameters(url: str) -> List[str]:
    return sorted(parse_qs(urlparse(url).query).keys())


def _resolve_secret_ref(ref: Any) -> str:
    from siorf.secrets.secret_manager import default_secret_manager

    return default_secret_manager.resolve(ref)


def _endpoint_key(endpoint: Any) -> str:
    return f"{str(getattr(endpoint, 'method', 'GET')).upper()} {getattr(endpoint, 'url', '')}"


async def _load_auth_dast_profile(profile_id: Any) -> Dict[str, Any]:
    if not profile_id:
        return {}
    try:
        from siorf.api.services.authenticated_dast_service import get_authenticated_dast_profile_service

        service = await get_authenticated_dast_profile_service()
        profile = await service.get_profile(str(profile_id))
        return profile or {}
    except Exception as exc:  # noqa: BLE001
        logger.debug("Unable to load authenticated DAST profile %s: %s", profile_id, exc)
        return {}


def _merge_profile_config(config: Dict[str, Any], profile: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    if not profile:
        return config
    mapped = dict(config)
    for key in (
        "login_url",
        "username_selector",
        "password_selector",
        "submit_selector",
        "success_indicator",
        "username_secret_ref",
        "password_secret_ref",
    ):
        source_key = f"{prefix}{key}" if prefix else key
        if profile.get(key) and not mapped.get(source_key):
            mapped[source_key] = profile[key]
    return mapped


def _role_headers_from_role(role: Any) -> Dict[str, str]:
    if not role:
        return {}
    headers = dict(getattr(role, "headers", None) or {})
    cookies = dict(getattr(role, "cookies", None) or {})
    if cookies:
        headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    return headers


def _new_coverage_row(endpoint: Any, source: str, discovered_from: Optional[str] = None) -> Dict[str, Any]:
    parameters = list(getattr(endpoint, "parameters", []) or [])
    return {
        "key": _endpoint_key(endpoint),
        "url": getattr(endpoint, "url", ""),
        "method": str(getattr(endpoint, "method", "GET")).upper(),
        "source": source,
        "discovered_from": discovered_from,
        "parameters": parameters,
        "status": "pending",
        "skip_reason": None,
        "requests_sent": 0,
        "parameters_tested": [],
        "payloads_per_parameter": 0,
        "findings_count": 0,
        "last_response_status": None,
        "error": None,
    }


def _summarize_attack_coverage(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_status: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    for row in rows:
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
        by_source[row["source"]] = by_source.get(row["source"], 0) + 1
    tested = by_status.get("tested", 0)
    total = len(rows)
    return {
        "total_discovered": total,
        "tested": tested,
        "skipped": sum(count for status, count in by_status.items() if status.startswith("skipped")),
        "errored": by_status.get("error", 0),
        "coverage_percent": round((tested / total) * 100, 2) if total else 0.0,
        "by_status": by_status,
        "by_source": by_source,
    }


async def run_authenticated_browser_dast(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """
    Crawl (optionally authenticated) and run the real XSS/SQLi/CSRF test
    suite against discovered endpoints, using a real headless-browser
    (Playwright) crawl - see siorf/discovery/browser_crawler.py - so
    JS-rendered SPA routes are actually discovered, matching this module's
    catalog description. Login uses browser_auth.BrowserAuthHandler when
    config provides CSS selectors (username_selector/password_selector),
    falling back to the HTTP-replay AuthHandler for a plain form POST
    login when it doesn't, since not every login form needs a real browser.
    """
    from siorf.discovery.browser_crawler import BrowserCrawler
    from siorf.discovery.browser_auth import BrowserAuthHandler
    from siorf.discovery.authenticated_dast import build_login_replay_bundle
    from siorf.discovery.auth_handler import AuthHandler
    from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext
    from siorf.core.models import Endpoint
    from siorf.attack_engine.payload_generator import PayloadGenerator
    from siorf.detection.baseline_collector import BaselineCollector
    from siorf.detection.diff_engine import DiffEngine
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "record-login", 0.1)
    profile = await _load_auth_dast_profile(config.get("login_profile_id") or config.get("role_a_profile_id"))
    role_b_profile = await _load_auth_dast_profile(config.get("role_b_profile_id"))
    role_c_profile = await _load_auth_dast_profile(config.get("role_c_profile_id"))
    config = _merge_profile_config(config, profile)
    role_headers: Dict[str, str] = {}
    role_cookies: Dict[str, str] = {}
    storage_state: Optional[Dict[str, Any]] = None
    login_evidence: Dict[str, Any] = {"attempted": bool(config.get("login_url")), "method": None, "success": False}
    role_session_bundles: List[Dict[str, Any]] = []
    role_contexts: List[Any] = []
    login_url = config.get("login_url")
    username_value = config.get("username") or _resolve_secret_ref(config.get("username_secret_ref"))
    password_value = config.get("password") or _resolve_secret_ref(config.get("password_secret_ref"))
    if login_url and config.get("username_selector") and config.get("password_selector"):
        browser_auth = BrowserAuthHandler(config={"browser_crawl": config})
        role, storage_state = await browser_auth.run_login_flow(
            {
                "name": "authenticated",
                "login_url": login_url,
                "username": username_value,
                "password": password_value,
                "username_selector": config.get("username_selector"),
                "password_selector": config.get("password_selector"),
                "submit_selector": config.get("submit_selector", "button[type=submit], input[type=submit]"),
                "success_indicator": config.get("success_indicator"),
                "require_cookie": config.get("require_cookie", False),
            }
        )
        if role:
            role_cookies = role.cookies
            role_headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in role_cookies.items())} if role_cookies else {}
            role_contexts.append(RoleContext(name=profile.get("name") or "role-a", headers=role_headers))
            login_evidence = {
                "attempted": True,
                "method": "browser",
                "success": True,
                "metadata": role.metadata or {},
            }
    elif login_url:
        auth_handler = AuthHandler(config={})
        role = await auth_handler.run_login_flow(
            {
                "name": "authenticated",
                "steps": [
                    {
                        "method": "POST",
                        "url": login_url,
                        "data": {
                            config.get("username_field", "username"): username_value,
                            config.get("password_field", "password"): password_value,
                        },
                    }
                ],
            }
        )
        if role:
            role_headers, role_cookies = role.headers, role.cookies
            if role_cookies:
                role_headers = {
                    **role_headers,
                    "Cookie": "; ".join(f"{k}={v}" for k, v in role_cookies.items()),
                }
            login_evidence = {
                "attempted": True,
                "method": "http",
                "success": True,
                "metadata": role.metadata or {},
            }

    await _progress(progress_callback, "crawl-authenticated", 0.3)
    crawler = BrowserCrawler(config={"browser_crawl": {"max_depth": int(config.get("max_depth", 2))}})
    pages = await crawler.crawl(target, max_depth=int(config.get("max_depth", 2)), storage_state=storage_state)
    crawl_coverage = getattr(crawler, "coverage_report", {})
    if login_evidence.get("method") == "browser" and login_evidence.get("success"):
        metadata = login_evidence.setdefault("metadata", {})
        login_profile = metadata.get("login_profile") if isinstance(metadata, dict) else {}
        session_replay = metadata.get("session_replay") if isinstance(metadata, dict) else {}
        metadata["session_replay_bundle"] = build_login_replay_bundle(
            role_name="authenticated",
            login_profile=login_profile or {
                "login_url": login_url,
                "username_selector": config.get("username_selector"),
                "password_selector": config.get("password_selector"),
                "submit_selector": config.get("submit_selector"),
                "success_indicator": config.get("success_indicator"),
            },
            session_replay=session_replay,
            crawl_coverage=crawl_coverage,
        )
        role_session_bundles.append(metadata["session_replay_bundle"])

    if role_b_profile and config.get("role_diff_enabled"):
        await _progress(progress_callback, "record-role-b-login", 0.4)
        role_b_config = _merge_profile_config({}, role_b_profile)
        role_b_auth = BrowserAuthHandler(config={"browser_crawl": config})
        role_b, _role_b_storage_state = await role_b_auth.run_login_flow(
            {
                "name": role_b_profile.get("name", "role-b"),
                "login_url": role_b_config.get("login_url"),
                "username": _resolve_secret_ref(role_b_config.get("username_secret_ref")),
                "password": _resolve_secret_ref(role_b_config.get("password_secret_ref")),
                "username_selector": role_b_config.get("username_selector"),
                "password_selector": role_b_config.get("password_selector"),
                "submit_selector": role_b_config.get("submit_selector", "button[type=submit], input[type=submit]"),
                "success_indicator": role_b_config.get("success_indicator"),
                "require_cookie": config.get("require_cookie", False),
            }
        )
        if role_b:
            role_contexts.append(RoleContext(name=role_b_profile.get("name", "role-b"), headers=_role_headers_from_role(role_b)))
            role_b_metadata = role_b.metadata or {}
            role_session_bundles.append(
                build_login_replay_bundle(
                    role_name=role_b_profile.get("name", "role-b"),
                    login_profile=role_b_metadata.get("login_profile") or role_b_profile,
                    session_replay=role_b_metadata.get("session_replay"),
                    crawl_coverage=crawl_coverage,
                )
            )

    if role_c_profile and config.get("role_diff_enabled"):
        await _progress(progress_callback, "record-role-c-login", 0.45)
        role_c_config = _merge_profile_config({}, role_c_profile)
        role_c_auth = BrowserAuthHandler(config={"browser_crawl": config})
        role_c, _role_c_storage_state = await role_c_auth.run_login_flow(
            {
                "name": role_c_profile.get("name", "role-c"),
                "login_url": role_c_config.get("login_url"),
                "username": _resolve_secret_ref(role_c_config.get("username_secret_ref")),
                "password": _resolve_secret_ref(role_c_config.get("password_secret_ref")),
                "username_selector": role_c_config.get("username_selector"),
                "password_selector": role_c_config.get("password_selector"),
                "submit_selector": role_c_config.get("submit_selector", "button[type=submit], input[type=submit]"),
                "success_indicator": role_c_config.get("success_indicator"),
                "require_cookie": config.get("require_cookie", False),
            }
        )
        if role_c:
            role_contexts.append(RoleContext(name=role_c_profile.get("name", "role-c"), headers=_role_headers_from_role(role_c)))
            role_c_metadata = role_c.metadata or {}
            role_session_bundles.append(
                build_login_replay_bundle(
                    role_name=role_c_profile.get("name", "role-c"),
                    login_profile=role_c_metadata.get("login_profile") or role_c_profile,
                    session_replay=role_c_metadata.get("session_replay"),
                    crawl_coverage=crawl_coverage,
                )
            )

    await _progress(progress_callback, "inventory-actions", 0.5)
    endpoints: List[Endpoint] = []
    endpoint_records: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    seen_endpoint_keys: set[str] = set()

    def add_endpoint(endpoint: Endpoint, source: str, discovered_from: Optional[str] = None) -> None:
        key = _endpoint_key(endpoint)
        if key in seen_endpoint_keys:
            return
        seen_endpoint_keys.add(key)
        endpoints.append(endpoint)
        endpoint_records.append({
            "endpoint": endpoint,
            "coverage": _new_coverage_row(endpoint, source=source, discovered_from=discovered_from),
        })

    for page in pages:
        add_endpoint(
            Endpoint(url=page.url, method="GET", parameters=_query_parameters(page.url)),
            "rendered_page",
            page.url,
        )
        for form in page.forms:
            # BrowserCrawler forms carry "inputs" (list of field names
            # directly, from browser_crawler.py's DOM extraction) rather
            # than HTMLCrawler's "fields" (list of {"name": ...} dicts).
            raw_fields = form.get("inputs") if "inputs" in form else form.get("fields", [])
            field_names = [
                (f if isinstance(f, str) else f.get("name"))
                for f in raw_fields
            ]
            add_endpoint(
                Endpoint(
                    url=form.get("action") or page.url,
                    method=form.get("method", "POST").upper(),
                    parameters=[name for name in field_names if name],
                ),
                "form_action",
                page.url,
            )
    for call in crawl_coverage.get("browser_api_calls", []) or []:
        if not isinstance(call, dict) or not call.get("url"):
            continue
        add_endpoint(
            Endpoint(
                url=call["url"],
                method=str(call.get("method", "GET")).upper(),
                parameters=_query_parameters(call["url"]),
            ),
            "browser_api_call",
            call.get("resource_type"),
        )

    authz_diff_result: Dict[str, Any] = {"matrix": [], "evidence": [], "findings": [], "statistics": {}}
    if config.get("role_diff_enabled") and len(role_contexts) >= 2:
        await _progress(progress_callback, "authz-role-matrix", 0.68)
        authz_engine = AuthzDiffEngine(config={
            "max_endpoints": int(config.get("role_diff_max_endpoints", 20)),
            "similarity_threshold": float(config.get("role_diff_similarity_threshold", 0.85)),
        })
        try:
            authz_diff_result = await authz_engine.run(
                [{"url": endpoint.url, "method": endpoint.method} for endpoint in endpoints],
                role_contexts,
            )
        finally:
            await authz_engine.close()
        for raw in authz_diff_result.get("findings", []) or []:
            findings.append(_normalize_engine_finding(raw, "authenticated-browser-dast", "DAST", target))

    await _progress(progress_callback, "safe-probe", 0.75)
    http_client = HTTPClient(config={})
    payload_generator = PayloadGenerator(config={})
    baseline_collector = BaselineCollector(config={})
    diff_engine = DiffEngine(config={})

    tested = 0
    max_endpoints = int(config.get("max_endpoints_tested", 15))
    coverage_rows = [record["coverage"] for record in endpoint_records]
    for index, record in enumerate(endpoint_records):
        endpoint = record["endpoint"]
        row = record["coverage"]
        if index >= max_endpoints:
            row["status"] = "skipped_max_endpoints"
            row["skip_reason"] = f"max_endpoints_tested={max_endpoints}"
            continue
        if not endpoint.parameters:
            row["status"] = "skipped_no_parameters"
            row["skip_reason"] = "no parameters available for safe reflected-input probing"
            continue
        try:
            baseline = await baseline_collector.collect(endpoint=endpoint.url, method=endpoint.method, samples="1")
            payloads = payload_generator.generate(vuln_type="xss", context="html-text", count=3)
            row["payloads_per_parameter"] = len(payloads)
            endpoint_findings_before = len(findings)
            for param in endpoint.parameters[:3]:
                row["parameters_tested"].append(param)
                for payload in payloads:
                    if endpoint.method.upper() == "GET":
                        response = await http_client.get(
                            f"{endpoint.url}?{param}={payload}", headers=role_headers or None
                        )
                    else:
                        response = await http_client.post(
                            endpoint.url, data={param: payload}, headers=role_headers or None
                        )
                    row["last_response_status"] = getattr(response, "status_code", None)
                    row["requests_sent"] += 1
                    diff_result = diff_engine.diff(baseline, response, payload)
                    tested += 1
                    if diff_result.confidence >= 0.6:
                        findings.append(
                            _normalize_engine_finding(
                                {
                                    "vulnerability": "reflected_xss",
                                    "endpoint": endpoint.url,
                                    "parameter": param,
                                    "payload": payload,
                                    "confidence": diff_result.confidence,
                                    "evidence": {"reflection_score": diff_result.reflection_score},
                                    "method": endpoint.method,
                                },
                                "authenticated-browser-dast",
                                "DAST",
                                target,
                            )
                        )
            row["findings_count"] = len(findings) - endpoint_findings_before
            row["status"] = "tested"
        except Exception as exc:  # noqa: BLE001
            logger.debug("DAST probe failed for %s: %s", endpoint.url, exc)
            row["status"] = "error"
            row["error"] = str(exc)
            continue

    await _progress(progress_callback, "export-evidence", 0.95)
    await baseline_collector.close()
    await http_client.close()

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "pages_crawled": len(pages),
            "endpoints_discovered": len(endpoints),
            "endpoints_tested": min(len(endpoints), max_endpoints),
            "requests_sent": tested,
            "authenticated": bool(login_url),
            "login_evidence": login_evidence,
            "crawl_coverage": crawl_coverage,
            "attack_coverage": _summarize_attack_coverage(coverage_rows),
            "attack_coverage_matrix": coverage_rows,
            "role_diff_enabled": bool(config.get("role_diff_enabled")),
            "role_sessions": role_session_bundles,
            "role_diff_status": "matrix-tested" if authz_diff_result.get("matrix") else ("role-sessions-recorded" if len(role_session_bundles) >= 2 else "single-session"),
            "authz_role_matrix": authz_diff_result.get("matrix", []),
            "role_diff_evidence": authz_diff_result.get("evidence", []),
            "authz_diff_statistics": authz_diff_result.get("statistics", {}),
        },
    }


async def run_live_api_probes(
    target: str, config: Dict[str, Any], endpoints: List[Any]
) -> Dict[str, Any]:
    """Live authenticated-vs-unauthenticated diff + rate-limit burst probes against known endpoints.

    Called from ScannerModuleEngine._scan_api_security as a supplementary live-traffic
    step after spec-based analysis (OpenAPI/Postman parsing), so both the static
    spec review and real request-level evidence land in the same api-security run.
    """
    from siorf.utils.http_client import HTTPClient

    http_client = HTTPClient(config={})
    auth_header = config.get("auth_header")
    headers = {"Authorization": auth_header} if auth_header else None

    findings: List[Dict[str, Any]] = []
    tested = 0
    try:
        for endpoint in endpoints[: int(config.get("max_endpoints_tested", 20))]:
            try:
                authed_resp = await http_client.get(endpoint.url, headers=headers)
                tested += 1
                if authed_resp.status_code < 400:
                    unauth_resp = await http_client.get(endpoint.url, headers=None)
                    if unauth_resp.status_code < 400 and headers:
                        findings.append(
                            _normalize_engine_finding(
                                {
                                    "vulnerability": "broken_object_level_authorization",
                                    "endpoint": endpoint.url,
                                    "parameter": None,
                                    "payload": None,
                                    "confidence": 0.65,
                                    "evidence": {
                                        "authenticated_status": authed_resp.status_code,
                                        "unauthenticated_status": unauth_resp.status_code,
                                    },
                                    "method": endpoint.method,
                                },
                                "api-security",
                                "API",
                                target,
                            )
                        )
                if config.get("test_rate_limits"):
                    statuses = []
                    for _ in range(5):
                        resp = await http_client.get(endpoint.url, headers=headers)
                        statuses.append(resp.status_code)
                    if 429 not in statuses:
                        findings.append(
                            _normalize_engine_finding(
                                {
                                    "vulnerability": "missing_rate_limiting",
                                    "endpoint": endpoint.url,
                                    "parameter": None,
                                    "payload": None,
                                    "confidence": 0.55,
                                    "evidence": {"burst_statuses": statuses},
                                    "method": endpoint.method,
                                },
                                "api-security",
                                "API",
                                target,
                            )
                        )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Live API probe failed for %s: %s", endpoint.url, exc)
                continue
    finally:
        await http_client.close()

    return {
        "findings": findings,
        "endpoints_tested": tested,
        "rate_limit_tested": bool(config.get("test_rate_limits")),
    }


async def run_nuclei_compatible_runner(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run the existing YAML rulepack/test-runner engine (SIORF's Nuclei-equivalent) against the target."""
    from siorf.yaml_interpreter.loader import TestLoader
    from siorf.yaml_interpreter.test_runner import TestRunner
    from siorf.core.models import Endpoint

    await _progress(progress_callback, "sync-templates", 0.1)
    loader = TestLoader(config={})
    runnable, load_report = loader.executable_tests()

    await _progress(progress_callback, "filter-safe-tags", 0.3)
    tags = [t.strip().lower() for t in (config.get("tags") or "").split(",") if t.strip()]
    max_templates = int(config.get("max_templates", 100))

    selected_paths = []
    for path in runnable:
        test_config = loader.load(path)
        family = (test_config.get("test", {}) or {}).get("family", "").lower()
        if tags and family not in tags:
            continue
        selected_paths.append(path)
        if len(selected_paths) >= max_templates:
            break

    await _progress(progress_callback, "execute-compatible-tests", 0.55)
    runner = TestRunner(config={})
    findings: List[Dict[str, Any]] = []
    executed = skipped = failed = requests_sent = 0
    skip_reasons: Dict[str, int] = {}
    try:
        discovered_endpoints = [Endpoint(url=target, method="GET")]
        for path in selected_paths:
            try:
                result = await runner.run_test(
                    str(path), target_endpoint=target, discovered_endpoints=discovered_endpoints
                )
                sent = int(result.get("requests_sent") or 0)
                if sent or result.get("payloads_tested"):
                    executed += 1
                    requests_sent += sent
                else:
                    skipped += 1
                    reason = str(result.get("skipped") or result.get("error") or "nothing sent")
                    skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
                if result.get("errors"):
                    failed += 1
                for raw_finding in result.get("findings", []):
                    findings.append(
                        _normalize_engine_finding(raw_finding, "nuclei-compatible-runner", "Template Testing", target)
                    )
            except Exception as exc:  # noqa: BLE001
                failed += 1
                logger.warning("Template execution failed for %s: %s", path, exc)
                continue
    finally:
        await runner.close()

    await _progress(progress_callback, "normalize-evidence", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "templates_available": load_report["discovered"],
            "templates_selected": len(selected_paths),
            "templates_executed": executed,
            "templates_skipped": skipped,
            "templates_with_errors": failed,
            "skip_reasons": skip_reasons,
            "requests_sent": requests_sent,
            "template_load_report": load_report,
            "tags_filter": tags or None,
        },
    }


_SEMGREP_SEVERITY_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


async def run_semantic_sast(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run real Semgrep (AST/dataflow-based SAST) against a codebase zip
    already on disk, replacing the earlier regex-based SASTEngine.

    `target` (or config.source_archive) must be a filesystem path to a zip
    file - e.g. one uploaded beforehand, or a path reachable by the API
    process. This module does not accept URLs. Falls back to SASTEngine
    (pattern-based) if the semgrep binary is not installed, so this module
    degrades gracefully rather than hard-failing when the dependency is
    missing.
    """
    import asyncio
    import json
    import shutil
    import tempfile
    import zipfile
    from pathlib import Path

    await _progress(progress_callback, "validating", 0.05)
    archive_path = config.get("source_archive") or target
    path = Path(archive_path)
    if not path.is_file() or path.suffix.lower() != ".zip":
        raise ValueError(
            "semantic-sast requires target (or config.source_archive) to be a path to an "
            "existing .zip codebase archive on the server, not a URL"
        )

    if shutil.which("semgrep") is None:
        logger.warning("semgrep binary not found on PATH; falling back to pattern-based SASTEngine")
        return await _run_semantic_sast_fallback(path)

    await _progress(progress_callback, "detect-languages", 0.2)
    ruleset = str(config.get("ruleset") or "auto")
    extract_dir = tempfile.mkdtemp(prefix="siorf-semgrep-")
    proc = None
    try:
        with zipfile.ZipFile(path) as zf:
            _check_archive_limits(zf)
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if info.is_dir() or ".." in name.split("/"):
                    continue
                zf.extract(info, extract_dir)

        await _progress(progress_callback, "run-semantic-rules", 0.4)
        proc = await asyncio.create_subprocess_exec(
            "semgrep", "--config", ruleset, "--json", "--quiet", "--timeout", "120", extract_dir,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except asyncio.TimeoutError:
            proc.kill()
            raise ValueError("semantic-sast: semgrep timed out after 180s")

        if proc.returncode not in (0, 1):  # semgrep exits 1 when findings exist, 0 when clean
            logger.warning("semgrep exited %s: %s", proc.returncode, stderr.decode(errors="ignore")[:500])
            return await _run_semantic_sast_fallback(path)

        try:
            semgrep_output = json.loads(stdout.decode(errors="ignore") or "{}")
        except json.JSONDecodeError:
            logger.warning("semgrep produced non-JSON output; falling back to SASTEngine")
            return await _run_semantic_sast_fallback(path)

        await _progress(progress_callback, "deduplicate-findings", 0.85)
        results = semgrep_output.get("results", [])
        findings: List[Dict[str, Any]] = []
        for r in results:
            rel_path = r.get("path", "").replace(extract_dir, "").lstrip("/\\")
            extra = r.get("extra", {})
            severity = _SEMGREP_SEVERITY_MAP.get(str(extra.get("severity", "WARNING")).upper(), "medium")
            start_line = r.get("start", {}).get("line", 0)
            findings.append({
                "id": f"semantic-sast-{r.get('check_id', 'unknown').replace('.', '-')}-{rel_path}-{start_line}",
                "title": f"{r.get('check_id', 'unknown')} in {rel_path}:{start_line}",
                "severity": severity,
                "confidence": "high",
                "category": "SAST",
                "description": extra.get("message", r.get("check_id", "Semgrep finding")),
                "evidence": {
                    "module_id": "semantic-sast", "file": rel_path, "line": start_line,
                    "end_line": r.get("end", {}).get("line", start_line),
                    "rule_id": r.get("check_id"), "snippet": extra.get("lines", ""),
                    "cwe": (extra.get("metadata", {}) or {}).get("cwe"),
                    "owasp": (extra.get("metadata", {}) or {}).get("owasp"),
                },
                "remediation": extra.get("metadata", {}).get("fix", "") or
                "Review the flagged code per the Semgrep rule's guidance and apply validation, "
                "parameterization, or safe encoding.",
            })

        paths_info = semgrep_output.get("paths", {})
        return {
            "findings": findings,
            "statistics": _statistics(findings),
            "execution_summary": {
                "engine": "semgrep",
                "ruleset": ruleset,
                "files_scanned": len(paths_info.get("scanned", [])),
                "files_skipped": len(paths_info.get("skipped", [])),
                "semgrep_errors": len(semgrep_output.get("errors", [])),
            },
        }
    finally:
        if proc is not None and proc.returncode is None:  # timed out or cancelled
            proc.kill()
            await proc.wait()
        shutil.rmtree(extract_dir, ignore_errors=True)


def _check_archive_limits(zf) -> None:
    """Refuse an archive too big to unpack. zipfile never yields more than an entry's declared size."""
    max_files = int(os.getenv("SIORF_SEMANTIC_SAST_MAX_FILES", "50000"))
    max_bytes = int(os.getenv("SIORF_SEMANTIC_SAST_MAX_UNCOMPRESSED", str(500 * 1024 * 1024)))
    infos = zf.infolist()
    if len(infos) > max_files:
        raise ValueError(f"semantic-sast: archive has more than {max_files} entries")
    if sum(info.file_size for info in infos) > max_bytes:
        raise ValueError(f"semantic-sast: archive unpacks to more than {max_bytes} bytes")


async def _run_semantic_sast_fallback(path) -> Dict[str, Any]:
    """Pattern-based fallback used only when the semgrep binary is unavailable."""
    from siorf.sast.engine import SASTEngine

    zip_bytes = path.read_bytes()
    engine = SASTEngine(config={})
    result = await engine.analyze_upload(zip_bytes, path.name, progress_callback=None)

    findings = [
        {
            "id": f"semantic-sast-{f['rule_id']}-{f['file']}-{f['line']}",
            "title": f"{f['category'].replace('_', ' ').title()} ({f['cwe']}) in {f['file']}:{f['line']}",
            "severity": f["severity"],
            "confidence": f["confidence"],
            "category": "SAST",
            "description": f["description"],
            "evidence": {
                "module_id": "semantic-sast", "file": f["file"], "line": f["line"],
                "language": f["language"], "snippet": f["snippet"], "rule_id": f["rule_id"], "cwe": f["cwe"],
            },
            "remediation": "Review the flagged sink/source pair and apply validation, parameterization, or safe encoding.",
        }
        for f in result["findings"]
    ]

    return {
        "findings": findings,
        "statistics": {
            "finding_count": len(findings),
            "counts_by_severity": result["counts_by_severity"],
            "risk_score": result["risk_score"],
        },
        "execution_summary": {
            "engine": "sast_engine_fallback_semgrep_not_installed",
            "files_scanned": result["files_scanned"],
            "files_skipped": result["files_skipped"],
            "language_breakdown": result["language_breakdown"],
            "truncated": result["truncated"],
        },
    }


P0_HANDLERS: Dict[str, Callable[..., Awaitable[Dict[str, Any]]]] = {
    "authenticated-browser-dast": run_authenticated_browser_dast,
    "nuclei-compatible-runner": run_nuclei_compatible_runner,
    "semantic-sast": run_semantic_sast,
}
