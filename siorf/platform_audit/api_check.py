"""Controlled, non-destructive live check of one discovered API endpoint.

Safety properties (each enforced in code and covered by tests):
  * GET only, and only for paths with no path parameters under /api/v1/ (nothing here can create/modify/delete);
  * never targets the platform-audit API itself (no recursion);
  * a deny-list of path segments that trigger work or streams (export/download/stream/...);
  * the request runs in-process through the application's own ASGI stack, so ALL normal middleware (auth, RBAC,
    rate limiting, security headers) applies; no network socket is opened and no external host can be targeted;
  * the caller's own Authorization/Cookie are forwarded, so the probe has exactly the caller's privileges;
  * the result contains status codes, timings, content-type, size and top-level JSON key NAMES only,
    never response values, so no sensitive data is returned or stored.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, Optional, Tuple

DENY_SEGMENTS = ("export", "download", "stream", "logout", "verify", "backup", "restore", "purge", "sync", "scan-now", "run")
OWN_PREFIX = "/api/v1/platform-audit"
MAX_KEYS = 25


def eligibility(api: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    path = api["path"]
    if api["method"] != "GET":
        return False, "only GET endpoints can be checked; mutating methods are never called"
    if "{" in path:
        return False, "endpoints with path parameters are not checked (no safe sample value exists)"
    if not path.startswith("/api/v1/"):
        return False, "only /api/v1/ endpoints are checked"
    if path.startswith(OWN_PREFIX):
        return False, "the platform-audit API is not checked by itself"
    segs = [s.lower() for s in path.split("/") if s]
    if any(d in segs for d in DENY_SEGMENTS):
        return False, "path matches the deny-list of segments that may trigger work or streaming"
    return True, None


def _shape(resp: Any, latency_ms: int) -> Dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    out: Dict[str, Any] = {"status": resp.status_code, "latency_ms": latency_ms, "content_type": ct.split(";")[0] or None, "size_bytes": len(resp.content)}
    if "json" in ct:
        try:
            body = resp.json()
        except (ValueError, json.JSONDecodeError):
            body = None
        if isinstance(body, dict):
            out["json_top_level_keys"] = sorted(str(k) for k in body)[:MAX_KEYS]
        elif isinstance(body, list):
            out["json_top_level_keys"] = f"array[{len(body)}]"
    return out


async def run_check(app: Any, api: Dict[str, Any], forward_headers: Dict[str, str], timeout: float = 8.0) -> Dict[str, Any]:
    import httpx
    ok, reason = eligibility(api)
    if not ok:
        return {"eligible": False, "reason": reason, "api": f"{api['method']} {api['path']}"}
    headers = {k: v for k, v in forward_headers.items() if k.lower() in ("authorization", "cookie")}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://platform-audit.invalid", timeout=timeout) as c:
        t0 = time.perf_counter()
        unauth = await c.get(api["path"])                     # no credentials at all
        t_unauth = int((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        auth = await c.get(api["path"], headers=headers)      # caller's own credentials
        t_auth = int((time.perf_counter() - t0) * 1000)
    declared = bool(api["auth_required"])
    unauth_rejected = unauth.status_code in (401, 403)
    documented = set((api.get("data") or {}).get("documented_error_codes", [])) | set((api.get("data") or {}).get("raised_error_codes", []))
    findings = []
    if declared and not unauth_rejected:
        findings.append(f"declares authentication but an anonymous request returned HTTP {unauth.status_code} (expected 401/403)")
    if not declared and unauth_rejected:
        findings.append("no in-code auth was detected but anonymous access is rejected: protection comes from outside the handler (middleware/router include)")
    if not declared and unauth.status_code < 400:
        findings.append(f"anonymous request succeeded (HTTP {unauth.status_code}); confirm this endpoint is intentionally public")
    if auth.status_code >= 400 and auth.status_code not in documented and auth.status_code not in (401, 403):
        findings.append(f"authenticated request returned HTTP {auth.status_code}, which is not a documented/raised error code")
    return {
        "eligible": True, "api": f"{api['method']} {api['path']}",
        "unauthenticated_probe": {**_shape(unauth, t_unauth), "rejected": unauth_rejected},
        "authenticated_probe": _shape(auth, t_auth),
        "declared_auth_required": declared, "observations": findings,
        "contract_ok": not findings, "note": "Status codes, timings and key names only; response values are never returned or stored.",
    }
