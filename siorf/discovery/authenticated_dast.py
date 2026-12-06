"""Authenticated DAST replay and role-diff evidence helpers.

This module keeps browser-login replay metadata and authorization-diff proof
JSON-compatible. It deliberately stores selectors, URLs, status codes, and
redacted samples, never credential or token values.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from siorf.finding_validation.proof import redact_dict


PROFILE_SAFE_FIELDS = {
    "id",
    "name",
    "login_url",
    "username_selector",
    "password_selector",
    "submit_selector",
    "success_indicator",
    "username_secret_ref",
    "password_secret_ref",
    "target_scope",
    "notes",
    "created_at",
    "updated_at",
}
SECRET_VALUE_FIELDS = {"username", "password", "token", "secret", "api_key", "cookie", "authorization"}


def redact_login_profile(profile: Dict[str, Any]) -> Dict[str, Any]:
    """Return the persisted/exportable form of a login profile without secret values."""
    safe = {field: profile.get(field) for field in PROFILE_SAFE_FIELDS if profile.get(field) is not None}
    for field in SECRET_VALUE_FIELDS:
        if field in safe:
            safe[field] = "[REDACTED]"
    return safe


def _response_evidence(response: Any) -> Dict[str, Any]:
    headers = getattr(response, "headers", None) or {}
    body = getattr(response, "body", None) or b""
    if isinstance(body, bytes):
        body_sample = body[:1000].decode("utf-8", errors="ignore")
    else:
        body_sample = str(body)[:1000]
    return {
        "status_code": getattr(response, "status_code", None),
        "headers": redact_dict(dict(headers)),
        "body_sample": body_sample,
        "elapsed_time": getattr(response, "elapsed_time", None),
    }


def build_login_replay_bundle(
    *,
    role_name: str,
    login_profile: Dict[str, Any],
    session_replay: Optional[Dict[str, Any]] = None,
    crawl_coverage: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Export a redacted Playwright login/session replay bundle."""
    safe_profile = {"name": role_name, **redact_login_profile(login_profile)}
    replay = session_replay if isinstance(session_replay, dict) else {}
    coverage = crawl_coverage if isinstance(crawl_coverage, dict) else {}
    return {
        "bundle_type": "authenticated-dast-session-replay",
        "role": role_name,
        "login_profile": safe_profile,
        "steps": replay.get("steps", []),
        "redaction_applied": True,
        "stores_secret_values": False,
        "coverage": {
            "pages_crawled": coverage.get("pages_crawled", 0),
            "unique_urls_seen": coverage.get("unique_urls_seen", 0),
            "browser_api_call_count": coverage.get("browser_api_call_count", 0),
            "csrf_token_field_count": coverage.get("csrf_token_field_count", 0),
            "skipped_logout_links": coverage.get("skipped_logout_links", 0),
            "session_expiry_detected": coverage.get("session_expiry_detected", False),
            "auth_loss_urls": coverage.get("auth_loss_urls", []),
            "crawl_graph": coverage.get("crawl_graph", {"nodes": [], "edges": []}),
        },
        "generated_at": time.time(),
    }


def build_role_diff_evidence(
    *,
    endpoint: str,
    method: str,
    low_role: str,
    high_role: str,
    comparison: Any,
    low_response: Any = None,
    high_response: Any = None,
) -> Dict[str, Any]:
    """Build proof-grade evidence for role A vs role B authorization checks."""
    evidence = {
        "proof_type": "role_diff_replay",
        "evidence_type": "request_response",
        "validation_level": "active-safe",
        "endpoint": endpoint,
        "method": method.upper(),
        "low_role": low_role,
        "high_role": high_role,
        "status_pair": getattr(comparison, "status_pair", None),
        "diff_score": getattr(comparison, "diff_score", None),
        "confidence": getattr(comparison, "confidence", None),
        "reason": getattr(comparison, "reason", None),
        "access_control": True,
        "why_this_is_real": (
            "The same endpoint was replayed with two authorized role contexts "
            "and the low-privilege response was too similar to the high-privilege response."
        ),
        "why_this_is_not_noise": (
            "The evidence stores role labels, status pair, response diff score, "
            "and redacted response samples from the same endpoint replay."
        ),
        "replay_steps": [
            {"step": "request-as-low-role", "method": method.upper(), "url": endpoint, "role": low_role},
            {"step": "request-as-high-role", "method": method.upper(), "url": endpoint, "role": high_role},
            {"step": "compare-responses", "status_pair": getattr(comparison, "status_pair", None)},
        ],
        "generated_at": time.time(),
    }
    if low_response is not None:
        evidence["low_role_response"] = _response_evidence(low_response)
    if high_response is not None:
        evidence["high_role_response"] = _response_evidence(high_response)
    return evidence


def build_authenticated_dast_export(
    *,
    scan_id: str,
    target: str,
    role_bundles: Optional[List[Dict[str, Any]]] = None,
    role_diff_evidence: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Top-level export object for authenticated DAST analyst handoff."""
    return {
        "bundle_type": "authenticated-dast-replay-export",
        "scan_id": scan_id,
        "target": target,
        "role_sessions": role_bundles or [],
        "role_diff_evidence": role_diff_evidence or [],
        "redaction_applied": True,
        "generated_at": time.time(),
    }
