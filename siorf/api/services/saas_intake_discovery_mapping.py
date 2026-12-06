"""
Pure mapping functions: recon results / codebase static-analysis output ->
a SaaS-intake "candidate" payload shaped for the discovery review UI.

No I/O here. Every field carries a confidence level and source so the
frontend can render high-confidence recon findings differently from
low-confidence codebase keyword heuristics, and never silently overwrite an
intake - see siorf/api/routers/saas_intake_discovery.py's /apply endpoint
for how a candidate actually gets merged in, only after explicit per-field
user acceptance.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository


def _domain_from_target(value: str) -> str:
    # Same rule as the authorization gate, so the suggested domain is always the host
    # that was authorized and contacted ("" when the target is ambiguous).
    return AuthorizedTargetsRepository._extract_domain(value)


def _field(
    suggested: Any,
    confidence: str,
    source: str,
    new_items: Optional[List[str]] = None,
    evidence: Optional[List[Dict[str, Any]]] = None,
    caveat: Optional[str] = None,
) -> Dict[str, Any]:
    field: Dict[str, Any] = {"suggested": suggested, "confidence": confidence, "source": source}
    if new_items is not None:
        field["new_items"] = new_items
    if evidence is not None:
        field["evidence"] = evidence
    if caveat:
        field["caveat"] = caveat
    return field


def map_recon_to_intake_candidate(target: str, recon_results: Dict[str, Any]) -> Dict[str, Any]:
    """Map raw ReconEngine.run_recon() output to intake candidate fields."""
    domain = _domain_from_target(target)
    subdomains = [
        str(item.get("name") or "").strip()
        for item in (recon_results.get("subdomains") or [])
        if isinstance(item, dict) and item.get("name")
    ]
    endpoints = [
        str(item.get("url") or "").strip()
        for item in (recon_results.get("endpoints") or [])
        if isinstance(item, dict) and item.get("url")
    ]

    fields: Dict[str, Any] = {}
    if domain:
        fields["domains"] = _field([domain], "high", "recon_root_target", new_items=[domain])
    if subdomains:
        fields["subdomains"] = _field(subdomains, "high", "recon_subdomain_enum", new_items=subdomains)
    if endpoints:
        fields["api_endpoints"] = _field(endpoints, "medium", "recon_endpoint_discovery", new_items=endpoints)

    return {
        "fields": fields,
        "unmapped_notes": [
            "tenants, roles, and cloud_assets have no reliable auto-discovery "
            "source from URL/domain recon and were left for manual entry.",
        ],
    }


_AUTH_SIGNAL_TO_METHOD = {
    "oauth2_signals": "oauth2",
    "saml_sso_signals": "saml_sso",
    "oidc_signals": "oidc",
    "mfa_signals": "mfa",
}


def map_zip_analysis_to_intake_candidate(
    routes: List[Dict[str, Any]],
    auth_signals: Dict[str, Any],
    files_scanned: int,
    files_skipped: int,
) -> Dict[str, Any]:
    """Map detect_routes()/detect_auth_business_controls() output (siorf/code_audit/deep_review.py) to intake candidate fields."""
    fields: Dict[str, Any] = {}
    unmapped_notes: List[str] = []

    endpoints = [str(r.get("endpoint") or "").strip() for r in routes if r.get("endpoint")]
    endpoints = [e for e in endpoints if e]
    if endpoints:
        evidence = [
            {"file": r.get("file"), "line": r.get("line"), "snippet": r.get("snippet")}
            for r in routes
            if r.get("endpoint")
        ][:50]
        fields["api_endpoints"] = _field(
            endpoints,
            "medium",
            "codebase_route_detection",
            new_items=endpoints,
            evidence=evidence,
            caveat="Detected via regex route-pattern matching on uploaded source - verify each path is a real, reachable API route before relying on it for scope.",
        )

    auth_suggested: Dict[str, bool] = {}
    if auth_signals.get("login_db_checks"):
        auth_suggested["password"] = True
    for signal_key, method_key in _AUTH_SIGNAL_TO_METHOD.items():
        if auth_signals.get(signal_key):
            auth_suggested[method_key] = True

    if auth_suggested:
        fields["auth_methods"] = _field(
            auth_suggested,
            "low",
            "codebase_keyword_heuristic",
            caveat=(
                "Keyword match only, not a confirmed integration - a hit only "
                "means related terms appear in the code, not that the auth "
                "method is live or correctly implemented. Confirm manually "
                "before relying on this for engagement scope."
            ),
        )

    if auth_signals.get("admin_auth_guards"):
        unmapped_notes.append(
            "Admin/role authorization guard code detected - consider adding "
            "authorization-matrix testing to scope and confirming tenant roles manually."
        )
    if auth_signals.get("payment_gateway_calls"):
        unmapped_notes.append(
            "Payment gateway integration code detected - consider adding a "
            "third-party integration entry for it manually (vendor/name not auto-extracted)."
        )

    unmapped_notes.append(
        f"Scanned {files_scanned} source file(s), skipped {files_skipped} "
        "(binaries, lockfiles, excluded directories, or oversized files)."
    )
    unmapped_notes.append(
        "tenants, roles, and cloud_assets have no reliable auto-discovery "
        "source from static code analysis and were left for manual entry."
    )

    return {"fields": fields, "unmapped_notes": unmapped_notes}
