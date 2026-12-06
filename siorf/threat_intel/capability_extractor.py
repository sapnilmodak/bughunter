"""Normalize SaaS intake evidence into selection-safe architecture tags."""
from __future__ import annotations
from typing import Any, Dict, Set

ALIASES = {"amazon web services": "aws", "k8s": "kubernetes", "postgres": "postgresql", "next.js": "nextjs", "github actions": "github_actions", "google cloud": "gcp"}
def _tag(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    return ALIASES.get(normalized, normalized.replace(" ", "_"))
def extract_capability_tags(intake: Dict[str, Any], *, dfd: Dict[str, Any] | None = None) -> Set[str]:
    tags: Set[str] = set()
    for values in (intake.get("tech_stack") or {}).values():
        if isinstance(values, list): tags.update(filter(None, (_tag(value) for value in values)))
    for method, enabled in (intake.get("auth_methods") or {}).items():
        if enabled is True: tags.add(_tag(method))
    for integration in intake.get("third_party_integrations") or []:
        if isinstance(integration, dict): tags.update(filter(None, (_tag(integration.get(key)) for key in ("type", "auth_type"))))
    for asset in intake.get("cloud_assets") or []: tags.add(_tag(asset))
    if intake.get("tenants"): tags.add("tenant")
    if intake.get("api_endpoints"): tags.update({"api", "public_api"})
    if dfd:
        tags.update(_tag(node.get("kind")) for node in dfd.get("nodes", []) if node.get("kind"))
    return tags
def extract_context_tags(threat: Dict[str, Any], dfd: Dict[str, Any]) -> Set[str]:
    tags = {_tag(threat.get("boundary")), _tag(threat.get("asset"))}
    for node in dfd.get("nodes", []):
        if node.get("zone") in {"public", "edge", "identity"}: tags.add(_tag(node["zone"]))
    return {tag for tag in tags if tag}
