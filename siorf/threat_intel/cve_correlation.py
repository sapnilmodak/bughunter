"""Correlate a SaaS intake's declared tech stack against this deployment's
already-ingested CVE template library (siorf.storage.cve_template_repository).

This never fabricates CVE data: it only surfaces rows that already exist in
`cve_templates`, which is empty unless an operator has run the existing
feed-intel CVE sync (siorf.intel.feed_manager / the CVE template pipeline).
When nothing has been synced, correlation simply returns an empty list -
"no known-CVE corroboration available" is a true and useful answer here,
not a failure.

This is framework/language-level awareness ("this stack has historically
had CVEs"), not confirmed per-instance vulnerability - SaaS intake doesn't
capture component versions, so no CPE/version-range match is attempted.
"""
from __future__ import annotations

from typing import Any, Dict, List, Set

# Generic/structural tags that aren't product names and would otherwise
# return noisy, irrelevant CVE search hits.
NON_PRODUCT_TAGS = {
    "api", "public_api", "tenant", "identity", "cloud", "saas", "webhook",
    "oauth2", "oidc", "saml_sso", "password", "mfa", "magic_link",
    "third_party", "payment",
}


def _candidate_products(capability_tags: Set[str]) -> List[str]:
    return sorted(tag for tag in capability_tags if tag and tag not in NON_PRODUCT_TAGS and len(tag) > 2)


async def correlate_tech_stack_cves(cve_repo: Any, capability_tags: Set[str], *, per_component_limit: int = 3) -> List[Dict[str, Any]]:
    matches: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    for product in _candidate_products(capability_tags):
        try:
            results, _total = await cve_repo.search(q=product, limit=per_component_limit)
        except Exception:
            continue
        for row in results:
            cve_id = row.get("cve_id")
            if not cve_id or cve_id in seen_ids:
                continue
            seen_ids.add(cve_id)
            matches.append(
                {
                    "cve_id": cve_id,
                    "matched_component": product,
                    "severity": row.get("severity"),
                    "cvss_score": row.get("cvss_score"),
                    "title": row.get("title"),
                }
            )
    return matches


def has_high_severity_match(cve_matches: List[Dict[str, Any]]) -> bool:
    return any(str(m.get("severity") or "").lower() in {"critical", "high"} for m in cve_matches)
