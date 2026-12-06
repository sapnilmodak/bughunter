"""
Evidence adapter for SaaS threat modeling.

Turns the real Attack-Surface-Management picture (asm_assets, populated by
recon/ingest) into an "observed profile": discovered hosts, services and
endpoints shaped into data-flow-diagram nodes/edges, detected technology
components, and a reconciliation of what the intake *declared* against what
recon actually *observed*.

This is what makes a generated threat model evidence-driven instead of
template-only: the model builds its DFD and per-element STRIDE from these
real assets rather than a fixed six-node sketch. It is read-only and never
contacts a target - it only reads what ASM already recorded.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Keep generated graphs legible and bounded regardless of surface size.
MAX_NODES_PER_KIND = 20
ASSET_FETCH_LIMIT = 500


def _criticality(severity: Optional[str], risk_score: Any) -> str:
    sev = str(severity or "").lower()
    try:
        score = float(risk_score or 0)
    except (TypeError, ValueError):
        score = 0.0
    if sev == "critical" or score >= 90:
        return "critical"
    if sev == "high" or score >= 70:
        return "high"
    if sev == "medium" or score >= 40:
        return "medium"
    return "low"


_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:[-_.][0-9A-Za-z]+)?)")


def _service_component(asset: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return (product, version) detected for a service asset.

    Product comes from the recon service guess; version is read from asset
    metadata when present, else parsed from the service banner/value (e.g.
    ``nginx/1.18.0``, ``api.host:5432 postgres 14.2``).
    """
    meta = asset.get("metadata") or {}
    guess = meta.get("service_guess") or meta.get("service") or meta.get("product")
    product = str(guess).strip().lower() if guess else None
    version = meta.get("version") or meta.get("product_version")
    if not version:
        haystack = f"{meta.get('service_guess') or ''} {meta.get('banner') or ''} {asset.get('value') or ''}"
        m = _VERSION_RE.search(haystack)
        version = m.group(1) if m else None
    # Strip a version accidentally captured into the product name.
    if product:
        product = _VERSION_RE.sub("", product).replace("/", " ").strip() or product
    return (product, str(version).strip() if version else None)


def _intake_domains(intake: Dict[str, Any]) -> List[str]:
    domains: List[str] = []
    for value in (intake.get("domains") or []):
        if value:
            domains.append(str(value).strip())
    for sub in (intake.get("subdomains") or []):
        if sub:
            domains.append(str(sub).strip())
    # De-dupe, keep order.
    seen: Set[str] = set()
    ordered = []
    for d in domains:
        key = d.lower()
        if key and key not in seen:
            seen.add(key)
            ordered.append(d)
    return ordered


def extract_code_evidence(discovery_jobs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pull detected routes + auth signals from code-audit discovery jobs.

    Reads the candidate payloads shaped by
    saas_intake_discovery_mapping.map_zip_analysis_to_intake_candidate. Only
    code-sourced endpoint fields are used (recon jobs flow through ASM instead).
    """
    from itertools import zip_longest
    routes: List[Dict[str, Any]] = []
    auth_signals: Dict[str, Any] = {}
    seen: Set[str] = set()
    for job in discovery_jobs or []:
        fields = ((job.get("candidate") or {}).get("fields") or {})
        ep_field = fields.get("api_endpoints") or {}
        if "code" not in str(ep_field.get("source") or ""):
            continue
        items = ep_field.get("new_items") or ep_field.get("suggested") or []
        evidence = ep_field.get("evidence") or []
        for ep, ev in zip_longest(items, evidence):
            if not ep or str(ep) in seen:
                continue
            seen.add(str(ep))
            routes.append({"endpoint": str(ep), "file": (ev or {}).get("file"), "line": (ev or {}).get("line")})
        auth_field = fields.get("auth_methods") or {}
        if isinstance(auth_field.get("suggested"), dict):
            auth_signals.update(auth_field["suggested"])
    return {"routes": routes, "auth_signals": auth_signals}


async def build_observed_profile(asm_service: Any, intake: Dict[str, Any], access: Any = None,
                                 code_evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Read ASM assets for the intake's declared domains and shape an observed profile.

    ``code_evidence`` (optional) adds SAST/code-graph findings - detected routes
    and auth signals from a code audit - as DFD nodes, so the model reflects the
    application's own code surface, not only its network surface.

    Resilient by design: any failure returns ``available: False`` with an
    ``error`` note so threat-model generation falls back to the template path
    instead of erroring.
    """
    code_routes = [r for r in ((code_evidence or {}).get("routes") or []) if r.get("endpoint")]
    domains = _intake_domains(intake)
    buckets: Dict[str, List[Dict[str, Any]]] = {"subdomain": [], "ip": [], "service": [], "endpoint": [], "directory": []}
    components: Set[str] = set()
    versions: Set[str] = set()

    try:
        targets = domains or [None]  # None = all visible, for intakes with no declared domain
        seen_keys: Set[str] = set()
        for target in targets:
            page = await asm_service.list_assets(root_target=target, limit=ASSET_FETCH_LIMIT, access=access)
            for asset in (page.get("items") or []):
                atype = str(asset.get("asset_type") or "").lower()
                if atype not in buckets:
                    continue
                key = f"{atype}|{asset.get('value')}"
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                buckets[atype].append(asset)
                if atype == "service":
                    comp, ver = _service_component(asset)
                    if comp:
                        components.add(comp)
                        if ver:
                            versions.add(f"{comp} {ver}")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Evidence adapter could not read ASM assets: {exc}", exc_info=True)
        return {"available": False, "error": str(exc), "root_targets": domains,
                "assets": buckets, "nodes": [], "edges": [], "detected_components": [], "detected_versions": [],
                "stats": {"total": 0}, "reconciliation": {"observed_not_declared": [], "declared_not_observed": [], "notes": []}}

    total = sum(len(v) for v in buckets.values())
    if total == 0 and not code_routes:
        return {"available": False, "error": None, "root_targets": domains,
                "assets": buckets, "nodes": [], "edges": [], "detected_components": [], "detected_versions": [],
                "stats": {"total": 0},
                "reconciliation": {"observed_not_declared": [], "declared_not_observed": [],
                                   "notes": ["No ASM assets recorded for the declared domains. Run or ingest a recon scan on the ASM page to make this model evidence-driven."]}}

    nodes, edges = _build_graph(buckets, intake, code_routes)
    reconciliation = _reconcile(intake, buckets, code_routes)
    high_or_crit = sum(1 for v in buckets.values() for a in v if _criticality(a.get("severity"), a.get("risk_score")) in {"high", "critical"})
    max_risk = max((float(a.get("risk_score") or 0) for v in buckets.values() for a in v), default=0.0)

    return {
        "available": True,
        "error": None,
        "root_targets": domains,
        "assets": buckets,
        "nodes": nodes,
        "edges": edges,
        "detected_components": sorted(components),
        "detected_versions": sorted(versions),
        "sources": [s for s, on in (("asm", total > 0), ("code_audit", bool(code_routes))) if on],
        "stats": {
            "total": total,
            "by_type": {k: len(v) for k, v in buckets.items()},
            "code_routes": len(code_routes),
            "high_or_critical": high_or_crit,
            "max_risk": round(max_risk, 2),
        },
        "reconciliation": reconciliation,
    }


def _node(node_id: str, label: str, kind: str, zone: str, criticality: str, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"id": node_id, "label": label, "kind": kind, "zone": zone, "criticality": criticality,
            "capability_tags": [], "evidence": True, "meta": meta or {}}


def _build_graph(buckets: Dict[str, List[Dict[str, Any]]], intake: Optional[Dict[str, Any]] = None,
                 code_routes: Optional[List[Dict[str, Any]]] = None) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Anchor nodes + evidence nodes from real assets, bounded per kind."""
    intake = intake or {}
    code_routes = code_routes or []
    nodes: List[Dict[str, Any]] = [
        _node("browser", "Browser / API client", "client", "public", "medium"),
        _node("edge", "Public edge (discovered hosts)", "frontend", "edge", "medium"),
        _node("api", "Application API", "api", "application", "high"),
        _node("db", "Application datastore", "database", "data", "critical"),
    ]
    edges: List[Dict[str, Any]] = [
        {"source": "browser", "target": "edge", "label": "user/API traffic", "protocol": "HTTPS", "boundary": "auth boundary"},
        {"source": "edge", "target": "api", "label": "routed requests", "protocol": "HTTPS/JSON", "boundary": "auth boundary"},
        {"source": "api", "target": "db", "label": "tenant-scoped reads/writes", "protocol": "SQL/ORM", "boundary": "tenant boundary"},
    ]

    def ranked(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return sorted(items, key=lambda a: float(a.get("risk_score") or 0), reverse=True)[:MAX_NODES_PER_KIND]

    for i, asset in enumerate(ranked(buckets.get("subdomain") or []), start=1):
        nid = f"host-{i}"
        crit = _criticality(asset.get("severity"), asset.get("risk_score"))
        nodes.append(_node(nid, str(asset.get("value")), "host", "edge", crit,
                           {"risk_score": asset.get("risk_score"), "severity": asset.get("severity")}))
        edges.append({"source": "browser", "target": nid, "label": "discovered host", "protocol": "HTTPS", "boundary": "auth boundary"})
        edges.append({"source": nid, "target": "api", "label": "serves application", "protocol": "HTTPS", "boundary": "auth boundary"})

    for i, asset in enumerate(ranked(buckets.get("service") or []), start=1):
        nid = f"service-{i}"
        crit = _criticality(asset.get("severity"), asset.get("risk_score"))
        meta = asset.get("metadata") or {}
        label = str(asset.get("value"))
        comp, ver = _service_component(asset)
        nodes.append(_node(nid, label, "service", "network", crit,
                           {"port": meta.get("port"), "component": comp, "version": ver, "risk_score": asset.get("risk_score")}))
        edges.append({"source": "api", "target": nid, "label": f"uses {comp or 'service'}{(' ' + ver) if ver else ''}", "protocol": "internal", "boundary": "platform boundary"})

    # Identity provider and third-party integrations are declared, not recon-observable,
    # but belong in the evidence graph so evidence mode does not lose that surface.
    auth = intake.get("auth_methods") or {}
    if any(auth.get(k) for k in ("oauth2", "oidc", "saml_sso", "mfa", "password")):
        nodes.append(_node("auth", "Identity provider / SSO", "identity", "identity", "high",
                           {"methods": [k for k, v in auth.items() if v]}))
        edges.append({"source": "api", "target": "auth", "label": "login / token validation", "protocol": "OIDC/SAML/OAuth2", "boundary": "identity boundary"})
    for i, integration in enumerate((intake.get("third_party_integrations") or [])[:MAX_NODES_PER_KIND], start=1):
        nid = f"integration-{i}"
        nodes.append(_node(nid, str(integration.get("name") or f"Integration {i}"), "third_party", "third_party", "high"))
        edges.append({"source": "api", "target": nid, "label": "integration API call", "protocol": "HTTPS", "boundary": "third-party boundary"})
    for i, tenant in enumerate((intake.get("tenants") or [])[:MAX_NODES_PER_KIND], start=1):
        nid = f"tenant-{i}"
        nodes.append(_node(nid, str(tenant.get("name") or f"Tenant {i}"), "tenant", "tenant", "high"))
        edges.append({"source": "api", "target": nid, "label": "tenant context / authorization", "protocol": "internal", "boundary": "tenant boundary"})

    endpoints = ranked(buckets.get("endpoint") or [])
    if endpoints:
        for i, asset in enumerate(endpoints, start=1):
            nid = f"endpoint-{i}"
            crit = _criticality(asset.get("severity"), asset.get("risk_score"))
            meta = asset.get("metadata") or {}
            path = urlparse(str(asset.get("value"))).path or str(asset.get("value"))
            nodes.append(_node(nid, path, "endpoint", "application", crit,
                               {"status_code": meta.get("status_code"), "url": asset.get("value")}))
            edges.append({"source": "api", "target": nid, "label": "exposes endpoint", "protocol": "HTTPS/JSON", "boundary": "auth boundary"})

    # SAST / code-graph: routes detected in the application's own source.
    seen_paths: Set[str] = {str((n.get("meta") or {}).get("url") or n.get("label") or "") for n in nodes}
    added = 0
    for route in code_routes:
        if added >= MAX_NODES_PER_KIND:
            break
        path = str(route.get("endpoint") or "").strip()
        if not path or path in seen_paths:
            continue
        seen_paths.add(path)
        added += 1
        nid = f"code-endpoint-{added}"
        nodes.append(_node(nid, path, "endpoint", "application", "medium",
                           {"source": "code_audit", "file": route.get("file"), "line": route.get("line")}))
        edges.append({"source": "api", "target": nid, "label": "code-defined route", "protocol": "HTTPS/JSON", "boundary": "auth boundary"})

    return nodes, edges


def _reconcile(intake: Dict[str, Any], buckets: Dict[str, List[Dict[str, Any]]],
               code_routes: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Declared (intake) vs observed (recon) drift - the honest signal."""
    declared_eps = {str(e).strip().lower() for e in (intake.get("api_endpoints") or []) if e}
    observed_ep_paths = set()
    for asset in buckets.get("endpoint") or []:
        val = str(asset.get("value") or "")
        observed_ep_paths.add(val.strip().lower())
        p = urlparse(val).path
        if p:
            observed_ep_paths.add(p.strip().lower())

    observed_not_declared = sorted(
        {str(a.get("value")) for a in (buckets.get("endpoint") or [])}
        - {e for e in declared_eps}
    )[:50]
    declared_not_observed = sorted(
        e for e in declared_eps
        if e not in observed_ep_paths and not any(e in op or op in e for op in observed_ep_paths)
    )[:50]

    code_paths = {str(r.get("endpoint") or "").strip().lower() for r in (code_routes or []) if r.get("endpoint")}
    code_not_declared = sorted(
        p for p in code_paths
        if p not in declared_eps and not any(p in e or e in p for e in declared_eps)
    )[:50]

    notes: List[str] = []
    if observed_not_declared:
        notes.append(f"{len(observed_not_declared)} endpoint(s) recon found that the intake did not declare - attack surface the questionnaire missed.")
    if declared_not_observed:
        notes.append(f"{len(declared_not_observed)} declared endpoint(s) recon did not observe - verify they exist or are reachable.")
    if code_not_declared:
        notes.append(f"{len(code_not_declared)} route(s) found in source code that the intake did not declare.")
    return {
        "observed_not_declared": observed_not_declared,
        "declared_not_observed": declared_not_observed,
        "code_not_declared": code_not_declared,
        "notes": notes,
    }
