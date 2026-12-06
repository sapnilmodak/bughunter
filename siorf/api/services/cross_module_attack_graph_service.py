"""
Cross-Module Attack Graph Service - aggregates findings across the
independent scan tables this codebase's network-layer modules write to
(network_discovery_scans, and scanner_module_runs for network-device-
posture / credentialed-infrastructure / active-directory-ldap) into the
single finding shape siorf/attack_graph/graph_builder.py already consumes,
then reuses that existing, unmodified graph-building/chain-matching logic
rather than adding a second graph implementation.

Correlation is by exact `target` string match across tables - the caller
must use the same target label when scanning the same asset/range across
modules for this to connect them. Fuzzier IP/CIDR-containment correlation
(e.g. matching a network_discovery scan of 10.0.1.0/24 to a
network-device-posture scan of 10.0.1.1) is a reasonable future
improvement, not attempted here.
"""

from typing import Any, Dict, List, Optional

from siorf.api.services.network_discovery_service import NetworkDiscoveryService
from siorf.api.services.scanner_modules_service import ScannerModulesService
from siorf.attack_graph import build_attack_graph

_NETWORK_MODULE_IDS = ["network-device-posture", "credentialed-infrastructure", "active-directory-ldap"]

_SOURCE_TYPE_BY_MODULE_ID = {
    "network-device-posture": "network_device_posture",
    "credentialed-infrastructure": "credentialed_infrastructure",
    "active-directory-ldap": "active_directory",
}

# Ports treated as reaching a sensitive backend directly, for a slightly
# higher severity than "just an open port" - deliberately small and
# conservative (management/db/remote-access ports only).
_SENSITIVE_PORTS = {22, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017}


def normalize_network_discovery_findings(scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for host in scan_results.get("hosts", []) or []:
        ip = str(host.get("ip") or "")
        for port in host.get("ports", []) or []:
            port_number = port.get("port")
            protocol = port.get("protocol", "tcp")
            service = port.get("service_guess") or "unknown service"
            label = f"Open {protocol} port {port_number} ({service})"
            description = f"{label} on {ip}."
            if port.get("banner"):
                description += f" Banner: {port['banner']}"
            findings.append({
                "vulnerability": label,
                "type": "open_port",
                "description": description,
                "endpoint": ip,
                "severity": "low" if port_number in _SENSITIVE_PORTS else "info",
                "source_scan_type": "network_discovery",
            })
    return findings


def normalize_scanner_module_findings(module_id: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    source_type = _SOURCE_TYPE_BY_MODULE_ID.get(module_id, module_id)
    normalized: List[Dict[str, Any]] = []
    for f in findings:
        evidence = f.get("evidence") or {}
        endpoint = (
            evidence.get("target_host") or evidence.get("host") or evidence.get("url")
            or evidence.get("ldap_url") or ""
        )
        normalized.append({
            "vulnerability": f.get("title") or f.get("id") or "",
            "type": f.get("id"),
            "description": f.get("description") or "",
            "endpoint": str(endpoint),
            "severity": f.get("severity", "info"),
            "source_scan_type": source_type,
        })
    return normalized


async def build_cross_module_attack_graph(
    target: str, db: Optional[Any] = None, access: Optional[Any] = None
) -> Dict[str, Any]:
    """
    Assembles the most recent *completed* scan/run for each contributing
    module against `target`, normalizes their findings, and builds a single
    attack graph over the combination via the existing build_attack_graph().
    Returns the graph plus a `sources` list of what actually contributed,
    so an empty graph is distinguishable from "nothing scanned yet" vs.
    "scanned, nothing found". ``access`` (a ``RecordAccess``) limits it to the
    records one user may see; ``None`` is for trusted internal callers.
    """
    if db is None:
        from siorf.api.dependencies import get_database
        db = await get_database()

    network_discovery_service = NetworkDiscoveryService(db)
    scanner_modules_service = ScannerModulesService(db)

    all_findings: List[Dict[str, Any]] = []
    sources: List[Dict[str, Any]] = []

    nd_scans = await network_discovery_service.list_scans(
        status="completed", target=target, limit=1, access=access
    )
    if nd_scans:
        full = await network_discovery_service.get_scan(nd_scans[0]["scan_id"])
        if full:
            nd_findings = normalize_network_discovery_findings(full.get("results") or {})
            all_findings.extend(nd_findings)
            sources.append({
                "source_scan_type": "network_discovery",
                "scan_id": full["scan_id"],
                "finding_count": len(nd_findings),
            })

    for module_id in _NETWORK_MODULE_IDS:
        runs = await scanner_modules_service.list_runs(
            module_id=module_id, status="completed", target=target, limit=1, access=access
        )
        if not runs:
            continue
        full = await scanner_modules_service.get_run(runs[0]["run_id"])
        if not full:
            continue
        module_findings = (full.get("results") or {}).get("findings") or []
        normalized = normalize_scanner_module_findings(module_id, module_findings)
        all_findings.extend(normalized)
        sources.append({
            "source_scan_type": _SOURCE_TYPE_BY_MODULE_ID[module_id],
            "run_id": full["run_id"],
            "finding_count": len(normalized),
        })

    graph = build_attack_graph(f"cross-module-{target}", all_findings)
    graph["target"] = target
    graph["sources"] = sources
    return graph
