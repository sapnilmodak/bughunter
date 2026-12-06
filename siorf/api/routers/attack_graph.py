"""
Cross-Module Attack Graph API - a computed, read-only correlation view over
network_discovery_scans and scanner_module_runs (network-device-posture /
credentialed-infrastructure / active-directory-ldap), reusing the existing
siorf/attack_graph chain-matching engine rather than a second graph
implementation. See siorf/api/services/cross_module_attack_graph_service.py
for the correlation logic (exact-target-string match across tables).
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.cross_module_attack_graph_service import build_cross_module_attack_graph
from siorf.api.services.record_tenancy import RecordAccess, record_access

router = APIRouter(prefix="/api/v1/attack-graph", tags=["attack-graph"])


@router.get("/cross-module")
async def get_cross_module_attack_graph(
    target: str = Query(..., min_length=1, description="Exact target label used across the scans to correlate (e.g. '10.0.1.0/24')"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ATTACK_GRAPH_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """
    Aggregates the most recent completed network_discovery/network-device-
    posture/credentialed-infrastructure/active-directory-ldap results for
    `target` into a single attack graph with cross-domain chain matches.
    Returns an empty graph (sources: []) rather than 404 when nothing has
    been scanned for that target yet - an empty result is a valid answer,
    not an error.
    """
    target = target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target must not be empty")
    return await build_cross_module_attack_graph(target, access=access)
