"""Airgapped attack intelligence APIs."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.attack_engine.oob_listener import oob_listener_status
from siorf.core.ml_feature_store import MLFeatureStore


router = APIRouter(prefix="/api/v1/attack-intelligence", tags=["attack-intelligence"])


@router.get("/oob/status")
async def get_oob_listener_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """
    Whether the live HTTP/DNS OOB listeners are actually running - check
    this before relying on live capture, since a listener can be enabled
    in config but fail to bind (port conflict, missing permission) and
    silently fall back to manual log-import only.
    """
    return oob_listener_status()


class OOBLogImportRequest(BaseModel):
    scan_id: str = Field(..., min_length=1)
    log_text: str = Field(..., min_length=1)
    source: str = Field("manual-log-import", min_length=1)


async def _canary_visible(
    db: Any, user: Dict[str, Any], canary: Optional[Dict[str, Any]], scoped_ws: Optional[str]
) -> bool:
    """Whether this caller may read or add observations for a canary.

    Workspace canaries need membership; others belong to their owner. Canaries
    with no recorded ownership (or no canary at all) are admin-only. The scan
    pipeline mints canaries without an identity, so for those the owner is
    taken from the scan job named by scan_id.
    """
    is_admin = str(user.get("role", "")).lower() == "admin"
    if canary is None or "owner_user_id" not in canary:
        return is_admin and scoped_ws is None
    owner, workspace = canary.get("owner_user_id"), canary.get("workspace_id")
    if not owner and not workspace:
        job = await db.fetchone(
            "SELECT config, workspace_id FROM scan_jobs WHERE job_id = ?", (canary.get("scan_id"),)
        )
        if job:
            config = job["config"]
            if isinstance(config, str):
                try:
                    config = json.loads(config)
                except ValueError:
                    config = {}
            config = config if isinstance(config, dict) else {}
            owner = config.get("_owner_user_id")
            workspace = job["workspace_id"] or config.get("_workspace_id")
    if scoped_ws is not None:
        return workspace == scoped_ws  # membership already enforced by the caller
    if is_admin:
        return True
    if workspace:
        try:
            await enforce_workspace(user, workspace, db=db)
        except HTTPException as exc:
            if exc.status_code != 403:
                raise
            return False
        return True
    return bool(owner) and str(owner) == str(user.get("user_id") or "")


@router.post("/oob/import-log")
async def import_oob_log(
    payload: OOBLogImportRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Workspace scope for tenant isolation"),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    scoped_ws = await enforce_workspace(current_user, x_workspace_id or workspace_id, db=db)
    collaborator = AirgappedCollaborator()
    allowed = [
        canary["token"]
        for canary in collaborator.canaries_for_scan(payload.scan_id)
        if await _canary_visible(db, current_user, canary, scoped_ws)
    ]
    return collaborator.import_log_text(
        scan_id=payload.scan_id,
        text=payload.log_text,
        source=payload.source,
        allowed_tokens=allowed,
    )


@router.get("/oob/{token}/observations")
async def get_oob_observations(
    token: str,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Workspace scope for tenant isolation"),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    scoped_ws = await enforce_workspace(current_user, x_workspace_id or workspace_id, db=db)
    collaborator = AirgappedCollaborator()
    observations = []
    # A hidden token answers exactly like an unknown one.
    if await _canary_visible(db, current_user, collaborator.canary_for(token), scoped_ws):
        observations = collaborator.observations_for(token)
    return {"token": token, "observations": observations, "count": len(observations)}


@router.get("/ml/features")
async def list_ml_features(
    limit: int = 1000,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    rows = MLFeatureStore().latest(limit=limit)
    return {"items": rows, "total": len(rows), "limit": limit}
