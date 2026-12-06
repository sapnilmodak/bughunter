"""Execution gate shared by every engine that starts target-facing work (scans, recon, network discovery).

A request that names a campaign is authorised by that campaign (active, operator role, target in scope, ROE window/rate/forbidden actions) or refused. With
CAMPAIGN_REQUIRED_FOR_SCANS=true a campaign is mandatory. Start-time check only; running work is stopped by campaigns.maintenance when the campaign leaves 'active'."""
from __future__ import annotations

import os
from typing import Any, Dict, Optional, Sequence

from fastapi import HTTPException

from siorf.api.auth.rbac import enforce_workspace
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import service_for
from siorf.intelligence.errors import IntelligenceError


def campaign_required() -> bool:
    return os.getenv("CAMPAIGN_REQUIRED_FOR_SCANS", "").lower() in ("1", "true", "yes")


async def enforce_campaign_gate(db: Any, user: Dict[str, Any], workspace_id: Optional[str], campaign_id: Optional[str], target: str, engine: str,
                                extra_targets: Sequence[str] = (), recheck: bool = False) -> Optional[Dict[str, Any]]:
    if not campaign_id and not campaign_required():
        return None
    ws = await enforce_workspace(user, workspace_id, db) if workspace_id else None
    if not (campaign_id and ws):
        raise HTTPException(status_code=422, detail="this deployment requires a campaign_id and a workspace (X-Workspace-Id) for every target-facing run")
    try:
        more: Dict[str, Any] = {"extra_targets": tuple(extra_targets)} if extra_targets else {}
        if recheck:  # an already admitted run checked again: it does not count against the start-rate limit
            more["recheck"] = True
        return await service_for(db).authorize_execution(ws, Actor.from_user(user), str(campaign_id), target, engine=engine, **more)
    except IntelligenceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
