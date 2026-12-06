"""
Metasploit orchestration API - drives the operator's OWN msfrpcd against an
AUTHORIZED target and returns the console output as evidence.

Every run is gated four ways: the caller needs poc:execute (admin-only) + the
redteam entitlement, the target must be an active authorized_targets row
(is_authorized / is_network_authorized), AND the run must be authorised by an
active campaign (siorf.campaigns.gate) whose scope, rules of engagement,
testing window and rate limit cover this target. A campaign is MANDATORY for
every Metasploit run - unlike scans it never falls back to CAMPAIGN_REQUIRED_
FOR_SCANS, because live exploitation is the highest-risk action on the
platform. The platform ships no exploits; it only talks to the Metasploit
instance the operator runs.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.attack_engine.metasploit_adapter import MsfConn, msf_run_module, msf_status
from siorf.billing.entitlements import require_entitlement
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)
router = APIRouter(prefix="/api/v1/metasploit", tags=["metasploit"])


class MsfConnBody(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    port: int = Field(55553, ge=1, le=65535)
    username: str = Field("msf", max_length=128)
    password: str = Field(..., max_length=512)
    ssl: bool = True
    timeout: float = Field(30.0, ge=1, le=120)

    def to_conn(self) -> MsfConn:
        return MsfConn(host=self.host, port=self.port, username=self.username,
                       password=self.password, ssl=self.ssl, timeout=self.timeout)


class MsfRunBody(MsfConnBody):
    module_type: str = Field(..., description="auxiliary | exploit | post")
    module_name: str = Field(..., min_length=1, max_length=256)
    options: Dict[str, Any] = Field(default_factory=dict)
    target: str = Field(..., min_length=1, max_length=512, description="Must be an active authorized_targets entry")
    read_timeout: float = Field(120.0, ge=5, le=600)
    campaign_id: str = Field(..., min_length=1, max_length=64,
                             description="REQUIRED active campaign authorising live exploitation of this target")


@router.post("/status", dependencies=[Depends(require_entitlement("redteam", charge=False))])
async def metasploit_status(
    body: MsfConnBody,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PURPLE_READ)),
) -> Dict[str, Any]:
    """Probe the operator's msfrpcd (reachable? authenticated? version)."""
    return await msf_status(body.to_conn())


@router.post("/run", dependencies=[Depends(require_entitlement("redteam", charge=False))])
async def metasploit_run(
    body: MsfRunBody,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.POC_EXECUTE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    db: Any = Depends(get_database),
) -> Dict[str, Any]:
    """Run ONE module against an authorized target via the operator's msfrpcd."""
    target = body.target.strip()
    repo = AuthorizedTargetsRepository(db)
    allowed, row = await repo.is_authorized(target)
    if not allowed:
        allowed, row = await repo.is_network_authorized(target)
    if not allowed:
        raise HTTPException(
            status_code=403,
            detail="Target is not an active authorized_targets entry. Add it (with scope/expiry) before running Metasploit against it.",
        )

    # Campaign authorization is MANDATORY for live exploitation: require an active
    # campaign + workspace, then let the shared execution gate confirm the target
    # is in scope, the ROE permits active adversary emulation, the testing window
    # is open and the start-rate limit is not exceeded. Engine 'purple_team' reuses
    # the existing ROE action vocabulary (no governance change); swap to a dedicated
    # 'exploitation' action once the governance owner defines one.
    workspace_id = (x_workspace_id or "").strip() or None
    if not workspace_id:
        raise HTTPException(
            status_code=422,
            detail="X-Workspace-Id header is required: Metasploit runs must be authorised by a campaign in a workspace.",
        )
    campaign = await enforce_campaign_gate(
        db, current_user, workspace_id, body.campaign_id, target, "purple_team",
    )
    if not campaign:
        raise HTTPException(
            status_code=422,
            detail="A valid, active campaign_id is required to authorise this Metasploit run.",
        )

    operator = str(current_user.get("user_id", "unknown"))
    # Audit the attempt BEFORE running (who/what/where) - never the password.
    logger.warning(
        "AUDIT metasploit.run operator=%s target=%s module=%s/%s campaign=%s engagement=%s",
        operator, target, body.module_type, body.module_name, body.campaign_id,
        (row or {}).get("engagement_name"),
    )
    result = await msf_run_module(
        body.to_conn(), body.module_type, body.module_name, body.options, rhosts=target,
        read_timeout=body.read_timeout,
    )
    logger.warning("AUDIT metasploit.run.result operator=%s target=%s ran=%s sessions=%s",
                   operator, target, result.get("ran"), result.get("session_count"))
    return {
        "target": target,
        "campaign_id": body.campaign_id,
        "engagement": (row or {}).get("engagement_name"),
        "operator": operator,
        "ran_at": time.time(),
        **result,
    }
