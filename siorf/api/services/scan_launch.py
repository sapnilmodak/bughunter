"""The authorization steps every user-requested scan goes through before ScanService.create_scan.

Shared by REST create and clone, finding retest and GraphQL, so no entry point can skip
the workspace, quota or campaign checks. The Authorized Targets allow-list and the owner
stamp are enforced inside ScanService.create_scan (pass ``requesting_user``).
"""

from typing import Any, Dict, Optional, Tuple

from siorf.api.auth.rbac import check_workspace_scan_quota, enforce_workspace
from siorf.billing.entitlements import enforcement_enabled, is_exempt
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Written by the server only. A caller-supplied value would forge ownership or tenancy.
SERVER_OWNED_KEYS = ("_owner_user_id", "_workspace_id")


async def authorize_scan_launch(
    db: Any,
    user: Dict[str, Any],
    target: str,
    config: Optional[Dict[str, Any]],
    workspace_id: Optional[str],
) -> Tuple[Dict[str, Any], Optional[str]]:
    """Return (config to launch with, checked workspace id); raises HTTPException when refused."""
    clean = {k: v for k, v in (config or {}).items() if k not in SERVER_OWNED_KEYS}
    scoped_ws = await enforce_workspace(user, workspace_id, db=db)
    if scoped_ws:
        # While plan limits are enforced, platform administrators are exempt from them.
        if not (enforcement_enabled() and is_exempt(user)):
            await check_workspace_scan_quota(db, scoped_ws)
        clean["_workspace_id"] = scoped_ws
    # A scan bound to a campaign must be authorised by it (active, operator role, target in scope, ROE).
    await enforce_campaign_gate(db, user, scoped_ws, clean.get("campaign_id"), target, "scan")
    return clean, scoped_ws


async def stamp_workspace(db: Any, workspace_id: Optional[str], job_id: str) -> None:
    """Stamp the scan_jobs.workspace_id column (best-effort; the job config also holds it)."""
    if not workspace_id:
        return
    try:
        await db.execute("UPDATE scan_jobs SET workspace_id = ? WHERE job_id = ?", (workspace_id, job_id))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to stamp workspace_id on scan %s: %s", job_id, exc)
