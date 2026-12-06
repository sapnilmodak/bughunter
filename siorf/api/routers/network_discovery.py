"""
Network Discovery API Router - CIDR/IP-range host discovery + port/service
scanning.

Every scan target is checked against a hard kill switch
(NETWORK_SCAN_EXECUTION_ENABLED, default off - raw connect scanning across a
whole subnet is more invasive than recon's single-domain scope) and then
against authorized_targets (IP/CIDR-aware) before any network I/O runs,
mirroring the exact gate siorf/api/routers/recon.py uses.
"""

import asyncio
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.services.network_discovery_service import NetworkDiscoveryService, get_network_discovery_service
from siorf.api.services.record_tenancy import RecordAccess, record_access
from siorf.config import Config
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import launch
from siorf.network_discovery import NetworkDiscoveryEngine, NetworkDiscoveryError
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/network-discovery", tags=["network-discovery"])
logger = Logger.get_logger(__name__)

_authorized_targets_repo: Optional[AuthorizedTargetsRepository] = None


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    global _authorized_targets_repo
    if _authorized_targets_repo is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authorized_targets_repo = AuthorizedTargetsRepository(db)
    return _authorized_targets_repo


def _network_discovery_config() -> Dict[str, Any]:
    return Config().config.get("network_discovery", {})


class NetworkDiscoveryStartRequest(BaseModel):
    target: str = Field(
        ..., description="Bare IP or CIDR range (e.g. 10.0.1.0/24) - must fall inside an active "
                          "authorized_targets row that is itself an IP/CIDR"
    )
    campaign_id: Optional[str] = Field(None, max_length=64, description="Authorise this run through a campaign (scope, ROE, active status); needs X-Workspace-Id")


@router.post("/start", dependencies=[Depends(require_entitlement("network_discovery"))])
async def start_network_discovery(
    body: NetworkDiscoveryStartRequest,
    network_discovery_service: NetworkDiscoveryService = Depends(get_network_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.NETWORK_DISCOVERY_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    db=Depends(get_database),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """
    Start a network discovery scan against an authorized IP/CIDR range.

    Returns immediately with a scan_id; the scan runs in the background.
    Poll GET /{scan_id}/progress or GET /{scan_id} for results.
    """
    target = (body.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target must not be empty")

    cfg = _network_discovery_config()
    if not cfg.get("enabled", False):
        raise HTTPException(
            status_code=403,
            detail="Network discovery is disabled on this instance (NETWORK_SCAN_EXECUTION_ENABLED)",
        )

    authorized_targets_repo = await _get_authorized_targets_repo()
    is_authorized, _ = await authorized_targets_repo.is_network_authorized(target)
    if not is_authorized:
        raise HTTPException(
            status_code=403,
            detail=f"{target} is not fully contained in an authorized IP/CIDR range. "
                   f"Add it to authorized_targets first.",
        )
    from siorf.campaigns.gate import enforce_campaign_gate
    await enforce_campaign_gate(db, current_user, x_workspace_id, body.campaign_id, target, "network_discovery")

    scan_id = str(uuid.uuid4())

    await network_discovery_service.save_scan(
        scan_id=scan_id,
        target=target,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0},
        created_by=current_user.get("user_id", "unknown"),
        tenant_workspace_id=access.workspace_id,
    )

    job = {"scan_id": scan_id, "target": target}
    await launch(
        "network_discovery", scan_id,
        lambda: _run_network_discovery_background(
            network_discovery_service=network_discovery_service,
            authorized_targets_repo=authorized_targets_repo, **job),
        {"args": job, "who": actor(
            current_user, Permission.NETWORK_DISCOVERY_CREATE.value,
            workspace_id=x_workspace_id, campaign_id=body.campaign_id)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )

    return {"scan_id": scan_id, "status": "running", "message": "Network discovery scan started"}


async def _run_network_discovery_background(
    scan_id: str,
    target: str,
    network_discovery_service: NetworkDiscoveryService,
    authorized_targets_repo: AuthorizedTargetsRepository,
) -> None:
    cfg = _network_discovery_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 1800.0))
    engine = NetworkDiscoveryEngine(config=cfg, authorized_targets_repo=authorized_targets_repo)

    updates: set = set()  # progress writes still in flight

    def progress_callback(stage: str, progress: float) -> None:
        async def _update() -> None:
            try:
                await network_discovery_service.update_scan_status(
                    scan_id,
                    "running",
                    {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Progress callback error for %s: %s", scan_id, exc)

        try:
            task = asyncio.create_task(_update())
            updates.add(task)
            task.add_done_callback(updates.discard)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback scheduling error for %s: %s", scan_id, exc)

    try:
        try:
            results = await asyncio.wait_for(
                engine.run_discovery(target, progress_callback=progress_callback),
                timeout=timeout_seconds,
            )
        finally:
            await asyncio.gather(*updates, return_exceptions=True)
        await network_discovery_service.save_scan(
            scan_id=scan_id,
            target=target,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except NetworkDiscoveryError as exc:
        logger.warning("Network discovery %s failed for %s: %s", exc.code, scan_id, exc)
        await network_discovery_service.update_scan_status(
            scan_id, "failed", {"stage": exc.code, "error": str(exc)}
        )
    except asyncio.TimeoutError:
        logger.error("Network discovery timeout for %s after %ss", scan_id, timeout_seconds)
        await network_discovery_service.update_scan_status(
            scan_id, "failed", {"stage": "timeout", "error": f"Network discovery timed out after {timeout_seconds}s"}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background network discovery failed for %s: %s", scan_id, exc, exc_info=True)
        await network_discovery_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.get("")
async def list_network_discovery_scans(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    network_discovery_service: NetworkDiscoveryService = Depends(get_network_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.NETWORK_DISCOVERY_READ)),
    access: RecordAccess = Depends(record_access),
) -> List[Dict[str, Any]]:
    """List network discovery scans (lightweight - no full host/port payload)."""
    return await network_discovery_service.list_scans(status=status, limit=limit, offset=offset, access=access)


@router.get("/{scan_id}")
async def get_network_discovery_results(
    scan_id: str,
    network_discovery_service: NetworkDiscoveryService = Depends(get_network_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.NETWORK_DISCOVERY_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Get full network discovery scan results."""
    result = await network_discovery_service.get_scan(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Network discovery scan not found")
    return result


@router.get("/{scan_id}/progress")
async def get_network_discovery_progress(
    scan_id: str,
    network_discovery_service: NetworkDiscoveryService = Depends(get_network_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.NETWORK_DISCOVERY_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full results."""
    result = await network_discovery_service.get_scan_progress_only(scan_id, access)
    if not result:
        raise HTTPException(status_code=404, detail="Network discovery scan not found")
    return result


@router.delete("/{scan_id}")
async def delete_network_discovery_scan(
    scan_id: str,
    network_discovery_service: NetworkDiscoveryService = Depends(get_network_discovery_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.NETWORK_DISCOVERY_DELETE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    """Delete a network discovery scan record."""
    existing = await network_discovery_service.get_scan(scan_id, access)
    if not existing:
        raise HTTPException(status_code=404, detail="Network discovery scan not found")
    await network_discovery_service.delete_scan(scan_id)
    return {"status": "deleted", "scan_id": scan_id}
