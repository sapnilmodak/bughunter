"""Attack Surface Management API."""

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.services.asm_service import ASMService, get_asm_service
from siorf.api.services.recon_service import ReconService, get_recon_service
from siorf.api.services.record_tenancy import RecordAccess, record_access
from siorf.config import Config
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import launch
from siorf.recon import ReconEngine, ReconError
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/asm", tags=["asm"])
logger = Logger.get_logger(__name__)

_authorized_targets_repo: Optional[AuthorizedTargetsRepository] = None


class ASMScanStartRequest(BaseModel):
    target: str = Field(..., description="Authorized root domain to inventory")


class ASMIngestRequest(BaseModel):
    recon_scan_id: str


async def _get_authorized_targets_repo() -> AuthorizedTargetsRepository:
    global _authorized_targets_repo
    if _authorized_targets_repo is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authorized_targets_repo = AuthorizedTargetsRepository(db)
    return _authorized_targets_repo


def _recon_config() -> Dict[str, Any]:
    return Config().config.get("recon", {})


def _normalize_target(value: str) -> str:
    return AuthorizedTargetsRepository._extract_domain(value).lstrip("*.")


@router.post("/scans/start", dependencies=[Depends(require_entitlement("asm"))])
async def start_asm_scan(
    body: ASMScanStartRequest,
    asm_service: ASMService = Depends(get_asm_service),
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ASM_CREATE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    target = _normalize_target(body.target)
    if not target:
        raise HTTPException(status_code=400, detail="Target must not be empty")

    cfg = _recon_config()
    if not cfg.get("enabled", True):
        raise HTTPException(status_code=403, detail="Recon module is disabled on this instance")

    authorized_targets_repo = await _get_authorized_targets_repo()
    from siorf.core.target_authorization import authorize_target, RECON

    decision = await authorize_target(authorized_targets_repo, target, operation=RECON, soft_resolution=True)
    if not decision.allowed:
        raise HTTPException(
            status_code=403,
            detail=(f"{target} is not an authorized target. Add it to authorized_targets first."
                    if decision.code == "not_authorized"
                    else f"{target} refused by target authorization: {decision.reason}"),
        )

    recon_scan_id = str(uuid.uuid4())
    created_by = current_user.get("user_id", "unknown")
    await recon_service.save_scan(
        scan_id=recon_scan_id,
        target=target,
        results={},
        status="running",
        progress={"stage": "queued", "progress": 0.0, "percentage": 0},
        created_by=created_by,
        tenant_workspace_id=access.workspace_id,
    )

    job = {"recon_scan_id": recon_scan_id, "target": target, "created_by": created_by,
           "tenant_workspace_id": access.workspace_id}
    await launch(
        "asm", recon_scan_id,
        lambda: _run_asm_scan_background(
            asm_service=asm_service, recon_service=recon_service,
            authorized_targets_repo=authorized_targets_repo, **job),
        {"args": job, "who": actor(
            current_user, Permission.ASM_CREATE.value, workspace_id=access.workspace_id)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )
    return {
        "recon_scan_id": recon_scan_id,
        "status": "running",
        "target": target,
        "message": "ASM inventory scan started",
    }


async def _run_asm_scan_background(
    recon_scan_id: str,
    target: str,
    created_by: str,
    asm_service: ASMService,
    recon_service: ReconService,
    authorized_targets_repo: AuthorizedTargetsRepository,
    tenant_workspace_id: Optional[str] = None,
) -> None:
    cfg = _recon_config()
    engine = ReconEngine(config=cfg, authorized_targets_repo=authorized_targets_repo)
    timeout_seconds = float(cfg.get("timeout_seconds", 1800.0))

    updates: set = set()  # progress writes still in flight

    def progress_callback(stage: str, progress: float) -> None:
        async def _update() -> None:
            await recon_service.update_scan_status(
                recon_scan_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )

        try:
            task = asyncio.create_task(_update())
            updates.add(task)
            task.add_done_callback(updates.discard)
        except Exception as exc:  # noqa: BLE001
            logger.debug("ASM progress callback failed for %s: %s", recon_scan_id, exc)

    try:
        try:
            results = await asyncio.wait_for(
                engine.run_recon(target, progress_callback=progress_callback),
                timeout=timeout_seconds,
            )
        finally:
            await asyncio.gather(*updates, return_exceptions=True)
        await recon_service.save_scan(
            scan_id=recon_scan_id,
            target=target,
            results=results,
            status="completed",
            progress={"stage": "inventory", "progress": 0.98, "percentage": 98},
            created_by=created_by,
        )
        snapshot = await asm_service.ingest_recon_result(
            target, recon_scan_id, results, created_by=created_by, tenant_workspace_id=tenant_workspace_id
        )
        await recon_service.update_scan_status(
            recon_scan_id,
            "completed",
            {"stage": "complete", "progress": 1.0, "percentage": 100, "asm_snapshot_id": snapshot["snapshot_id"]},
        )
    except ReconError as exc:
        await recon_service.update_scan_status(
            recon_scan_id,
            "failed",
            {"stage": exc.code, "error": str(exc), "updated_at": time.time()},
        )
    except asyncio.TimeoutError:
        await recon_service.update_scan_status(
            recon_scan_id,
            "failed",
            {"stage": "timeout", "error": f"ASM scan timed out after {timeout_seconds}s"},
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("ASM background scan failed for %s: %s", recon_scan_id, exc, exc_info=True)
        await recon_service.update_scan_status(
            recon_scan_id,
            "failed",
            {"stage": "failed", "error": str(exc)},
        )


@router.post("/ingest/recon")
async def ingest_recon_scan(
    body: ASMIngestRequest,
    asm_service: ASMService = Depends(get_asm_service),
    recon_service: ReconService = Depends(get_recon_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ASM_CREATE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    scan = await recon_service.get_scan(body.recon_scan_id, access)
    if not scan:
        raise HTTPException(status_code=404, detail="Recon scan not found")
    if scan.get("status") != "completed":
        raise HTTPException(status_code=409, detail="Recon scan must be completed before ASM ingest")
    return await asm_service.ingest_recon_result(
        scan["target"],
        body.recon_scan_id,
        scan.get("results") or {},
        created_by=current_user.get("user_id", "unknown"),
        tenant_workspace_id=scan.get("tenant_workspace_id") or access.workspace_id,
    )


@router.get("/overview")
async def get_overview(
    root_target: Optional[str] = Query(None),
    asm_service: ASMService = Depends(get_asm_service),
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    return await asm_service.overview(root_target=root_target, access=access)


@router.get("/assets")
async def list_assets(
    root_target: Optional[str] = Query(None),
    asset_type: Optional[str] = Query(None),
    status: Optional[str] = Query("active"),
    severity: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    asm_service: ASMService = Depends(get_asm_service),
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    return await asm_service.list_assets(
        access=access,
        root_target=root_target,
        asset_type=asset_type,
        status=status,
        severity=severity,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/snapshots")
async def list_snapshots(
    root_target: Optional[str] = Query(None),
    limit: int = Query(30, ge=1, le=200),
    asm_service: ASMService = Depends(get_asm_service),
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    return {"items": await asm_service.list_snapshots(root_target=root_target, limit=limit, access=access)}


@router.get("/alerts")
async def list_alerts(
    root_target: Optional[str] = Query(None),
    status: Optional[str] = Query("open"),
    limit: int = Query(50, ge=1, le=500),
    asm_service: ASMService = Depends(get_asm_service),
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    return {"items": await asm_service.list_alerts(
        root_target=root_target, status=status, limit=limit, access=access
    )}


@router.post("/alerts/{alert_id}/close")
async def close_alert(
    alert_id: str,
    asm_service: ASMService = Depends(get_asm_service),
    _: Dict[str, Any] = Depends(require_permission(Permission.ASM_MANAGE)),
    access: RecordAccess = Depends(record_access),
) -> Dict[str, Any]:
    if not await asm_service.close_alert(alert_id, access):
        raise HTTPException(status_code=404, detail="ASM alert not found")
    return {"message": "Alert closed"}


def _require_platform_admin(user: Dict[str, Any]) -> None:
    if str(user.get("role", "")).lower() != "admin" or user.get("api_key_id"):
        raise HTTPException(
            status_code=403, detail="Only a platform administrator can manage unassigned ASM data"
        )


class LegacyAssignRequest(BaseModel):
    workspace_id: str = Field(..., min_length=1, max_length=128)
    root_targets: List[str] = Field(..., min_length=1, max_length=200)


@router.get("/legacy")
async def list_legacy_asm_data(
    asm_service: ASMService = Depends(get_asm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ASM_MANAGE)),
) -> Dict[str, Any]:
    """ASM data recorded without a workspace or an owner (platform administrators only)."""
    _require_platform_admin(current_user)
    return {"items": await asm_service.legacy_roots()}


@router.post("/legacy/assign")
async def assign_legacy_asm_data(
    body: LegacyAssignRequest,
    asm_service: ASMService = Depends(get_asm_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ASM_MANAGE)),
    db=Depends(get_database),
) -> Dict[str, Any]:
    """Explicitly assign ownerless ASM data to a workspace (platform administrators only, audited)."""
    _require_platform_admin(current_user)
    if not await db.fetchone("SELECT workspace_id FROM workspaces WHERE workspace_id = ?", (body.workspace_id,)):
        raise HTTPException(status_code=404, detail="Workspace not found")
    try:
        return await asm_service.assign_legacy(
            body.workspace_id, body.root_targets, str(current_user.get("user_id") or "")
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


class PassiveLookupRequest(BaseModel):
    domain: str = Field(..., description="Root domain for passive CT/RDAP/DNS enrichment")
    ips: Optional[list] = Field(None, description="Optional IPs for ASN/prefix lookup")
    include_dns_history: bool = Field(False, description="Include DNS history when API key is configured")


@router.post("/passive/lookup", dependencies=[Depends(require_entitlement("asm"))])
async def passive_asm_enrichment(
    body: PassiveLookupRequest,
    current_user: Dict[str, Any] = Depends(require_permission(Permission.ASM_READ)),
) -> Dict[str, Any]:
    """
    Run keyless CT (crt.sh) + RDAP (+ optional ASN/DNS-history) without an
    active recon scan. Failures are returned per-source; never fake success.
    """
    domain = _normalize_target(body.domain)
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Valid domain required")

    authorized_targets_repo = await _get_authorized_targets_repo()
    from siorf.core.target_authorization import authorize_target, RECON

    decision = await authorize_target(authorized_targets_repo, domain, operation=RECON, soft_resolution=True)
    if not decision.allowed:
        raise HTTPException(
            status_code=403,
            detail=(f"{domain} is not an authorized target. Add it to authorized_targets first."
                    if decision.code == "not_authorized"
                    else f"{domain} refused by target authorization: {decision.reason}"),
        )

    from siorf.recon.passive_sources import passive_asm_lookup

    cfg = dict(_recon_config().get("passive") or {})
    if body.include_dns_history:
        cfg["include_dns_history"] = True
    return await passive_asm_lookup(domain, config=cfg, ips=body.ips)
