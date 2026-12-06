"""
Mobile API Router

Two independent scan modes, each with its own analyze endpoint:
- POST /analyze/apk - Android APK static analysis
- POST /analyze/ipa - iOS IPA static analysis

Pure static parsing - never executes, imports, or subprocesses uploaded
content, never shells out to aapt/apkanalyzer/codesign or any platform SDK.

Access to stored scans: every scan route needs a workspace the caller is a
member of (X-Workspace-Id header or workspace_id query). A scan is visible only
to its uploader AND only inside the workspace it was uploaded to, while the
uploader is still a member. Workspace membership never widens access to other
members' scans. Administrators see every scan of the workspace they name, plus
legacy scans that have no workspace.
"""

import asyncio
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, Role, TenantScope, require_tenant_scope
from siorf.api.dependencies import get_database
from siorf.api.services.mobile_service import MobileService, get_mobile_service
from siorf.config import Config
from siorf.durable_queue.runtime import launch
from siorf.mobile import MobileEngine
from siorf.mobile.engine import MobileParseError
from siorf.mobile.dynamic_frida import attach as frida_attach
from siorf.mobile.dynamic_frida import dynamic_status, list_devices
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/mobile", tags=["mobile"])
logger = Logger.get_logger(__name__)


class FridaAttachRequest(BaseModel):
    target: str = Field(..., min_length=1, description="Process name or PID")
    device_id: str = Field(..., min_length=1, description="USB or remote Frida device id")
    spawn: bool = False

    model_config = {"extra": "forbid"}


def _mobile_config() -> Dict[str, Any]:
    return Config().config.get("mobile", {})


async def _read_upload(file: UploadFile, max_size: int) -> tuple:
    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(81920):
        total_size += len(chunk)
        if total_size > max_size:
            raise HTTPException(
                status_code=413, detail=f"Upload exceeds max size of {max_size} bytes"
            )
        sha256.update(chunk)
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    return data, sha256.hexdigest()


def _is_admin(user: Dict[str, Any]) -> bool:
    return user.get("role") == Role.ADMIN.value or "admin" in (user.get("permissions") or [])


async def mobile_scope(
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Tenant workspace; membership is enforced"),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Any = Depends(get_database),
) -> TenantScope:
    return await require_tenant_scope(current_user, x_workspace_id, workspace_id, db)


async def _visible_scan(
    scan: Optional[Dict[str, Any]], user: Dict[str, Any], scope: TenantScope,
) -> Dict[str, Any]:
    """The scan, only inside its workspace and there only for its uploader or an
    administrator. Others get the same 404 as for a missing scan. Rows with no
    recorded owner or no workspace are for administrators only."""
    owner = (scan or {}).get("owner_id")
    if (
        not scan
        or not scope.allows(scan.get("tenant_workspace_id"))
        or (not _is_admin(user) and (not owner or owner != user.get("user_id")))
    ):
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _owner_scope(user: Dict[str, Any]) -> Optional[str]:
    """The owner_id filter for listings: None (everything) for administrators."""
    return None if _is_admin(user) else str(user.get("user_id") or "")


async def _audit(mobile_service: MobileService, actor: str, action: str, detail: Dict[str, Any]) -> None:
    add_audit = getattr(mobile_service.db, "add_audit", None)
    if add_audit is None:
        return
    try:
        await add_audit(actor, action, detail)
    except Exception as exc:  # noqa: BLE001
        logger.error("Audit write failed for %s: %s", action, exc)


async def _start_scan(
    platform: str, filename: str, data: bytes, file_hash: str, mobile_service: MobileService,
    user: Dict[str, Any], scope: TenantScope,
) -> Dict[str, Any]:
    scan_id = str(uuid.uuid4())
    owner_id = str(user.get("user_id") or "") or None
    await mobile_service.save_scan(
        scan_id=scan_id, platform=platform, file_path=filename, file_hash=file_hash,
        results={}, status="running", progress={"stage": "queued", "progress": 0.0},
        owner_id=owner_id, tenant_workspace_id=scope.workspace_id,
    )
    await _audit(mobile_service, owner_id or "system", "mobile.scan.created",
                 {"scan_id": scan_id, "platform": platform, "sha256": file_hash,
                  "workspace_id": scope.workspace_id})
    job = {"scan_id": scan_id, "platform": platform, "filename": filename,
           "file_hash": file_hash, "actor": owner_id or "system"}
    await launch(
        "mobile", scan_id,
        lambda: _run_scan_background(data=data, mobile_service=mobile_service, **job),
        job, blob=data, owner_id=owner_id, spawn=asyncio.create_task,
    )
    return {"scan_id": scan_id, "status": "running", "message": f"{platform} scan started"}


async def _run_scan_background(
    scan_id: str, platform: str, data: bytes, filename: str, file_hash: str,
    mobile_service: MobileService, actor: str = "system",
) -> None:
    # The engine enforces timeout_seconds, from when the scan leaves the queue.
    engine = MobileEngine(config=_mobile_config())

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await mobile_service.update_scan_status(
                scan_id, "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    try:
        if platform == "android":
            coro = engine.scan_apk(data, filename, progress_callback=progress_callback)
        else:
            coro = engine.scan_ipa(data, filename, progress_callback=progress_callback)
        results = await coro
        # Updates the existing row only: a scan deleted while running stays deleted.
        await mobile_service.complete_scan(
            scan_id, results, {"stage": "complete", "progress": 1.0, "percentage": 100},
        )
        await _audit(mobile_service, actor, "mobile.scan.completed",
                     {"scan_id": scan_id, "sha256": file_hash,
                      "findings": len(results.get("findings", []))})
    except asyncio.TimeoutError:
        logger.error("Mobile scan timeout for %s after %ss", scan_id, engine.timeout_seconds)
        await mobile_service.update_scan_status(
            scan_id, "failed",
            {"stage": "timeout", "error": f"Scan timed out after {engine.timeout_seconds}s"},
        )
    except MobileParseError as exc:
        logger.warning("Mobile scan could not analyze %s: %s", scan_id, exc)
        await mobile_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc), "stages": exc.stages}
        )
        await _audit(mobile_service, actor, "mobile.scan.failed",
                     {"scan_id": scan_id, "sha256": file_hash, "error": str(exc)[:500]})
    except ValueError as exc:
        logger.warning("Mobile scan validation error for %s: %s", scan_id, exc)
        await mobile_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background Mobile scan failed for %s: %s", scan_id, exc, exc_info=True)
        await mobile_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.post("/analyze/apk", dependencies=[Depends(require_entitlement("mobile"))])
async def analyze_apk(
    file: UploadFile = File(...),
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_CREATE)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Upload an Android APK file and start a static analysis scan."""
    filename = file.filename or "app.apk"
    cfg = _mobile_config()
    max_size = int(cfg.get("max_upload_bytes", 250 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("android", filename, data, file_hash, mobile_service, current_user, scope)


@router.post("/analyze/apk/decompile", dependencies=[Depends(require_entitlement("mobile"))])
async def decompile_apk_endpoint(
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_CREATE)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Full jadx decompilation of an uploaded APK + a scan of the recovered Java
    source for secrets and endpoints. Read-only/defensive; bounded + sandboxed."""
    filename = file.filename or "app.apk"
    cfg = _mobile_config()
    max_size = int(cfg.get("max_upload_bytes", 250 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    from siorf.binary_analysis.parsers.apk_decompile import decompile_apk

    timeout = float(cfg.get("decompile_timeout_seconds", 240))
    result = await asyncio.to_thread(decompile_apk, data, timeout_seconds=timeout)
    return {"filename": filename, "sha256": file_hash, **result}


@router.post("/analyze/ipa", dependencies=[Depends(require_entitlement("mobile"))])
async def analyze_ipa(
    file: UploadFile = File(...),
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_CREATE)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Upload an iOS IPA file and start a static analysis scan."""
    filename = file.filename or "app.ipa"
    cfg = _mobile_config()
    max_size = int(cfg.get("max_upload_bytes", 250 * 1024 * 1024))
    data, file_hash = await _read_upload(file, max_size)
    return await _start_scan("ios", filename, data, file_hash, mobile_service, current_user, scope)


@router.get("/dynamic/status")
async def get_mobile_dynamic_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_READ)),
) -> Dict[str, Any]:
    """Frida dynamic status. Requires SIORF_MOBILE_DYNAMIC_ENABLED and frida installed."""
    return dynamic_status()


@router.get("/dynamic/devices")
async def list_mobile_dynamic_devices(
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_DEVICE_TEST)),
) -> Dict[str, Any]:
    """List Frida devices when dynamic mode is enabled; otherwise available=False."""
    result = list_devices()
    await _audit(mobile_service, str(current_user.get("user_id")), "mobile.dynamic.devices_listed",
                 {"success": result["success"], "device_count": len(result["devices"])})
    return result


@router.post("/dynamic/attach", dependencies=[Depends(require_entitlement("mobile_dynamic"))])
async def attach_mobile_dynamic(
    body: FridaAttachRequest,
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_DEVICE_TEST)),
) -> Dict[str, Any]:
    """Probe-attach via Frida when gated on. Never reports success when unavailable."""
    result = frida_attach(body.target, device_id=body.device_id, spawn=body.spawn)
    await _audit(mobile_service, str(current_user.get("user_id")), "mobile.dynamic.attach",
                 {**body.model_dump(), "success": result["success"],
                  "message": str(result.get("message", ""))[:500]})
    return result


@router.get("")
async def list_scans(
    platform: Optional[str] = Query(None, description="Filter by platform (android/ios)"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_READ)),
    scope: TenantScope = Depends(mobile_scope),
) -> List[Dict[str, Any]]:
    """List Mobile scans (lightweight - no full findings payload)."""
    return await mobile_service.list_scans(
        platform=platform, status=status, limit=limit, offset=offset,
        owner_id=_owner_scope(current_user), scope=scope,
    )


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_READ)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Get full Mobile scan results."""
    return await _visible_scan(await mobile_service.get_scan(scan_id), current_user, scope)


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_READ)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    return await _visible_scan(await mobile_service.get_scan_progress_only(scan_id), current_user, scope)


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_READ)),
    scope: TenantScope = Depends(mobile_scope),
) -> Response:
    """Download a professional Anaveshak Mobile scan report."""
    result = await _visible_scan(await mobile_service.get_scan(scan_id), current_user, scope)
    await _audit(mobile_service, str(current_user.get("user_id")), "mobile.scan.exported",
                 {"scan_id": scan_id})
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="Mobile",
        target=str(result.get("file_path") or result.get("platform") or scan_id),
        result=result,
        item_keys=("findings", "issues"),
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-mobile-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    mobile_service: MobileService = Depends(get_mobile_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.MOBILE_DELETE)),
    scope: TenantScope = Depends(mobile_scope),
) -> Dict[str, Any]:
    """Delete a Mobile scan record."""
    await _visible_scan(await mobile_service.get_scan(scan_id), current_user, scope)
    await mobile_service.delete_scan(scan_id)
    await _audit(mobile_service, str(current_user.get("user_id")), "mobile.scan.deleted",
                 {"scan_id": scan_id})
    return {"status": "deleted", "scan_id": scan_id}
