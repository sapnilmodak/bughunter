"""
SCA (Software Composition Analysis) API Router

Accepts an uploaded zip of dependency manifest files (or a single manifest
file) and runs a dependency CVE scan against the live OSV.dev API. No
local/hardcoded CVE table - every finding is a real OSV.dev API response.
"""

import asyncio
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile

from siorf.durable_queue.runtime import launch_upload_scan
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.sca_service import SCAService, get_sca_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.config import Config
from siorf.sca import SCAEngine
from siorf.sca.manifest_parser import SUPPORTED_MANIFEST_FILENAMES
from siorf.utils.logger import Logger
from siorf.finding_validation.scanner_evidence import with_scanner_evidence
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/sca", tags=["sca"])
logger = Logger.get_logger(__name__)


def _sca_config() -> Dict[str, Any]:
    return Config().config.get("sca", {})


def _is_recognized_upload(filename: str) -> bool:
    if filename.lower().endswith(".zip"):
        return True
    basename = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if basename.startswith("requirements") and basename.endswith(".txt"):
        return True
    return basename in SUPPORTED_MANIFEST_FILENAMES


@router.post("/analyze", dependencies=[Depends(require_entitlement("sca"))])
async def analyze_dependencies(
    file: UploadFile = File(...),
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """
    Upload a dependency manifest (or a .zip containing one or more) and start
    an SCA scan against the live OSV.dev API.

    Returns immediately with a scan_id; the scan runs in the background.
    Poll GET /{scan_id} or GET /{scan_id}/progress for results.
    """
    filename = file.filename or "upload"
    if not _is_recognized_upload(filename):
        raise HTTPException(
            status_code=400,
            detail=(
                "Unrecognized upload. Supported: a .zip archive, or a single "
                f"manifest file named one of: {', '.join(SUPPORTED_MANIFEST_FILENAMES)}, "
                "requirements*.txt"
            ),
        )

    cfg = _sca_config()
    max_size = int(cfg.get("max_zip_size_bytes", 20 * 1024 * 1024))

    sha256 = hashlib.sha256()
    chunks = []
    total_size = 0
    await file.seek(0)
    while chunk := await file.read(81920):
        total_size += len(chunk)
        if total_size > max_size:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds max size of {max_size} bytes",
            )
        sha256.update(chunk)
        chunks.append(chunk)
    file_bytes = b"".join(chunks)

    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    file_hash = sha256.hexdigest()
    scan_id = str(uuid.uuid4())

    await sca_service.save_scan(
        scan_id=scan_id,
        file_path=filename,
        file_hash=file_hash,
        results={},
        status="running",
        tenant_workspace_id=scope.workspace_id,
        progress={"stage": "queued", "progress": 0.0},
    )

    await launch_upload_scan(
        "sca", _run_scan_background, dict(
            scan_id=scan_id,
            file_bytes=file_bytes,
            filename=filename,
            file_hash=file_hash,
            sca_service=sca_service,
        ), spawn=asyncio.create_task,
    )

    return {
        "scan_id": scan_id,
        "status": "running",
        "message": "SCA scan started",
    }


async def _run_scan_background(
    scan_id: str,
    file_bytes: bytes,
    filename: str,
    file_hash: str,
    sca_service: SCAService,
) -> None:
    cfg = _sca_config()
    timeout_seconds = float(cfg.get("timeout_seconds", 300.0))
    engine = SCAEngine(config=cfg)

    async def progress_callback(stage: str, progress: float) -> None:
        try:
            await sca_service.update_scan_status(
                scan_id,
                "running",
                {"stage": stage, "progress": progress, "percentage": int(progress * 100)},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Progress callback error for %s: %s", scan_id, exc)

    try:
        if filename.lower().endswith(".zip"):
            coro = engine.scan_upload(file_bytes, filename, progress_callback=progress_callback)
        else:
            coro = engine.scan_manifests(
                {filename: file_bytes}, progress_callback=progress_callback
            )
        results = await asyncio.wait_for(coro, timeout=timeout_seconds)
        await sca_service.save_scan(
            scan_id=scan_id,
            file_path=filename,
            file_hash=file_hash,
            results=results,
            status="completed",
            progress={"stage": "complete", "progress": 1.0, "percentage": 100},
        )
    except asyncio.TimeoutError:
        logger.error("SCA scan timeout for %s after %ss", scan_id, timeout_seconds)
        await sca_service.update_scan_status(
            scan_id,
            "failed",
            {"stage": "timeout", "error": f"Scan timed out after {timeout_seconds}s"},
        )
    except ValueError as exc:
        logger.warning("SCA scan validation error for %s: %s", scan_id, exc)
        await sca_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Background SCA scan failed for %s: %s", scan_id, exc, exc_info=True)
        await sca_service.update_scan_status(
            scan_id, "failed", {"stage": "failed", "error": str(exc)}
        )


@router.get("")
async def list_scans(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> List[Dict[str, Any]]:
    """List SCA scans (lightweight - no full findings payload)."""
    return await sca_service.list_scans(status=status, limit=limit, offset=offset, scope=scope)


@router.get("/{scan_id}")
async def get_scan_results(
    scan_id: str,
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Get full SCA scan results."""
    result = await sca_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return with_scanner_evidence(result, {"findings": "sca"})


@router.get("/{scan_id}/progress")
async def get_scan_progress(
    scan_id: str,
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Lightweight polling endpoint - status/progress/statistics only, no full findings list."""
    result = await sca_service.get_scan_progress_only(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/export.pdf")
async def export_scan_pdf(
    scan_id: str,
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Response:
    """Download a professional Anaveshak SCA report."""
    result = await sca_service.get_scan(scan_id, scope)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    from siorf.reporting.module_report import build_module_report_pdf

    pdf = build_module_report_pdf(
        module_name="SCA",
        target=str(result.get("file_path") or scan_id),
        result=result,
        item_keys=("findings", "vulnerabilities", "packages", "dependencies"),
    )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="anaveshak-sca-{scan_id}.pdf"'},
    )


@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: str,
    sca_service: SCAService = Depends(get_sca_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCA_DELETE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    """Delete an SCA scan record."""
    existing = await sca_service.get_scan(scan_id, scope)
    if not existing:
        raise HTTPException(status_code=404, detail="Scan not found")
    await sca_service.delete_scan(scan_id, scope)
    return {"status": "deleted", "scan_id": scan_id}
