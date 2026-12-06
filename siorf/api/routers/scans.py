"""
Scans Router - Scan management endpoints
"""

from typing import Annotated, Optional, List, Dict, Any
import json
from fastapi import APIRouter, HTTPException, Query, Depends, Body, Response, Header
from starlette import status as http_status
from pydantic import BaseModel, Field
from siorf.api.models import ScanCreate, ScanResponse, ScanStatus, ErrorResponse, PaginationParams
from siorf.api.services.scan_service import ScanService
from siorf.controller.scan_profiles import SCAN_PROFILES
from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, Role, enforce_workspace
from siorf.api.dependencies import get_database
from siorf.api.services.scan_launch import authorize_scan_launch, stamp_workspace
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.durable_queue.authz import actor
from siorf.durable_queue.jobs import load_bulk_export, save_bulk_export
from siorf.durable_queue.runtime import get_queue, launch
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement
import asyncio
import os
import time
import uuid

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None

def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


@router.get("/profiles")
async def list_scan_profiles(current_user: Dict = Depends(require_permission(Permission.SCANS_READ))):
    return [{"name": name, **profile} for name, profile in SCAN_PROFILES.items()]


def _resolve_workspace_id(
    header_workspace_id: Optional[str],
    query_workspace_id: Optional[str],
) -> Optional[str]:
    raw = header_workspace_id or query_workspace_id
    if raw is None:
        return None
    value = str(raw).strip()
    return value or None


@router.post("", response_model=ScanResponse, dependencies=[Depends(require_entitlement("web_scan"))])
async def create_scan(
    scan_data: ScanCreate,
    response: Response,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Workspace scope for tenant isolation"),
    db=Depends(get_database),
):
    """
    Create and start a new scan.
    
    Args:
        scan_data: Scan creation data
        
    Returns:
        Created scan response
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    profile = (scan_data.config or {}).get("profile", "active-safe")
    if not isinstance(profile, str) or profile not in SCAN_PROFILES:
        raise HTTPException(status_code=422, detail=f"Unknown scan profile '{profile}'")
    # Preserve a normalized profile contract for every downstream module.
    scan_data.config = {**(scan_data.config or {}), "profile": profile, "scan_profile": SCAN_PROFILES[profile]}

    scan_data.config, scoped_ws = await authorize_scan_launch(
        db, current_user, scan_data.target, scan_data.config,
        _resolve_workspace_id(x_workspace_id, workspace_id),
    )

    try:
        # Add timeout to prevent hanging
        import asyncio
        from siorf.config import get_config
        config = get_config()
        scan_timeout = config.get("timeouts.scan", 10.0)
        # Use slightly longer timeout for creation (25s default, but configurable)
        create_timeout = config.get("timeouts.scan", 10.0) * 2.5  # 25s if default is 10s
        job, reused = await asyncio.wait_for(
            scan_service.create_scan(
                target=scan_data.target,
                config=scan_data.config,
                scope=scan_data.scope,
                depth=scan_data.depth,
                requesting_user=current_user,
                workspace_id=scoped_ws,
            ),
            timeout=create_timeout
        )
        
        if not job:
            raise HTTPException(status_code=500, detail="Failed to create scan: job creation returned None")
        
        if not hasattr(job, 'state') or not hasattr(job, 'job_id'):
            raise HTTPException(status_code=500, detail="Invalid scan job data")

        if not reused:
            await stamp_workspace(db, scoped_ws, job.job_id)

        response.status_code = (
            http_status.HTTP_200_OK if reused else http_status.HTTP_201_CREATED
        )
        return ScanResponse(
            job_id=job.job_id,
            target=job.target,
            state=job.state.value,
            created_at=job.created_at,
            updated_at=job.updated_at,
            progress=job.progress,
            stats=job.stats,
            reused_existing=reused,
        )
    except ValueError as e:
        msg = str(e)
        raise HTTPException(status_code=400, detail=msg) from e
    except HTTPException:
        raise
    except AttributeError as e:
        logger.error(f"Attribute error in create_scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Invalid scan data: {str(e)}")
    except Exception as e:
        logger.error(f"Failed to create scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create scan. Please check logs.")


@router.get("")
async def list_scans(
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    q: Optional[str] = Query(None, description="Search target URL (substring, case-insensitive)"),
    created_after: Optional[float] = Query(None, description="Unix timestamp: include scans with created_at >= this"),
    created_before: Optional[float] = Query(None, description="Unix timestamp: include scans with created_at <= this"),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Filter scans by workspace"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ)),
    db=Depends(get_database),
):
    """
    List all scans with optional filtering and pagination.
    
    Args:
        status: Optional status filter (pending, running, paused, completed, failed, cancelled)
        limit: Maximum number of results
        offset: Offset for pagination
        q: Target URL substring filter
        created_after / created_before: Unix seconds for created_at range
        
    Returns:
        Paginated response with scans
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    scoped_ws = await enforce_workspace(
        current_user, _resolve_workspace_id(x_workspace_id, workspace_id), db=db
    )
    
    try:
        # Add timeout to prevent hanging
        import asyncio
        from siorf.config import get_config
        config = get_config()
        scan_timeout = config.get("timeouts.scan", 10.0)
        jobs, total = await asyncio.wait_for(
            scan_service.list_scans(
                status=status,
                limit=limit,
                offset=offset,
                target_contains=q,
                created_after=created_after,
                created_before=created_before,
                requesting_user=current_user,
                workspace_id=scoped_ws,
            ),
            timeout=scan_timeout
        )
        
        return {
            "items": [
                ScanResponse(
                    job_id=job.job_id,
                    target=job.target,
                    state=job.state.value,
                    created_at=job.created_at,
                    updated_at=job.updated_at,
                    progress=job.progress,
                    stats=job.stats
                )
                for job in jobs
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(jobs) < total,
        }
    except asyncio.TimeoutError:
        logger.error("list_scans timed out after 10 seconds")
        raise HTTPException(status_code=504, detail="Request timed out. Please try again.")
    except Exception as e:
        logger.error(f"Failed to list scans: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list scans. Please check logs.")


@router.get("/{scan_id}", response_model=ScanStatus)
async def get_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """
    Get scan details by ID.
    
    Args:
        scan_id: Scan job ID
        
    Returns:
        Scan status and details
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        job = await scan_service.get_scan(scan_id, requesting_user=current_user)
        if not job:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        if not hasattr(job, 'state') or not hasattr(job, 'job_id'):
            raise HTTPException(status_code=500, detail="Invalid scan state")

        findings_count = await scan_service.get_findings_count(scan_id)

        cfg = job.config or {}
        tc = cfg.get("target_context")
        if isinstance(tc, dict) and not tc:
            tc = None

        return ScanStatus(
            job_id=job.job_id,
            target=job.target,
            state=job.state.value,
            progress=job.progress,
            stats=job.stats,
            findings_count=findings_count,
            created_at=job.created_at,
            updated_at=job.updated_at,
            target_context=tc if isinstance(tc, dict) else None,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get scan. Please check logs.")


@router.post("/{scan_id}/pause", status_code=200)
async def pause_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_PAUSE))
):
    """
    Pause a running scan.
    
    Args:
        scan_id: Scan job ID
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        await scan_service.pause_scan(scan_id, requesting_user=current_user)
        return {"message": f"Scan {scan_id} paused"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to pause scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to pause scan. Please check logs.")


@router.post("/{scan_id}/resume", status_code=200)
async def resume_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_RESUME)),
    db=Depends(get_database),
):
    """
    Resume a paused scan.
    
    Args:
        scan_id: Scan job ID
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Resuming sends traffic again, so the campaign must still authorise it (state, scope, window and
        # rules of engagement may have changed since the scan was started).
        job = await scan_service.get_scan(scan_id, requesting_user=current_user)
        if not job:
            raise ValueError(f"Scan {scan_id} not found")
        cfg = job.config or {}
        await enforce_campaign_gate(
            db, current_user, cfg.get("_workspace_id"), cfg.get("campaign_id"), job.target, "scan"
        )
        await scan_service.resume_scan(scan_id, requesting_user=current_user)
        return {"message": f"Scan {scan_id} resumed"}
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to resume scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to resume scan. Please check logs.")


@router.delete("/{scan_id}", status_code=200)
async def cancel_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
):
    """
    Cancel/delete a scan.
    
    Args:
        scan_id: Scan job ID
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    try:
        # A running scan is stopped first, then the record is permanently removed
        # (plain cancel left the row in storage, so the UI "delete" never stuck).
        job = await scan_service.get_scan(scan_id, requesting_user=current_user)
        if job and job.state.value == "running":
            await scan_service.cancel_scan(scan_id, requesting_user=current_user)
        deleted = await scan_service.delete_scan(scan_id, requesting_user=current_user)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
        return {"message": f"Scan {scan_id} deleted"}
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to delete scan {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete scan. Please check logs.")


@router.get("/{scan_id}/progress", response_model=dict)
async def get_scan_progress(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """
    Get detailed real-time scan progress.
    
    Returns:
        - job_id: Scan job ID
        - status: Current status (running, completed, failed, paused)
        - percentage: Progress percentage (0-100)
        - phase: Current phase (discovery, attack, detection, exploitation, reporting)
        - phase_message: Human-readable message about current phase
        - progress_details: Detailed progress information
        - statistics: Scan statistics
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    job = await scan_service.get_scan(scan_id, requesting_user=current_user)
    if not job:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    status = job.state.value
    progress_data = job.progress or {}
    stats = job.stats or {}

    # Get current phase
    phase = progress_data.get("phase", "pending")
    
    # Calculate percentage based on phase and progress
    percentage = 0
    if status == "completed":
        percentage = 100
    elif status == "failed":
        percentage = 0
    elif status == "cancelled":
        percentage = 0
    elif phase == "completed":
        percentage = 100
    elif phase == "reporting":
        percentage = 90
    elif phase == "exploitation":
        exploitation_progress = progress_data.get("exploitation", {})
        pocs_generated = exploitation_progress.get("pocs_generated", 0)
        percentage = 80 + min(10, pocs_generated / 10)  # 80-90%
    elif phase == "detection":
        detection_progress = progress_data.get("detection", {})
        findings_count = detection_progress.get("findings_count", 0)
        percentage = 70 + min(10, findings_count / 10)  # 70-80%
    elif phase == "attack":
        attack_progress = progress_data.get("attack", {})
        tests_executed = attack_progress.get("tests_executed", 0)
        total_tests = stats.get("total_tests", 100)
        endpoints_completed = attack_progress.get("endpoints_completed", 0)
        total_endpoints = attack_progress.get("total_endpoints", 0)
        tests_progress = 0.0
        endpoint_progress = 0.0
        if total_tests > 0:
            tests_progress = min(1.0, tests_executed / total_tests)
        elif tests_executed > 0:
            tests_progress = min(1.0, tests_executed / 10)
        if total_endpoints > 0:
            endpoint_progress = min(1.0, endpoints_completed / total_endpoints)
        attack_progress_score = max(tests_progress, endpoint_progress * 0.9)
        percentage = 30 + min(40, attack_progress_score * 40)  # 30-70%
    elif phase == "discovery":
        discovery_progress = progress_data.get("discovery", {})
        endpoints_found = discovery_progress.get("endpoints_found", 0)
        pages_crawled = discovery_progress.get("pages_crawled", 0)
        percentage = 5 + min(25, (endpoints_found + pages_crawled) / 2)  # 5-30%
    else:
        percentage = 0
    
    # Create phase messages
    phase_messages = {
        "pending": "Scan is pending...",
        "discovery": f"Discovering endpoints... {progress_data.get('discovery', {}).get('endpoints_found', 0)} endpoints found",
        "attack": f"Testing endpoints... {progress_data.get('attack', {}).get('tests_executed', 0)} tests executed",
        "detection": f"Validating findings... {progress_data.get('detection', {}).get('findings_count', 0)} findings detected",
        "exploitation": f"Generating PoCs... {progress_data.get('exploitation', {}).get('pocs_generated', 0)} PoCs generated",
        "reporting": "Generating report...",
        "completed": "Scan completed successfully",
        "failed": "Scan failed",
        "paused": "Scan paused",
        "cancelled": "Scan cancelled",
    }
    
    phase_message = phase_messages.get(phase, f"Processing: {phase}")
    
    # Override for status
    if status == "completed":
        percentage = 100
        phase_message = "Scan completed successfully"
    elif status == "failed":
        percentage = 0
        phase_message = "Scan failed"
    elif status == "cancelled":
        percentage = 0
        phase = "cancelled"
        phase_message = "Scan cancelled"
    elif status == "paused":
        phase = "paused"
        phase_message = "Scan paused"
    
    # Build statistics
    statistics = {
        "endpoints_discovered": stats.get("endpoints_discovered", 0),
        "tests_executed": progress_data.get("attack", {}).get("tests_executed", stats.get("tests_executed", 0)),
        "endpoints_completed": progress_data.get("attack", {}).get("endpoints_completed", 0),
        "total_endpoints": progress_data.get("attack", {}).get("total_endpoints", stats.get("tested_endpoints_total", 0)),
        "findings_count": progress_data.get("detection", {}).get("findings_count", stats.get("findings_count", 0)),
        "pocs_generated": progress_data.get("exploitation", {}).get("pocs_generated", stats.get("pocs_generated", 0)),
        "pocx_generated": stats.get("pocx_generated", 0),
        "ai_high_value_retests": progress_data.get("ai_planning", {}).get("high_value_retests", 0),
        "total_tests": stats.get("total_tests", 0),
        "failed_tests": stats.get("failed_tests", 0),
    }
    
    return {
        "job_id": job.job_id,
        "status": status,
        "percentage": int(percentage),
        "phase": phase,
        "phase_message": phase_message,
        "progress_details": {
            "phase": phase,
            "progress": progress_data,
            "percentage": int(percentage),
            "message": phase_message,
        },
        "statistics": statistics,
        "created_at": job.created_at,
        "updated_at": job.updated_at
    }


@router.get("/{scan_id}/progress/summary", response_model=dict)
async def get_scan_progress_summary(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """
    Get simplified progress summary for UI display.
    
    Returns a simple format with:
    - percentage: 0-100
    - message: What's currently happening
    - status: running/completed/failed/paused
    - phase: Current phase
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    job = await scan_service.get_scan(scan_id, requesting_user=current_user)
    if not job:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    status = job.state.value
    progress_data = job.progress or {}
    phase = progress_data.get("phase", "pending")
    
    # Calculate percentage (same logic as detailed endpoint)
    percentage = 0
    if status == "completed":
        percentage = 100
    elif status == "failed":
        percentage = 0
    elif status == "cancelled":
        percentage = 0
    elif phase == "completed":
        percentage = 100
    elif phase == "reporting":
        percentage = 90
    elif phase == "exploitation":
        pocs_generated = progress_data.get("exploitation", {}).get("pocs_generated", 0)
        percentage = 80 + min(10, pocs_generated / 10)
    elif phase == "detection":
        findings_count = progress_data.get("detection", {}).get("findings_count", 0)
        percentage = 70 + min(10, findings_count / 10)
    elif phase == "attack":
        tests_executed = progress_data.get("attack", {}).get("tests_executed", 0)
        total_tests = (job.stats or {}).get("total_tests", 100)
        endpoints_completed = progress_data.get("attack", {}).get("endpoints_completed", 0)
        total_endpoints = progress_data.get("attack", {}).get("total_endpoints", 0)
        tests_progress = 0.0
        endpoint_progress = 0.0
        if total_tests > 0:
            tests_progress = min(1.0, tests_executed / total_tests)
        elif tests_executed > 0:
            tests_progress = min(1.0, tests_executed / 10)
        if total_endpoints > 0:
            endpoint_progress = min(1.0, endpoints_completed / total_endpoints)
        percentage = 30 + min(40, max(tests_progress, endpoint_progress * 0.9) * 40)
    elif phase == "discovery":
        endpoints_found = progress_data.get("discovery", {}).get("endpoints_found", 0)
        pages_crawled = progress_data.get("discovery", {}).get("pages_crawled", 0)
        percentage = 5 + min(25, (endpoints_found + pages_crawled) / 2)
    
    # Create message
    phase_messages = {
        "pending": "Scan is pending...",
        "discovery": f"Discovering endpoints... {progress_data.get('discovery', {}).get('endpoints_found', 0)} endpoints found",
        "attack": f"Testing endpoints... {progress_data.get('attack', {}).get('endpoints_completed', 0)}/{progress_data.get('attack', {}).get('total_endpoints', 0)} endpoints, {progress_data.get('attack', {}).get('tests_executed', 0)} tests executed",
        "detection": f"Validating findings... {progress_data.get('detection', {}).get('findings_count', 0)} findings detected",
        "exploitation": f"Generating PoCs... {progress_data.get('exploitation', {}).get('pocs_generated', 0)} PoCs generated",
        "reporting": "Generating report...",
        "completed": "Scan completed successfully",
        "failed": "Scan failed",
        "paused": "Scan paused",
        "cancelled": "Scan cancelled",
    }
    
    message = phase_messages.get(phase, f"Processing: {phase}")
    
    if status == "completed":
        percentage = 100
        message = "Scan completed successfully"
    elif status == "failed":
        percentage = 0
        message = "Scan failed"
    elif status == "cancelled":
        percentage = 0
        phase = "cancelled"
        message = "Scan cancelled"
    elif status == "paused":
        phase = "paused"
        message = "Scan paused"
    
    return {
        "job_id": job.job_id,
        "percentage": int(percentage),
        "message": message,
        "status": status,
        "phase": phase
    }


@router.get("/{scan_id}/detail", response_model=dict)
async def get_scan_detail(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """
    Get a production-ready scan detail payload with endpoint visibility and timeline.
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    try:
        detail = await scan_service.get_scan_detail(scan_id, requesting_user=current_user)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
        return detail
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get scan detail {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get scan detail. Please check logs.")


@router.get("/{scan_id}/pocx")
async def download_scan_pocx(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ)),
):
    """Download the scan's POCX evidence pack as JSON."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    try:
        detail = await scan_service.get_scan_detail(scan_id, requesting_user=current_user)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
        pocx = detail.get("pocx_pack") or {
            "schema_version": "pocx-v1",
            "target": detail.get("target"),
            "generated": 0,
            "cards": [],
            "message": "POCX pack is available after exploitation/reporting completes",
        }
        content = json.dumps(pocx, indent=2, default=str).encode("utf-8")
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.pocx.json"'},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to download POCX for {scan_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to download POCX. Please check logs.")


class BulkExportRequest(BaseModel):
    """Request model for bulk export"""
    scan_ids: List[str] = Field(..., description="List of scan IDs to export")
    format: str = Field("csv", description="Export format: csv, json, xlsx")
    include_findings: bool = Field(True, description="Include findings in export")


# Store for export jobs (in production, use Redis or database)
_export_jobs: Dict[str, Dict[str, Any]] = {}


@router.post("/export", status_code=202)
async def bulk_export_scans(
    request: BulkExportRequest = Body(...),
    current_user: Dict = Depends(require_permission(Permission.REPORTS_EXPORT))
):
    """
    Export multiple scans in bulk.
    
    Creates a background job for large exports and returns a job ID.
    Use GET /api/v1/scans/exports/{export_id}/status to check status.
    Use GET /api/v1/scans/exports/{export_id}/download to download when ready.
    
    Args:
        request: Bulk export request with scan IDs and format
        
    Returns:
        Export job information
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Validate scan IDs
        valid_scan_ids = []
        for scan_id in request.scan_ids:
            job = await scan_service.get_scan(scan_id, requesting_user=current_user)
            if job:
                valid_scan_ids.append(scan_id)
        
        if not valid_scan_ids:
            raise HTTPException(status_code=404, detail="No valid scans found")
        
        # Create export job ID
        export_id = f"export_{int(time.time())}_{current_user.get('user_id', 'unknown')}_{uuid.uuid4().hex[:8]}"
        
        # Initialize export job
        _export_jobs[export_id] = {
            "export_id": export_id,
            "status": "pending",
            "scan_ids": valid_scan_ids,
            "format": request.format,
            "include_findings": request.include_findings,
            "created_at": time.time(),
            "created_by": current_user.get("user_id"),
            "progress": 0,
            "total": len(valid_scan_ids),
            "download_url": None,
            "error": None
        }
        
        # Start background export task
        if get_queue() is None:
            asyncio.create_task(_process_bulk_export(export_id, valid_scan_ids, request.format, request.include_findings))
        else:
            await save_bulk_export(await get_database(), _export_jobs.pop(export_id))
            await launch(
                "bulk_export", export_id,
                lambda: _process_bulk_export(export_id, valid_scan_ids, request.format, request.include_findings),
                {"who": actor(current_user, Permission.REPORTS_EXPORT.value)},
                owner_id=current_user.get("user_id"),
            )
        
        return {
            "export_id": export_id,
            "status": "pending",
            "message": f"Export job created for {len(valid_scan_ids)} scans",
            "status_url": f"/api/v1/scans/exports/{export_id}/status",
            "download_url": f"/api/v1/scans/exports/{export_id}/download"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create bulk export: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create bulk export. Please check logs.")


async def _process_bulk_export(export_id: str, scan_ids: List[str], format_type: str, include_findings: bool):
    """Process bulk export in background."""
    try:
        _export_jobs[export_id]["status"] = "processing"
        
        all_findings = []
        scan_summaries = []
        
        for idx, scan_id in enumerate(scan_ids):
            try:
                job = await scan_service.get_scan(scan_id)
                if job:
                    findings = await scan_service.get_findings(scan_id, limit=10000, offset=0)
                    scan_summaries.append({
                        "scan_id": scan_id,
                        "target": job.target,
                        "state": job.state.value,
                        "findings_count": len(findings),
                        "created_at": job.created_at
                    })
                    
                    if include_findings and findings:
                        for i, f in enumerate(findings):
                            all_findings.append({
                                **f,
                                "finding_id": f"{scan_id}_{i}",
                                "scan_id": scan_id
                            })
                
                _export_jobs[export_id]["progress"] = int((idx + 1) / len(scan_ids) * 100)
                
            except Exception as e:
                logger.error(f"Error processing scan {scan_id} in bulk export: {e}")
                continue
        
        # Generate export file
        from datetime import datetime
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        if format_type == "csv":
            from io import StringIO
            import csv
            output = StringIO()
            writer = csv.writer(output)
            
            # Headers
            headers = ["Scan ID", "Finding ID", "Vulnerability", "Endpoint", "Parameter", "Payload", "Method", "Severity", "Confidence", "Timestamp"]
            writer.writerow(headers)
            
            for f in all_findings:
                writer.writerow([
                    f.get("scan_id", ""),
                    f.get("finding_id", ""),
                    f.get("vulnerability", f.get("type", "unknown")),
                    f.get("endpoint", ""),
                    f.get("parameter", ""),
                    f.get("payload", ""),
                    f.get("method", "GET"),
                    f.get("severity", "medium"),
                    f.get("confidence", 0.0),
                    datetime.fromtimestamp(f.get("timestamp", 0)).isoformat() if f.get("timestamp") else ""
                ])
            
            export_content = output.getvalue()
            filename = f"bulk_export_{timestamp}.csv"
            
        elif format_type == "json":
            import json
            export_data = {
                "export_info": {
                    "export_id": export_id,
                    "timestamp": timestamp,
                    "scans_exported": len(scan_ids),
                    "total_findings": len(all_findings)
                },
                "scan_summaries": scan_summaries,
                "findings": all_findings
            }
            export_content = json.dumps(export_data, indent=2, default=str)
            filename = f"bulk_export_{timestamp}.json"
            
        elif format_type == "xlsx":
            try:
                import openpyxl
                from io import BytesIO
                from openpyxl.styles import Font, PatternFill, Alignment
                
                wb = openpyxl.Workbook()
                wb.remove(wb.active)
                
                # Findings sheet
                ws_findings = wb.create_sheet("Findings")
                headers = ["Scan ID", "Finding ID", "Vulnerability", "Endpoint", "Parameter", "Payload", "Method", "Severity", "Confidence", "Timestamp"]
                
                header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
                header_font = Font(bold=True, color="FFFFFF")
                
                for col, header in enumerate(headers, 1):
                    cell = ws_findings.cell(row=1, column=col, value=header)
                    cell.fill = header_fill
                    cell.font = header_font
                
                for row_idx, f in enumerate(all_findings, 2):
                    ws_findings.cell(row=row_idx, column=1, value=f.get("scan_id", ""))
                    ws_findings.cell(row=row_idx, column=2, value=f.get("finding_id", ""))
                    ws_findings.cell(row=row_idx, column=3, value=f.get("vulnerability", f.get("type", "unknown")))
                    ws_findings.cell(row=row_idx, column=4, value=f.get("endpoint", ""))
                    ws_findings.cell(row=row_idx, column=5, value=f.get("parameter", ""))
                    ws_findings.cell(row=row_idx, column=6, value=f.get("payload", ""))
                    ws_findings.cell(row=row_idx, column=7, value=f.get("method", "GET"))
                    ws_findings.cell(row=row_idx, column=8, value=f.get("severity", "medium"))
                    ws_findings.cell(row=row_idx, column=9, value=f.get("confidence", 0.0))
                    if f.get("timestamp"):
                        ws_findings.cell(row=row_idx, column=10, value=datetime.fromtimestamp(f.get("timestamp")).strftime("%Y-%m-%d %H:%M:%S"))
                
                # Summary sheet
                ws_summary = wb.create_sheet("Summary")
                ws_summary.cell(row=1, column=1, value="Scans Exported").font = Font(bold=True)
                ws_summary.cell(row=1, column=2, value=len(scan_ids))
                ws_summary.cell(row=2, column=1, value="Total Findings").font = Font(bold=True)
                ws_summary.cell(row=2, column=2, value=len(all_findings))
                
                output = BytesIO()
                wb.save(output)
                export_content = output.getvalue()
                filename = f"bulk_export_{timestamp}.xlsx"
                
            except ImportError:
                raise HTTPException(status_code=500, detail="openpyxl is required for Excel export")
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {format_type}")
        
        # Store export (in production, save to file storage)
        _export_jobs[export_id]["status"] = "completed"
        _export_jobs[export_id]["download_url"] = f"/api/v1/scans/exports/{export_id}/download"
        _export_jobs[export_id]["filename"] = filename
        _export_jobs[export_id]["content"] = export_content
        _export_jobs[export_id]["completed_at"] = time.time()
        
    except Exception as e:
        logger.error(f"Bulk export {export_id} failed: {e}", exc_info=True)
        _export_jobs[export_id]["status"] = "failed"
        _export_jobs[export_id]["error"] = str(e)


async def _find_export(export_id: str) -> Optional[Dict[str, Any]]:
    """The export job: in this process, or stored by the queue (any process, survives restarts)."""
    if export_id in _export_jobs:
        return _export_jobs[export_id]
    if get_queue() is None:
        return None
    return await load_bulk_export(await get_database(), export_id)


@router.get("/exports/{export_id}/status")
async def get_export_status(
    export_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_READ))
):
    """Get bulk export job status."""
    job = await _find_export(export_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Export job not found")

    # Check permission
    if job.get("created_by") != current_user.get("user_id"):
        # Check if user has admin role
        if current_user.get("role") != Role.ADMIN.value:
            raise HTTPException(status_code=403, detail="Access denied")

    return {
        "export_id": export_id,
        "status": job["status"],
        "progress": job.get("progress", 0),
        "total": job.get("total", 0),
        "download_url": job.get("download_url"),
        "error": job.get("error"),
        "created_at": job.get("created_at"),
        "completed_at": job.get("completed_at")
    }


@router.get("/exports/{export_id}/download")
async def download_export(
    export_id: str,
    current_user: Dict = Depends(require_permission(Permission.REPORTS_EXPORT))
):
    """Download completed bulk export."""
    job = await _find_export(export_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Export job not found")

    # Check permission
    if job.get("created_by") != current_user.get("user_id"):
        if current_user.get("role") != Role.ADMIN.value:
            raise HTTPException(status_code=403, detail="Access denied")

    if job["status"] != "completed":
        raise HTTPException(status_code=400, detail=f"Export not ready. Status: {job['status']}")
    
    content = job.get("content")
    filename = job.get("filename", f"export_{export_id}")
    
    if not content:
        raise HTTPException(status_code=404, detail="Export content not found")
    
    # Determine media type
    if filename.endswith(".csv"):
        media_type = "text/csv"
    elif filename.endswith(".json"):
        media_type = "application/json"
    elif filename.endswith(".xlsx"):
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        media_type = "application/octet-stream"
    
    from fastapi.responses import StreamingResponse
    from io import BytesIO
    
    if isinstance(content, str):
        content_bytes = content.encode('utf-8')
    else:
        content_bytes = content
    
    return StreamingResponse(
        BytesIO(content_bytes),
        media_type=media_type,
        headers={
            "Content-Disposition": f"attachment; filename={filename}"
        }
    )


class CloneScanRequest(BaseModel):
    """Optional campaign for the clone; defaults to the source scan's campaign."""
    campaign_id: Optional[str] = Field(None, max_length=64)


@router.post("/{scan_id}/clone", response_model=ScanResponse, status_code=201, dependencies=[Depends(require_entitlement("web_scan"))])
async def clone_scan(
    scan_id: str,
    request: Optional[CloneScanRequest] = Body(None),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Annotated[Optional[str], Header(alias="X-Workspace-Id")] = None,
    db: Any = Depends(get_database),
):
    """
    Clone a scan (duplicate configuration).

    The clone passes the same workspace, quota, campaign and authorized-target
    checks as a new scan. It stays in the source scan's workspace; X-Workspace-Id
    only applies when the source has none.

    Args:
        scan_id: Scan ID to clone

    Returns:
        New scan with same configuration
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        # Get original scan
        original_scan = await scan_service.get_scan(scan_id, requesting_user=current_user)
        if not original_scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        # authorize_scan_launch drops the source scan's owner stamp, so
        # create_scan re-stamps ownership to the cloning user.
        config = dict(original_scan.config or {})
        if request and request.campaign_id:
            config["campaign_id"] = request.campaign_id
        source_ws = config.get("_workspace_id") or getattr(original_scan, "workspace_id", None)
        config, scoped_ws = await authorize_scan_launch(
            db, current_user, original_scan.target, config, source_ws or x_workspace_id
        )
        scope = config.get("scope")
        depth = config.get("depth", "unlimited")

        # Create new scan with same config
        new_scan, reused = await scan_service.create_scan(
            target=original_scan.target,
            config=config,
            scope=scope,
            depth=depth,
            requesting_user=current_user,
        )
        if not reused:
            await stamp_workspace(db, scoped_ws, new_scan.job_id)

        return ScanResponse(
            job_id=new_scan.job_id,
            target=new_scan.target,
            state=new_scan.state.value,
            created_at=new_scan.created_at,
            updated_at=new_scan.updated_at,
            progress=new_scan.progress or {},
            stats=new_scan.stats or {},
            reused_existing=reused,
        )
        
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error(f"Failed to clone scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to clone scan. Please check logs.")


class BulkDeleteScansRequest(BaseModel):
    """Bulk delete scans request model"""
    scan_ids: List[str] = Field(..., description="List of scan IDs to delete")


@router.post("/bulk/delete", status_code=200)
async def bulk_delete_scans(
    request: BulkDeleteScansRequest = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
):
    """
    Bulk delete scans.
    
    Args:
        request: Bulk delete request
        
    Returns:
        Deletion results
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        deleted_count = 0
        errors = []
        
        for scan_id in request.scan_ids:
            try:
                job = await scan_service.get_scan(scan_id, requesting_user=current_user)
                if not job:
                    errors.append(f"Scan {scan_id} not found")
                    continue
                # Stop a running scan first, then permanently remove the record.
                if job.state.value == "running":
                    await scan_service.cancel_scan(scan_id, requesting_user=current_user)
                if await scan_service.delete_scan(scan_id, requesting_user=current_user):
                    deleted_count += 1
                else:
                    errors.append(f"Scan {scan_id} could not be deleted")
            except Exception as e:
                errors.append(f"Error deleting {scan_id}: {str(e)}")
        
        return {
            "deleted_count": deleted_count,
            "total_requested": len(request.scan_ids),
            "errors": errors
        }
        
    except Exception as e:
        logger.error(f"Failed to bulk delete scans: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to bulk delete scans. Please check logs.")


@router.post("/test", status_code=200)
async def test_scan(
    scan_data: ScanCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """
    Test scan mode - dry-run validation without actual requests.
    
    Args:
        scan_data: Scan configuration
        
    Returns:
        Validation results
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        validation_results = {
            "valid": True,
            "errors": [],
            "warnings": [],
            "target": scan_data.target,
            "config": scan_data.config
        }
        
        # Validate target URL
        from urllib.parse import urlparse
        try:
            parsed = urlparse(scan_data.target)
            if not parsed.scheme or not parsed.netloc:
                validation_results["valid"] = False
                validation_results["errors"].append("Invalid target URL")
        except Exception as e:
            validation_results["valid"] = False
            validation_results["errors"].append(f"URL parsing error: {str(e)}")
        
        # Validate config
        if scan_data.config:
            # Check for required fields
            if "scope" in scan_data.config:
                scope = scan_data.config.get("scope")
                if not isinstance(scope, dict):
                    validation_results["warnings"].append("Scope should be a dictionary")
        
        # Check if target is reachable (without making actual scan requests)
        # This is a dry-run, so we just validate the configuration
        
        return validation_results
        
    except Exception as e:
        logger.error(f"Failed to test scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to test scan. Please check logs.")
