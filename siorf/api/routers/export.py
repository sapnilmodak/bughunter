"""
Export Router - Enhanced export and download endpoints

Provides advanced export capabilities with custom formats, filters, and export history.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Depends
from fastapi.responses import Response
from pydantic import BaseModel, Field
import time
import uuid
import json

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services import export_service, search_service
from siorf.durable_queue.authz import actor
from siorf.durable_queue.runtime import get_queue
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/export", tags=["export"])
logger = Logger.get_logger(__name__)


class CustomExportRequest(BaseModel):
    """Custom export request model"""
    entity_type: str = Field(..., description="Entity type: scans, findings, binary_analysis")
    format: str = Field(..., description="Export format, see GET /export/formats")
    filters: Dict[str, Any] = Field(default_factory=dict)
    fields: Optional[List[str]] = None
    include_metadata: bool = True


def _scan_service() -> Any:
    """The process-wide scan service, wired at startup onto the search router."""
    from siorf.api.routers import search

    return search.scan_service


def _require_entity_permission(entity: str, user: Dict) -> None:
    if not export_service.may_export(entity, user):
        needed = export_service.REQUIRED_PERMISSION[entity].value
        raise HTTPException(status_code=403, detail=f"Permission denied: {needed} required")


async def _owned_job(db: Any, export_id: str, user: Dict) -> Dict[str, Any]:
    """The caller's job, or 404 (another user's job is indistinguishable from a missing one)."""
    user_id = user.get("user_id", "default")
    await export_service.fail_stale_jobs(db, user_id)
    row = await db.fetchone(
        "SELECT * FROM export_jobs WHERE export_id = ? AND user_id = ?", (export_id, user_id)
    )
    if not row:
        raise HTTPException(status_code=404, detail="Export not found")
    return row


# ============================================================================
# Export Enhancements
# ============================================================================

@router.post("/custom")
async def create_custom_export(
    export_request: CustomExportRequest,
    background_tasks: BackgroundTasks,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Create a custom export job and process it in the background."""
    entity = export_request.entity_type
    if entity not in export_service.FORMATS:
        raise HTTPException(status_code=400, detail=f"Unknown entity type: {entity}")
    fmt = export_request.format.lower()
    if fmt not in export_service.FORMATS[entity]:
        raise HTTPException(
            status_code=400,
            detail=f"Format '{export_request.format}' is not available for {entity}. "
                   f"Available: {', '.join(export_service.FORMATS[entity])}",
        )
    _require_entity_permission(entity, current_user)
    allowed = export_service.FIELDS[entity]
    fields = export_request.fields or allowed
    unknown = [f for f in fields if f not in allowed]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown field(s): {', '.join(unknown)}. Available: {', '.join(allowed)}",
        )
    try:
        search_service.validate_filters(entity, export_request.filters)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    scan_service = _scan_service()
    if entity != "binary_analysis" and not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")

    try:
        from siorf.storage.shared_db import shared_database
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        export_id = str(uuid.uuid4())

        export_service.purge_old_files()
        await db.execute(
            """
            INSERT INTO export_jobs (
                export_id, user_id, entity_type, format, filters, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                export_id,
                user_id,
                entity,
                fmt,
                json.dumps(export_request.filters),
                "pending",
                time.time()
            )
        )
        queue = get_queue()
        if queue is None:
            background_tasks.add_task(
                export_service.run_export, db, scan_service, dict(current_user), export_id, entity, fmt,
                export_request.filters, list(fields), export_request.include_metadata,
            )
        else:
            await queue.enqueue(
                "export", export_id,
                {"who": actor(current_user), "args": {
                    "entity": entity, "fmt": fmt, "filters": export_request.filters,
                    "fields": list(fields), "include_metadata": export_request.include_metadata}},
                owner_id=user_id,
            )

        return {
            "status": "success",
            "export_id": export_id,
            "message": "Export job created",
            "download_url": f"/api/v1/export/{export_id}/download"
        }
    except Exception as e:
        logger.error(f"Failed to create custom export: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create export. Please check logs.")


@router.get("/formats")
async def get_export_formats(
    entity_type: Optional[str] = Query(None, description="Entity type filter"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get available export formats."""
    formats = export_service.FORMATS

    if entity_type:
        if entity_type not in formats:
            raise HTTPException(status_code=400, detail=f"Unknown entity type: {entity_type}")
        return {
            "entity_type": entity_type,
            "formats": formats[entity_type],
            "fields": export_service.FIELDS[entity_type],
        }

    return {
        "formats": formats,
        "all_formats": ["json", "csv", "pdf", "html", "excel", "xml"],
        "fields": export_service.FIELDS,
    }


@router.get("/history")
async def get_export_history(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get export history."""
    try:
        from siorf.storage.shared_db import shared_database
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        await export_service.fail_stale_jobs(db, user_id)

        rows = await db.fetchall(
            """
            SELECT * FROM export_jobs
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (user_id, limit, offset)
        )

        exports = []
        for row in rows:
            exports.append({
                "export_id": row["export_id"],
                "entity_type": row["entity_type"],
                "format": row["format"],
                "status": row["status"],
                "created_at": row["created_at"],
                "completed_at": row.get("completed_at")
            })

        return {
            "exports": exports,
            "count": len(exports)
        }
    except Exception as e:
        logger.error(f"Failed to get export history: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get export history. Please check logs.")


@router.get("/{export_id}/status")
async def get_export_status(
    export_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get export job status."""
    try:
        from siorf.storage.shared_db import shared_database
        row = await _owned_job(shared_database(), export_id, current_user)

        return {
            "export_id": export_id,
            "status": row["status"],
            "progress": row.get("progress", 0),
            "created_at": row["created_at"],
            "completed_at": row.get("completed_at"),
            "download_url": f"/api/v1/export/{export_id}/download" if row["status"] == "completed" else None
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get export status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get export status. Please check logs.")


@router.get("/{export_id}/download")
async def download_export(
    export_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """Download a completed export. Only the user who created it may fetch it."""
    try:
        from siorf.storage.shared_db import shared_database
        row = await _owned_job(shared_database(), export_id, current_user)
        entity, fmt = row["entity_type"], row["format"]
        if entity not in export_service.FORMATS or fmt not in export_service.MEDIA_TYPES:
            raise HTTPException(status_code=410, detail="This export has no file. Create a new export.")
        # Permissions may have been removed since the job was created.
        _require_entity_permission(entity, current_user)
        if row["status"] != "completed":
            raise HTTPException(status_code=409, detail=f"Export is {row['status']}, not completed")
        try:
            content = export_service.export_path(export_id, fmt, current_user).read_bytes()
        except (FileNotFoundError, ValueError):
            raise HTTPException(status_code=410, detail="The export file is no longer available (expired, or your role changed). Create a new export.")
        media_type, extension = export_service.MEDIA_TYPES[fmt]
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{entity}-export-{export_id[:8]}.{extension}"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to download export {export_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to download export. Please check logs.")
