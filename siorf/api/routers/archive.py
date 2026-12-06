"""
Archive Router - Data archiving endpoints
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends

from siorf.api.models import ErrorResponse
from siorf.api.services.archive_service import ArchiveService, get_archive_service
from siorf.api.services.scan_service import ScanService
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/archive", tags=["archive"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


@router.post("/{scan_id}", status_code=201)
async def archive_scan(
    scan_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE)),
    archive_service: ArchiveService = Depends(get_archive_service)
):
    """
    Archive a scan.
    
    Args:
        scan_id: Scan ID to archive
        
    Returns:
        Archive information
    """
    try:
        # Inject scan service
        archive_service.scan_service = scan_service
        
        archive = await archive_service.archive_scan(scan_id, requesting_user=current_user)
        return archive
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to archive scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to archive scan. Please check logs.")


@router.get("", status_code=200)
async def list_archives(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ)),
    archive_service: ArchiveService = Depends(get_archive_service)
):
    """
    List all archives.
    
    Returns:
        List of archives
    """
    try:
        archives = await archive_service.list_archives(requesting_user=current_user)
        return archives
    except Exception as e:
        logger.error(f"Failed to list archives: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list archives. Please check logs.")


@router.post("/{archive_id}/restore", status_code=200)
async def restore_archive(
    archive_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    archive_service: ArchiveService = Depends(get_archive_service)
):
    """
    Restore a scan from archive.
    
    Args:
        archive_id: Archive ID
        
    Returns:
        Restored scan information
    """
    try:
        # Inject scan service
        archive_service.scan_service = scan_service
        
        result = await archive_service.restore_archive(archive_id, requesting_user=current_user)
        return result
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to restore archive: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to restore archive. Please check logs.")

