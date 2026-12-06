"""
Status Router - System status endpoints
"""

from typing import Dict, Optional
from fastapi import APIRouter, Depends, HTTPException
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.models import SystemStatus, HealthResponse, ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.utils.logger import Logger
from siorf import __version__
import time

router = APIRouter(prefix="/api/v1", tags=["status"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


@router.get("/status", response_model=SystemStatus)
async def get_system_status(current_user: Dict = Depends(require_permission(Permission.SCANS_READ))):
    """
    Get system status. Requires scans:read (it walks every scan and finding).

    Returns:
        System status information
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        status = await scan_service.get_system_status()
        if not status:
            raise HTTPException(status_code=500, detail="System status unavailable")
        return SystemStatus(**status)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get system status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get system status. Please check logs.")


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """
    Health check endpoint.
    
    Returns:
        Health status
    """
    return HealthResponse(
        status="healthy",
        version=__version__,
        timestamp=time.time()
    )


@router.get("/stats", response_model=dict)
async def get_statistics(current_user: Dict = Depends(require_permission(Permission.SCANS_READ))):
    """
    Get system statistics.

    Requires scans:read; scan/finding visibility is scoped to the caller via requesting_user.

    Returns:
        System statistics
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        status = await scan_service.get_system_status()
        
        # Get all scans for detailed stats
        all_scans, _ = await scan_service.list_scans(limit=1000, offset=0, requesting_user=current_user)
        
        # Calculate statistics
        completed_scans = sum(1 for s in all_scans if s.state.value == "completed")
        failed_scans = sum(1 for s in all_scans if s.state.value == "failed")
        findings_by_severity = {"high": 0, "medium": 0, "low": 0}
        findings_by_type = {}

        total_findings = 0
        for scan in all_scans:
            findings = await scan_service.get_findings(scan.job_id, limit=10000, offset=0, requesting_user=current_user)
            total_findings += len(findings)
            for finding in findings:
                severity = finding.get("severity", "medium")
                findings_by_severity[severity] = findings_by_severity.get(severity, 0) + 1
                
                vuln_type = finding.get("vulnerability", finding.get("type", "unknown"))
                findings_by_type[vuln_type] = findings_by_type.get(vuln_type, 0) + 1
        
        return {
            "total_scans": len(all_scans),
            "completed_scans": completed_scans,
            "failed_scans": failed_scans,
            "active_scans": status.get("active_scans", 0) if status else 0,
            "total_findings": total_findings,
            "findings_by_severity": findings_by_severity,
            "findings_by_type": findings_by_type,
            "success_rate": (completed_scans / len(all_scans) * 100) if all_scans else 0
        }
    except Exception as e:
        logger.error(f"Failed to get statistics: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get statistics. Please check logs.")
