"""
Scan Diff Router - diff-aware regression scanning.

Compares two already-stored scans of the same type (SAST, SCA, or secrets)
and reports which findings are newly introduced, fixed, or persisted, so a
CI/CD gate can block a build on exactly what it introduced instead of a
full re-triage of every finding on every build.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.services.scan_diff_service import ScanDiffService, get_scan_diff_service
from siorf.api.services.scan_tenancy import scan_scope
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/scan-diff", tags=["scan-diff"])
logger = Logger.get_logger(__name__)


class ScanDiffRequest(BaseModel):
    scan_type: str = Field(..., description="One of: sast, sca, secrets")
    baseline_scan_id: str
    current_scan_id: str
    persist: bool = Field(True, description="Cache the result under a diff_id for later retrieval")


@router.post("")
async def create_scan_diff(
    body: ScanDiffRequest,
    scan_diff_service: ScanDiffService = Depends(get_scan_diff_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCAN_DIFF_CREATE)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    try:
        result = await scan_diff_service.diff_scans(
            body.scan_type, body.baseline_scan_id, body.current_scan_id, scope
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Scan diff failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to compute scan diff")

    diff_id: Optional[str] = None
    if body.persist:
        try:
            diff_id = await scan_diff_service.save_diff(result)
        except Exception as e:
            logger.warning(f"Failed to cache scan diff (returning uncached result): {e}")

    return {"diff_id": diff_id, **result}


@router.get("/{diff_id}")
async def get_scan_diff(
    diff_id: str,
    scan_diff_service: ScanDiffService = Depends(get_scan_diff_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCAN_DIFF_READ)),
    scope: TenantScope = Depends(scan_scope),
) -> Dict[str, Any]:
    result = await scan_diff_service.get_cached_diff(diff_id, scope)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Scan diff {diff_id} not found")
    return result
