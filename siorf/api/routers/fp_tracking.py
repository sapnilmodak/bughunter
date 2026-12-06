"""
FP Tracking Router - read-only view over the regression-lab false-positive
tracking registry (siorf/testing/fp_registry.py, fp_tracking_registry table).

Populated by tests/attack_engine/test_*_lab.py pytest runs, not by live scans -
this is a quality/regression signal for the platform's own detection
accuracy, not a customer-facing scan result.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.testing.fp_registry import FPTrackingRegistry
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/fp-tracking", tags=["fp-tracking"])
logger = Logger.get_logger(__name__)


@router.get("/history")
async def get_fp_history(
    test_id: Optional[str] = Query(None),
    vuln_class: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUDITS_READ)),
) -> List[Dict[str, Any]]:
    try:
        from siorf.api.dependencies import get_database

        db = await get_database()
        return await FPTrackingRegistry(db).history(test_id=test_id, vuln_class=vuln_class, limit=limit)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to get FP tracking history: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get FP tracking history")


@router.get("/rate")
async def get_fp_rate(
    vuln_class: Optional[str] = Query(None),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.AUDITS_READ)),
) -> List[Dict[str, Any]]:
    try:
        from siorf.api.dependencies import get_database

        db = await get_database()
        return await FPTrackingRegistry(db).fp_rate(vuln_class=vuln_class)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to get FP rate: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get FP rate")


@router.post("/run")
async def run_fp_labs(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.PLATFORM_AUDIT_MANAGE)),
) -> Dict[str, Any]:
    """Run the regression labs against the live database so the dashboard has
    data. Admin only: each lab spins a loopback-only fixture server and runs a
    real engine. Nothing here contacts an external target."""
    try:
        from siorf.api.dependencies import get_database
        from siorf.testing.lab_runner import run_all_labs

        db = await get_database()
        return await run_all_labs(db)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Failed to run FP labs: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to run regression labs")
