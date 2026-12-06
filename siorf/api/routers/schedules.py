"""
Schedules Router - Scheduled scan management endpoints
"""

from typing import Optional, List, Dict, Literal
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field

from siorf.api.models import ErrorResponse
from siorf.api.services.schedule_service import ScheduleService, get_schedule_service
from siorf.api.services.scan_service import ScanService
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["schedules"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None

# Global schedule execution loop (will be injected at server startup)
_schedule_loop = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


def set_schedule_loop(loop) -> None:
    """Wire the periodic ScheduleExecutionLoop instance (siorf/controller/schedule_loop.py)."""
    global _schedule_loop
    _schedule_loop = loop


class ScheduleLoopEnableRequest(BaseModel):
    enabled: bool


class ScheduleCreate(BaseModel):
    """Schedule creation model"""
    name: str = Field(..., description="Schedule name")
    cron_expression: str = Field(..., description="Cron expression (e.g., '0 0 * * *' for daily)")
    scan_config: Dict = Field(..., description="Scan configuration")
    active: bool = Field(default=True, description="Whether schedule is active")
    schedule_type: Literal["web_scan", "network_discovery", "scanner_module"] = Field(
        default="web_scan",
        description="Workload to run when due; network_discovery periodically rescans an authorized IP/CIDR target",
    )


class ScheduleUpdate(BaseModel):
    """Schedule update model"""
    name: Optional[str] = Field(None, description="Schedule name")
    cron_expression: Optional[str] = Field(None, description="Cron expression")
    scan_config: Optional[Dict] = Field(None, description="Scan configuration")
    active: Optional[bool] = Field(None, description="Whether schedule is active")


@router.get("/schedules")
async def list_schedules(
    active_only: bool = Query(False, description="Only return active schedules"),
    current_user: Dict = Depends(get_current_user_dependency),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    List schedules for current user.
    
    Args:
        active_only: Only return active schedules
        
    Returns:
        List of schedules
    """
    try:
        user_id = current_user.get("user_id")
        schedules = await schedule_service.list_schedules(user_id=user_id, active_only=active_only)
        return schedules
    except Exception as e:
        logger.error(f"Failed to list schedules: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list schedules. Please check logs.")


@router.post("/schedules", status_code=201)
async def create_schedule(
    schedule_data: ScheduleCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Create a new schedule.
    
    Args:
        schedule_data: Schedule creation data
        
    Returns:
        Created schedule
    """
    try:
        user_id = current_user.get("user_id")
        schedule = await schedule_service.create_schedule(
            user_id=user_id,
            name=schedule_data.name,
            cron_expression=schedule_data.cron_expression,
            scan_config=schedule_data.scan_config,
            active=schedule_data.active,
            schedule_type=schedule_data.schedule_type,
        )
        return schedule
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create schedule. Please check logs.")


@router.put("/schedules/{schedule_id}")
async def update_schedule(
    schedule_id: str,
    schedule_data: ScheduleUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Update a schedule.
    
    Args:
        schedule_id: Schedule ID
        schedule_data: Schedule update data
        
    Returns:
        Updated schedule
    """
    try:
        # Verify ownership
        schedules = await schedule_service.list_schedules(user_id=current_user.get("user_id"))
        if not any(s["schedule_id"] == schedule_id for s in schedules):
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        schedule = await schedule_service.update_schedule(
            schedule_id=schedule_id,
            name=schedule_data.name,
            cron_expression=schedule_data.cron_expression,
            scan_config=schedule_data.scan_config,
            active=schedule_data.active
        )
        return schedule
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update schedule. Please check logs.")


@router.delete("/schedules/{schedule_id}", status_code=200)
async def delete_schedule(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Delete a schedule.
    
    Args:
        schedule_id: Schedule ID
        
    Returns:
        Success message
    """
    try:
        # Verify ownership
        schedules = await schedule_service.list_schedules(user_id=current_user.get("user_id"))
        if not any(s["schedule_id"] == schedule_id for s in schedules):
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        success = await schedule_service.delete_schedule(schedule_id)
        if success:
            return {"message": f"Schedule {schedule_id} deleted"}
        else:
            raise HTTPException(status_code=404, detail="Schedule not found")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete schedule. Please check logs.")


@router.post("/schedules/{schedule_id}/trigger", status_code=200)
async def trigger_schedule(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Run a schedule immediately, bypassing its cron next_run. Does not
    change the schedule's regular recurring cadence.

    Args:
        schedule_id: Schedule ID

    Returns:
        The dispatched run's id (scan_id / run_id depending on schedule_type)
    """
    try:
        # Verify ownership
        schedules = await schedule_service.list_schedules(user_id=current_user.get("user_id"))
        if not any(s["schedule_id"] == schedule_id for s in schedules):
            raise HTTPException(status_code=404, detail="Schedule not found")

        result = await schedule_service.trigger_schedule(schedule_id)
        return result
    except PermissionError as e:                      # campaign governance refused the run (ScheduleDenied)
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to trigger schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to trigger schedule. Please check logs.")


@router.post("/schedules/{schedule_id}/pause", status_code=200)
async def pause_schedule(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Pause a schedule.
    
    Args:
        schedule_id: Schedule ID
        
    Returns:
        Success message
    """
    try:
        # Verify ownership
        schedules = await schedule_service.list_schedules(user_id=current_user.get("user_id"))
        if not any(s["schedule_id"] == schedule_id for s in schedules):
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        await schedule_service.pause_schedule(schedule_id)
        return {"message": f"Schedule {schedule_id} paused"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to pause schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to pause schedule. Please check logs.")


@router.post("/schedules/{schedule_id}/resume", status_code=200)
async def resume_schedule(
    schedule_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE)),
    schedule_service: ScheduleService = Depends(get_schedule_service)
):
    """
    Resume a schedule.
    
    Args:
        schedule_id: Schedule ID
        
    Returns:
        Success message
    """
    try:
        # Verify ownership
        schedules = await schedule_service.list_schedules(user_id=current_user.get("user_id"))
        if not any(s["schedule_id"] == schedule_id for s in schedules):
            raise HTTPException(status_code=404, detail="Schedule not found")
        
        await schedule_service.resume_schedule(schedule_id)
        return {"message": f"Schedule {schedule_id} resumed"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to resume schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to resume schedule. Please check logs.")


@router.get("/schedules/loop/status")
async def get_schedule_loop_status(
    current_user: Dict = Depends(get_current_user_dependency),
):
    """Status of the periodic ScheduleExecutionLoop driving execute_due_schedules()."""
    if _schedule_loop is None:
        return {"enabled": False, "running": False, "interval_seconds": None, "last_tick": None, "last_executed_count": 0}
    return _schedule_loop.status()


@router.post("/schedules/loop/enabled")
async def set_schedule_loop_enabled(
    body: ScheduleLoopEnableRequest,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN)),
):
    """Start/stop the periodic ScheduleExecutionLoop at runtime, without restarting the server."""
    if _schedule_loop is None:
        raise HTTPException(status_code=503, detail="Schedule execution loop not initialized")
    return await _schedule_loop.set_enabled(body.enabled)


# Registered after the static /schedules/loop/* routes.
@router.get("/schedules/{schedule_id}")
async def get_schedule(
    schedule_id: str,
    current_user: Dict = Depends(get_current_user_dependency),
    schedule_service: ScheduleService = Depends(get_schedule_service),
):
    """Get one schedule owned by the current user (same scope as the list route)."""
    user_id = current_user.get("user_id")
    if not user_id:
        # list_schedules(user_id=None) is unfiltered; never fall through to it.
        raise HTTPException(status_code=404, detail="Schedule not found")
    try:
        schedules = await schedule_service.list_schedules(user_id=user_id)
    except Exception as e:
        logger.error(f"Failed to get schedule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get schedule. Please check logs.")
    for schedule in schedules:
        if schedule["schedule_id"] == schedule_id:
            return schedule
    raise HTTPException(status_code=404, detail="Schedule not found")
