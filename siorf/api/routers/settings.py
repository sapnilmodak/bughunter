"""
Settings Router - Settings endpoints
"""

from typing import Dict
from fastapi import APIRouter, Request, Depends, HTTPException

from siorf.api.models import SettingsResponse, SettingsUpdate
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.settings_service import SettingsService, get_settings_service
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["settings"])
logger = Logger.get_logger(__name__)




@router.get("/settings", response_model=SettingsResponse)
async def get_settings(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ)),
    settings_service: SettingsService = Depends(get_settings_service)
):
    """Get current settings."""
    try:
        return await settings_service.get_settings()
    except Exception as e:
        logger.error(f"Failed to get settings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get settings. Please check logs.")


@router.put("/settings", response_model=SettingsResponse)
async def update_settings(
    payload: SettingsUpdate,
    request: Request,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    settings_service: SettingsService = Depends(get_settings_service)
):
    """Update settings."""
    try:
        # Actor for the audit trail must come from the authenticated
        # session, not a client-supplied header — X-Actor let any caller
        # spoof who an admin action's audit-log entry attributes it to.
        actor = current_user.get("user_id", "system")
        return await settings_service.update_settings(payload, actor=actor)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to update settings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update settings. Please check logs.")

