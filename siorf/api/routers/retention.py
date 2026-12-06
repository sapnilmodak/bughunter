"""
Retention Router - Data retention policy management endpoints
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field

from siorf.api.models import ErrorResponse
from siorf.api.services.retention_service import RetentionService, get_retention_service
from siorf.api.services.scan_service import ScanService
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/retention", tags=["retention"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


class RetentionPolicyCreate(BaseModel):
    """Retention policy creation model"""
    name: str = Field(..., description="Policy name")
    retention_days: int = Field(..., ge=1, description="Number of days to retain")
    scan_type: Optional[str] = Field(None, description="Optional scan type filter")
    archive_before_delete: bool = Field(default=False, description="Archive before deleting")


@router.get("/policies")
async def list_policies(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ)),
    retention_service: RetentionService = Depends(get_retention_service)
):
    """
    List retention policies.
    
    Returns:
        List of retention policies
    """
    try:
        policies = await retention_service.list_policies()
        return policies
    except Exception as e:
        logger.error(f"Failed to list policies: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list policies. Please check logs.")


@router.post("/policies", status_code=201)
async def create_policy(
    policy_data: RetentionPolicyCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    retention_service: RetentionService = Depends(get_retention_service)
):
    """
    Create a retention policy.
    
    Args:
        policy_data: Policy creation data
        
    Returns:
        Created policy
    """
    try:
        policy = await retention_service.create_policy(
            name=policy_data.name,
            retention_days=policy_data.retention_days,
            scan_type=policy_data.scan_type,
            archive_before_delete=policy_data.archive_before_delete
        )
        return policy
    except Exception as e:
        logger.error(f"Failed to create policy: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create policy. Please check logs.")


@router.post("/execute", status_code=200)
async def execute_policies(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE)),
    retention_service: RetentionService = Depends(get_retention_service)
):
    """
    Manually execute retention policies.
    
    Returns:
        Execution results
    """
    try:
        # Inject scan service (module-level global set at app startup)
        retention_service.scan_service = scan_service
        if retention_service.archive_service is not None:
            retention_service.archive_service.scan_service = scan_service

        results = await retention_service.execute_policies(requesting_user=current_user)
        return results
    except Exception as e:
        logger.error(f"Failed to execute policies: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to execute policies. Please check logs.")

