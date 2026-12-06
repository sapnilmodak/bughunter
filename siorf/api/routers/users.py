"""
Users Router - User management endpoints
"""

from typing import Dict
from fastapi import APIRouter, Request, Depends, HTTPException

from siorf.api.models import UserCreate, UserUpdate, UserResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.services.user_service import UserService, get_user_service
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["users"])
logger = Logger.get_logger(__name__)




@router.get("/users", response_model=list[UserResponse])
async def list_users(
    current_user: Dict = Depends(require_permission(Permission.USERS_READ)),
    user_service: UserService = Depends(get_user_service)
):
    """List all users."""
    try:
        return await user_service.list_users()
    except Exception as e:
        logger.error(f"Failed to list users: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list users. Please check logs.")


@router.get("/users/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: str,
    current_user: Dict = Depends(require_permission(Permission.USERS_READ)),
    user_service: UserService = Depends(get_user_service)
):
    """Get user by ID."""
    try:
        user = await user_service.get_user(user_id)
        if not user:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")
        return user
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get user {user_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get user. Please check logs.")


@router.post("/users", response_model=UserResponse, status_code=201)
async def create_user(
    payload: UserCreate,
    request: Request,
    current_user: Dict = Depends(require_permission(Permission.USERS_CREATE)),
    user_service: UserService = Depends(get_user_service)
):
    """Create a new user."""
    try:
        # Actor for the audit trail must come from the authenticated
        # session, not a client-supplied header — X-Actor let any caller
        # spoof who an admin action's audit-log entry attributes it to.
        actor = current_user.get("user_id", "system")
        return await user_service.create_user(payload, actor=actor)
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create user: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create user. Please check logs.")


@router.put("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: str,
    payload: UserUpdate,
    request: Request,
    current_user: Dict = Depends(require_permission(Permission.USERS_UPDATE)),
    user_service: UserService = Depends(get_user_service)
):
    """Update an existing user."""
    try:
        # Actor for the audit trail must come from the authenticated
        # session, not a client-supplied header — X-Actor let any caller
        # spoof who an admin action's audit-log entry attributes it to.
        actor = current_user.get("user_id", "system")
        user = await user_service.update_user(user_id, payload, actor=actor)
        if not user:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")
        return user
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to update user {user_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update user. Please check logs.")


@router.delete("/users/{user_id}", status_code=200)
async def delete_user(
    user_id: str,
    request: Request,
    current_user: Dict = Depends(require_permission(Permission.USERS_DELETE)),
    user_service: UserService = Depends(get_user_service)
):
    """Delete a user."""
    try:
        # Actor for the audit trail must come from the authenticated
        # session, not a client-supplied header — X-Actor let any caller
        # spoof who an admin action's audit-log entry attributes it to.
        actor = current_user.get("user_id", "system")
        result = await user_service.delete_user(user_id, actor=actor)
        if not result:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete user {user_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete user. Please check logs.")

