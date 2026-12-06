"""
Activity Feed Router - User activity timeline

Provides activity feed API for tracking user actions and system events.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends
from pydantic import BaseModel
import json
import uuid

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, check_permission
from siorf.utils.logger import Logger
from siorf.storage.shared_db import shared_database

router = APIRouter(prefix="/api/v1", tags=["activity"])
logger = Logger.get_logger(__name__)


class ActivityResponse(BaseModel):
    """Activity response model"""
    activity_id: str
    user_id: Optional[str]
    username: Optional[str]
    type: str
    action: str
    entity_type: str
    entity_id: str
    metadata: Dict
    created_at: float


def _visible_user_id(current_user: Dict, requested: Optional[str]) -> Optional[str]:
    """The user_id filter this caller may use: anything for system:admin, else only their own."""
    if check_permission(current_user.get("permissions", []), Permission.SYSTEM_ADMIN):
        return requested
    own = current_user.get("user_id")
    if not own or (requested and requested != own):
        raise HTTPException(status_code=403, detail="Not authorized to view this user's activity")
    return own


@router.get("/activity", response_model=List[ActivityResponse])
async def get_activity_feed(
    user_id: Optional[str] = Query(None, description="Filter by user ID"),
    type: Optional[str] = Query(None, description="Filter by activity type"),
    entity_type: Optional[str] = Query(None, description="Filter by entity type"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.ACTIVITY_READ))
):
    """
    Get activity feed.

    Callers see their own activity; only system:admin sees everyone's or another user's.

    Args:
        user_id: Optional user ID filter
        type: Optional activity type filter
        entity_type: Optional entity type filter
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of activities
    """
    user_id = _visible_user_id(current_user, user_id)
    try:
        db = shared_database()
        
        # Build query
        query = "SELECT a.*, u.username FROM activity_feed a LEFT JOIN users u ON a.user_id = u.user_id WHERE 1=1"
        params = []
        
        if user_id:
            query += " AND a.user_id = ?"
            params.append(user_id)
        
        if type:
            query += " AND a.type = ?"
            params.append(type)
        
        if entity_type:
            query += " AND a.entity_type = ?"
            params.append(entity_type)
        
        query += " ORDER BY a.created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        
        activities = await db.fetchall(query, tuple(params))
        
        result = []
        for activity in activities:
            try:
                metadata = json.loads(activity.get("metadata", "{}"))
            except:
                metadata = {}
            
            result.append(ActivityResponse(
                activity_id=activity.get("activity_id"),
                user_id=activity.get("user_id"),
                username=activity.get("username"),
                type=activity.get("type"),
                action=activity.get("action"),
                entity_type=activity.get("entity_type"),
                entity_id=activity.get("entity_id"),
                metadata=metadata,
                created_at=activity.get("created_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to get activity feed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get activity feed. Please check logs.")


@router.get("/activity/user/{user_id}", response_model=List[ActivityResponse])
async def get_user_activity(
    user_id: str,
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.ACTIVITY_READ))
):
    """
    Get activity feed for a specific user.
    
    Args:
        user_id: User ID
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of user activities
    """
    # get_activity_feed applies the self-or-system:admin rule. type/entity_type
    # are passed explicitly: on a direct call their defaults are Query objects.
    return await get_activity_feed(
        user_id=user_id,
        type=None,
        entity_type=None,
        limit=limit,
        offset=offset,
        current_user=current_user
    )


# Helper function to log activities (used by other routers)
async def log_activity(
    user_id: Optional[str],
    activity_type: str,
    action: str,
    entity_type: str,
    entity_id: str,
    metadata: Optional[Dict] = None
):
    """
    Log an activity to the activity feed.
    
    Args:
        user_id: User ID (None for system events)
        activity_type: Type of activity (scan, finding, comment, etc.)
        action: Action performed (created, updated, deleted, etc.)
        entity_type: Type of entity (scan, finding, comment, etc.)
        entity_id: Entity ID
        metadata: Optional metadata dictionary
    """
    try:
        import time
        db = shared_database()
        activity_id = f"activity_{uuid.uuid4().hex}"
        
        await db.execute(
            """
            INSERT INTO activity_feed (
                activity_id, user_id, type, action, entity_type, entity_id, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                activity_id,
                user_id,
                activity_type,
                action,
                entity_type,
                entity_id,
                json.dumps(metadata or {}),
                time.time()
            )
        )
    except Exception as e:
        logger.error(f"Failed to log activity: {e}")

