"""
Real-time Router - Real-time subscription management

Provides endpoints for managing real-time subscriptions.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import time
import uuid
import json

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/realtime", tags=["realtime"])
logger = Logger.get_logger(__name__)


class SubscriptionCreate(BaseModel):
    """Subscription creation model"""
    channel: str = Field(..., description="Channel to subscribe to")
    filters: Dict[str, Any] = Field(default_factory=dict, description="Subscription filters")


@router.get("/subscriptions")
async def list_subscriptions(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List active real-time subscriptions."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        rows = await db.fetchall(
            """
            SELECT * FROM realtime_subscriptions
            WHERE user_id = ? AND active = ?
            ORDER BY created_at DESC
            """,
            (user_id, True)
        )
        
        subscriptions = []
        for row in rows:
            subscriptions.append({
                "subscription_id": row["subscription_id"],
                "channel": row["channel"],
                "filters": json.loads(row["filters"]) if row["filters"] else {},
                "created_at": row["created_at"]
            })
        
        return {
            "subscriptions": subscriptions,
            "count": len(subscriptions)
        }
    except Exception as e:
        logger.error(f"Failed to list subscriptions: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list subscriptions. Please check logs.")


@router.post("/subscribe")
async def create_subscription(
    subscription: SubscriptionCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Create a real-time subscription."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        subscription_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO realtime_subscriptions (
                subscription_id, user_id, channel, filters, active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                subscription_id,
                user_id,
                subscription.channel,
                json.dumps(subscription.filters),
                True,  # active
                time.time()
            )
        )
        
        return {
            "status": "success",
            "subscription_id": subscription_id,
            "channel": subscription.channel,
            "message": "Subscription created"
        }
    except Exception as e:
        logger.error(f"Failed to create subscription: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/subscriptions/{subscription_id}")
async def get_subscription(
    subscription_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get subscription details by ID."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        row = await db.fetchone(
            """
            SELECT * FROM realtime_subscriptions
            WHERE subscription_id = ? AND user_id = ?
            """,
            (subscription_id, user_id)
        )
        
        if not row:
            raise HTTPException(status_code=404, detail="Subscription not found")
        
        return {
            "subscription_id": row["subscription_id"],
            "channel": row["channel"],
            "filters": json.loads(row["filters"]) if row["filters"] else {},
            "active": bool(row["active"]),
            "created_at": row["created_at"]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get subscription: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get subscription")


@router.delete("/subscriptions/{subscription_id}", status_code=200)
async def unsubscribe(
    subscription_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Unsubscribe from a channel."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        # Verify ownership
        row = await db.fetchone(
            """
            SELECT * FROM realtime_subscriptions
            WHERE subscription_id = ? AND user_id = ?
            """,
            (subscription_id, user_id)
        )
        
        if not row:
            raise HTTPException(status_code=404, detail="Subscription not found")
        
        # Deactivate subscription
        await db.execute(
            """
            UPDATE realtime_subscriptions
            SET active = ?
            WHERE subscription_id = ? AND user_id = ?
            """,
            (False, subscription_id, user_id)
        )
        
        return {
            "status": "success",
            "subscription_id": subscription_id,
            "message": "Subscription cancelled"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unsubscribe: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to unsubscribe")


@router.get("/channels")
async def list_channels(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List available real-time channels."""
    channels = [
        {
            "channel": "scans",
            "description": "Real-time scan updates",
            "events": ["scan.started", "scan.completed", "scan.failed", "scan.progress"]
        },
        {
            "channel": "findings",
            "description": "Real-time finding updates",
            "events": ["finding.created", "finding.updated", "finding.verified"]
        },
        {
            "channel": "system",
            "description": "System events",
            "events": ["system.alert", "system.maintenance", "system.update"]
        }
    ]
    
    return {
        "channels": channels,
        "count": len(channels)
    }

