"""
Notifications Router - Notification management endpoints
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import re
import time
import uuid
import json
from siorf.api.models import ErrorResponse
from siorf.api.services.notification_service import NotificationService, get_notification_service
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission, check_permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase

router = APIRouter(prefix="/api/v1", tags=["notifications"])
logger = Logger.get_logger(__name__)


class NotificationPreferences(BaseModel):
    """Notification preferences model"""
    scan_complete: bool = Field(default=True, description="Notify on scan completion")
    high_severity: bool = Field(default=True, description="Notify on high severity findings")
    scan_failed: bool = Field(default=True, description="Notify on scan failure")
    email_enabled: bool = Field(default=True, description="Enable email notifications")


_SINGLE_ADDRESS = re.compile(r"[^@\s,;<>]+@[^@\s,;<>]+")


class TestNotificationRequest(BaseModel):
    """Test notification request"""
    email: Optional[str] = Field(None, description="Email address to test (defaults to user email)")


@router.get("/notifications")
async def list_notifications(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    unread_only: bool = Query(False, description="Only return unread notifications"),
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    List notifications for current user.
    
    Args:
        limit: Maximum number of results
        offset: Offset for pagination
        unread_only: Only return unread notifications
        
    Returns:
        List of notifications
    """
    try:
        user_id = current_user.get("user_id")
        notifications = await notification_service.list_notifications(
            user_id=user_id,
            limit=limit,
            offset=offset,
            unread_only=unread_only
        )
        return notifications
    except Exception as e:
        logger.error(f"Failed to list notifications: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list notifications. Please check logs.")


@router.get("/notifications/preferences")
async def get_notification_preferences(
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    Get current user's notification preferences.
    
    Returns:
        Notification preferences
    """
    try:
        user_id = current_user.get("user_id")
        prefs = await notification_service.get_user_preferences(user_id)
        return prefs
    except Exception as e:
        logger.error(f"Failed to get preferences: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get preferences. Please check logs.")


@router.post("/notifications/preferences")
async def update_notification_preferences(
    preferences: NotificationPreferences = Body(...),
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    Update current user's notification preferences.
    
    Args:
        preferences: Notification preferences
        
    Returns:
        Updated preferences
    """
    try:
        user_id = current_user.get("user_id")
        prefs_dict = preferences.dict()
        updated = await notification_service.update_user_preferences(user_id, prefs_dict)
        return updated
    except Exception as e:
        logger.error(f"Failed to update preferences: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update preferences. Please check logs.")


@router.post("/notifications/test")
async def send_test_notification(
    request: TestNotificationRequest = Body(...),
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    Send test notification to verify email configuration.
    
    Args:
        request: Test notification request
        
    Returns:
        Success message
    """
    try:
        db = shared_database()

        user_id = current_user.get("user_id")
        user = await db.get_user(user_id) or {}
        metadata = user.get("metadata") if isinstance(user.get("metadata"), dict) else {}
        own_email = str(user.get("email") or metadata.get("email") or "").strip()

        requested = (request.email or "").strip()
        if requested and requested.lower() != own_email.lower():
            # Anyone else's address would make this an open mail sender.
            if not check_permission(current_user.get("permissions", []), Permission.SYSTEM_ADMIN):
                raise HTTPException(
                    status_code=403,
                    detail="Only an administrator can send a test email to another address",
                )
        email = requested or own_email

        if not email:
            raise HTTPException(status_code=400, detail="Email address required")
        if not _SINGLE_ADDRESS.fullmatch(email):
            raise HTTPException(status_code=400, detail="Enter a single valid email address")
        if not notification_service.email_enabled:
            raise HTTPException(
                status_code=503,
                detail="Email is not configured on this server (SMTP_HOST, SMTP_USER and SMTP_PASSWORD)",
            )
        
        subject = "SIORF Test Notification"
        body = "This is a test notification from SIORF. If you received this, your email configuration is working correctly."
        html_body = "<html><body><h2>Test Notification</h2><p>This is a test notification from SIORF.</p></body></html>"
        
        success = await notification_service.send_email(email, subject, body, html_body)
        
        if success:
            return {"message": "Test notification sent successfully", "email": email}
        else:
            raise HTTPException(status_code=500, detail="Failed to send test notification. Check SMTP configuration.")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to send test notification: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to send test notification. Please check logs.")


@router.put("/notifications/{notification_id}/read")
async def mark_notification_read(
    notification_id: str,
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    Mark notification as read.
    
    Args:
        notification_id: Notification ID
        
    Returns:
        Success message
    """
    try:
        user_id = current_user.get("user_id")
        success = await notification_service.mark_as_read(user_id, notification_id)
        
        if success:
            return {"message": "Notification marked as read"}
        else:
            raise HTTPException(status_code=404, detail="Notification not found")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to mark notification as read: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to mark notification as read. Please check logs.")


@router.post("/notifications/mark-all-read")
async def mark_all_notifications_read(
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
):
    """
    Mark all notifications as read for current user.
    
    Returns:
        Success message
    """
    try:
        user_id = current_user.get("user_id")
        success = await notification_service.mark_all_as_read(user_id)
        
        if success:
            return {"message": "All notifications marked as read"}
        else:
            raise HTTPException(status_code=500, detail="Failed to mark all as read")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to mark all as read: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to mark all as read. Please check logs.")


# ============================================================================
# Notification Enhancements
# ============================================================================

@router.get("/notifications/unread-count")
async def get_unread_count(
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
) -> Dict[str, Any]:
    """Get unread notification count."""
    try:
        user_id = current_user.get("user_id")
        count = await notification_service.get_unread_count(user_id)
        
        return {
            "user_id": user_id,
            "unread_count": count
        }
    except Exception as e:
        logger.error(f"Failed to get unread count: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get unread count. Please check logs.")


@router.post("/notifications/mark-read")
async def mark_notifications_read(
    notification_ids: List[str] = Body(..., description="List of notification IDs"),
    current_user: Dict = Depends(get_current_user_dependency),
    notification_service: NotificationService = Depends(get_notification_service)
) -> Dict[str, Any]:
    """Mark multiple notifications as read."""
    try:
        user_id = current_user.get("user_id")
        marked = []
        failed = []
        
        for notification_id in notification_ids:
            try:
                success = await notification_service.mark_as_read(user_id, notification_id)
                if success:
                    marked.append(notification_id)
                else:
                    failed.append(notification_id)
            except Exception as e:
                logger.error(f"Failed to mark {notification_id} as read: {e}")
                failed.append(notification_id)
        
        return {
            "status": "success",
            "marked": marked,
            "failed": failed,
            "marked_count": len(marked),
            "failed_count": len(failed)
        }
    except Exception as e:
        logger.error(f"Failed to mark notifications as read: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/alerts")
async def list_alerts(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List alerts."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        query = """
            SELECT * FROM alerts
            WHERE user_id = ? OR user_id = 'public'
        """
        params = [user_id]
        
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        
        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        
        rows = await db.fetchall(query, tuple(params))
        
        alerts = []
        for row in rows:
            alerts.append({
                "alert_id": row["alert_id"],
                "type": row["alert_type"],
                "severity": row["severity"],
                "message": row["message"],
                "read": bool(row["read"]),
                "created_at": row["created_at"]
            })
        
        return {
            "alerts": alerts,
            "count": len(alerts)
        }
    except Exception as e:
        logger.error(f"Failed to list alerts: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list alerts. Please check logs.")


@router.post("/alerts/rules")
async def create_alert_rule(
    rule: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Create alert rule."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        rule_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO alert_rules (
                rule_id, user_id, name, condition, action, enabled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule_id,
                user_id,
                rule.get("name", ""),
                json.dumps(rule.get("condition", {})),
                json.dumps(rule.get("action", {})),
                int(bool(rule.get("enabled", True))),
                time.time()
            )
        )
        
        return {
            "status": "success",
            "rule_id": rule_id,
            "message": "Alert rule created"
        }
    except Exception as e:
        logger.error(f"Failed to create alert rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create alert rule. Please check logs.")


@router.get("/alerts/rules")
async def list_alert_rules(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List alert rules."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        rows = await db.fetchall(
            "SELECT * FROM alert_rules WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        
        rules = []
        for row in rows:
            rules.append({
                "rule_id": row["rule_id"],
                "name": row["name"],
                "condition": json.loads(row["condition"]) if row["condition"] else {},
                "action": json.loads(row["action"]) if row["action"] else {},
                "enabled": bool(row["enabled"]),
                "created_at": row["created_at"]
            })
        
        return {
            "rules": rules,
            "count": len(rules)
        }
    except Exception as e:
        logger.error(f"Failed to list alert rules: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list alert rules. Please check logs.")
