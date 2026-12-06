"""
Dashboard Router - Dashboard widgets and layout management

Provides endpoints for customizable dashboard widgets, layouts, and quick stats.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import time
import uuid
import json

from siorf.api.dependencies import get_database
from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger
from siorf.api.services.scan_service import ScanService

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


def _scan_attr(scan: Any, key: str, default: Any = None) -> Any:
    """Read scan properties from either ScanJob objects or dict rows."""
    if isinstance(scan, dict):
        return scan.get(key, default)
    return getattr(scan, key, default)


def _scan_state_value(scan: Any) -> str:
    """Normalize scan status from object or dict payloads."""
    state = _scan_attr(scan, "state")
    if hasattr(state, "value"):
        return str(state.value)
    if state is not None:
        return str(state)
    status = _scan_attr(scan, "status")
    return str(status or "unknown")


class WidgetCreate(BaseModel):
    """Widget creation model"""
    widget_type: str = Field(..., description="Widget type: chart, stat, list, etc.")
    title: str = Field(..., description="Widget title")
    config: Dict[str, Any] = Field(default_factory=dict, description="Widget configuration")
    position: Dict[str, Any] = Field(default_factory=dict, description="Widget position (x, y, w, h)")


class WidgetUpdate(BaseModel):
    """Widget update model"""
    title: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
    position: Optional[Dict[str, Any]] = None
    enabled: Optional[bool] = None


# ============================================================================
# Dashboard Widgets
# ============================================================================

@router.get("/widgets")
async def get_dashboard_widgets(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get all dashboard widgets for current user."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        rows = await db.fetchall(
            """
            SELECT * FROM dashboard_widgets
            WHERE user_id = ? OR user_id = 'default'
            ORDER BY position_y, position_x
            """,
            (user_id,)
        )
        
        widgets = []
        for row in rows:
            widgets.append({
                "widget_id": row["widget_id"],
                "widget_type": row["widget_type"],
                "title": row["title"],
                "config": json.loads(row["config"]) if row["config"] else {},
                "position": {
                    "x": row["position_x"],
                    "y": row["position_y"],
                    "w": row["width"],
                    "h": row["height"]
                },
                "enabled": bool(row["enabled"]),
                # Shared ("default") widgets are visible to everyone but not editable here.
                "shared": row["user_id"] != user_id,
                "created_at": row["created_at"]
            })
        
        return {
            "widgets": widgets,
            "count": len(widgets)
        }
    except Exception as e:
        logger.error(f"Failed to get dashboard widgets: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get dashboard widgets. Please check logs.")


@router.post("/widgets")
async def create_dashboard_widget(
    widget: WidgetCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Create a new dashboard widget."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        widget_id = str(uuid.uuid4())
        
        position = widget.position or {}
        
        await db.execute(
            """
            INSERT INTO dashboard_widgets (
                widget_id, user_id, widget_type, title, config, 
                position_x, position_y, width, height, enabled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                widget_id,
                user_id,
                widget.widget_type,
                widget.title,
                json.dumps(widget.config),
                position.get("x", 0),
                position.get("y", 0),
                position.get("w", 4),
                position.get("h", 3),
                1,  # enabled
                time.time()
            )
        )
        
        return {
            "status": "success",
            "widget_id": widget_id,
            "widget": {
                "widget_id": widget_id,
                "widget_type": widget.widget_type,
                "title": widget.title
            }
        }
    except Exception as e:
        logger.error(f"Failed to create dashboard widget: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create dashboard widget. Please check logs.")


@router.put("/widgets/{widget_id}")
async def update_dashboard_widget(
    widget_id: str,
    widget: WidgetUpdate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Update dashboard widget."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        # Get existing widget
        existing = await db.fetchone(
            "SELECT * FROM dashboard_widgets WHERE widget_id = ? AND user_id = ?",
            (widget_id, user_id)
        )
        
        if not existing:
            raise HTTPException(status_code=404, detail="Widget not found")
        
        # Update fields
        title = widget.title if widget.title is not None else existing["title"]
        config = json.dumps(widget.config) if widget.config is not None else existing["config"]
        enabled = widget.enabled if widget.enabled is not None else existing["enabled"]
        
        position = widget.position or {}
        position_x = position.get("x", existing["position_x"])
        position_y = position.get("y", existing["position_y"])
        width = position.get("w", existing["width"])
        height = position.get("h", existing["height"])
        
        await db.execute(
            """
            UPDATE dashboard_widgets
            SET title = ?, config = ?, position_x = ?, position_y = ?, 
                width = ?, height = ?, enabled = ?
            WHERE widget_id = ? AND user_id = ?
            """,
            (title, config, position_x, position_y, width, height, int(enabled), widget_id, user_id)
        )
        
        return {
            "status": "success",
            "widget_id": widget_id,
            "message": "Widget updated"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update dashboard widget: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update dashboard widget. Please check logs.")


@router.delete("/widgets/{widget_id}")
async def delete_dashboard_widget(
    widget_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
) -> Dict[str, Any]:
    """Delete dashboard widget."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        existing = await db.fetchone(
            "SELECT widget_id FROM dashboard_widgets WHERE widget_id = ? AND user_id = ?",
            (widget_id, user_id)
        )
        if not existing:
            raise HTTPException(status_code=404, detail="Widget not found")
        
        await db.execute(
            "DELETE FROM dashboard_widgets WHERE widget_id = ? AND user_id = ?",
            (widget_id, user_id)
        )
        
        return {
            "status": "success",
            "message": f"Widget {widget_id} deleted"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete dashboard widget: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete dashboard widget. Please check logs.")


@router.get("/layout")
async def get_dashboard_layout(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get dashboard layout for current user."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        row = await db.fetchone(
            "SELECT * FROM dashboard_layouts WHERE user_id = ?",
            (user_id,)
        )
        
        if row:
            return {
                "user_id": user_id,
                "layout": json.loads(row["layout"]) if row["layout"] else {},
                "updated_at": row["updated_at"]
            }
        else:
            # Return default layout
            return {
                "user_id": user_id,
                "layout": {
                    "columns": 12,
                    "widgets": []
                },
                "updated_at": time.time()
            }
    except Exception as e:
        logger.error(f"Failed to get dashboard layout: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get dashboard layout. Please check logs.")


@router.put("/layout")
async def save_dashboard_layout(
    layout: Dict[str, Any] = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Save dashboard layout."""
    try:
        db = await get_database()
        user_id = current_user.get("user_id", "default")
        
        await db.execute(
            """
            INSERT INTO dashboard_layouts (user_id, layout, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                layout = excluded.layout,
                updated_at = excluded.updated_at
            """,
            (user_id, json.dumps(layout), time.time())
        )
        
        return {
            "status": "success",
            "message": "Layout saved"
        }
    except Exception as e:
        logger.error(f"Failed to save dashboard layout: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to save dashboard layout. Please check logs.")


@router.get("/quick-stats")
async def get_quick_stats(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get quick stats for dashboard header."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=10000, offset=0, requesting_user=current_user)
        
        total_scans = len(all_scans)
        active_scans = len([s for s in all_scans if _scan_state_value(s) == "running"])
        completed_scans = len([s for s in all_scans if _scan_state_value(s) == "completed"])
        
        # Get total findings
        total_findings = 0
        high_severity = 0
        
        for scan in all_scans[:100]:  # Limit to first 100 for performance
            findings = await scan_service.get_findings(_scan_attr(scan, "job_id", ""), limit=1000, offset=0, requesting_user=current_user)
            total_findings += len(findings)
            high_severity += len([
                f for f in findings if str(f.get("severity") or "").lower() in {"high", "critical"}
            ])
        
        return {
            "total_scans": total_scans,
            "active_scans": active_scans,
            "completed_scans": completed_scans,
            "total_findings": total_findings,
            "high_severity_findings": high_severity,
            "timestamp": time.time()
        }
    except Exception as e:
        logger.error(f"Failed to get quick stats: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get quick stats. Please check logs.")


@router.get("/recent-activity")
async def get_recent_activity(
    limit: int = Query(20, ge=1, le=100),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get recent activity feed."""
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        all_scans, _ = await scan_service.list_scans(limit=limit, offset=0, requesting_user=current_user)
        
        activities = []
        for scan in all_scans:
            activities.append({
                "type": "scan",
                "action": _scan_state_value(scan),
                "target": _scan_attr(scan, "target", ""),
                "scan_id": _scan_attr(scan, "job_id", ""),
                "timestamp": _scan_attr(scan, "updated_at", time.time()),
                "user": "system"  # Would be from scan metadata
            })
        
        # Sort by timestamp
        activities.sort(key=lambda x: x["timestamp"], reverse=True)
        
        return {
            "activities": activities[:limit],
            "count": len(activities[:limit])
        }
    except Exception as e:
        logger.error(f"Failed to get recent activity: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get recent activity. Please check logs.")
