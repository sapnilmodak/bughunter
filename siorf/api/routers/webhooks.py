"""
Webhooks Router - Webhook management endpoints

Allows users to create and manage webhooks for receiving events.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import json
import hmac
import hashlib
import time
import asyncio
from urllib.parse import urlsplit, urlunsplit

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger
from siorf.utils.safe_http import OutboundBlocked, SafeHTTPClient as HTTPClient, check_url  # user-supplied URLs: SSRF-protected


router = APIRouter(prefix="/api/v1", tags=["webhooks"])
logger = Logger.get_logger(__name__)


class WebhookCreate(BaseModel):
    """Webhook creation model"""
    url: str = Field(..., description="Webhook URL")
    events: List[str] = Field(..., description="Events to subscribe to")
    secret: Optional[str] = Field(None, description="Optional secret for signature verification")
    active: bool = Field(default=True, description="Whether webhook is active")


class WebhookUpdate(BaseModel):
    """Webhook update model"""
    url: Optional[str] = Field(None, description="Webhook URL")
    events: Optional[List[str]] = Field(None, description="Events to subscribe to")
    secret: Optional[str] = Field(None, description="Optional secret for signature verification")
    active: Optional[bool] = Field(None, description="Whether webhook is active")


class WebhookResponse(BaseModel):
    """Webhook response model"""
    webhook_id: str
    url: str
    events: List[str]
    active: bool
    created_at: float
    updated_at: float
    last_triggered: Optional[float] = None
    failure_count: int = 0


# Available webhook events
AVAILABLE_EVENTS = [
    "scan.complete",
    "scan.failed",
    "scan.paused",
    "scan.resumed",
    "finding.created",
    "finding.updated",
    "report.generated",
    "user.created",
    "user.updated"
]


def _check_destination(url: str) -> None:
    """Early, user-visible refusal (literal addresses); names are re-checked and pinned at every delivery."""
    try:
        check_url(url)
    except OutboundBlocked as exc:
        raise HTTPException(status_code=400, detail=str(exc))


async def _trigger_webhook(webhook: Dict, event: str, payload: Dict, db=None) -> bool:
    """
    Trigger a webhook with event payload.
    
    Args:
        webhook: Webhook configuration
        event: Event type
        payload: Event payload
        
    Returns:
        True if webhook triggered successfully
    """
    try:
        http_client = HTTPClient()
        
        # Prepare webhook payload
        webhook_payload = {
            "event": event,
            "timestamp": time.time(),
            "data": payload
        }
        
        # Serialised once: the signature covers exactly the bytes that are sent.
        body = json.dumps(webhook_payload).encode()
        headers = {"Content-Type": "application/json"}
        if webhook.get("secret"):
            signature = hmac.new(webhook["secret"].encode(), body, hashlib.sha256).hexdigest()
            headers["X-SIORF-Signature"] = f"sha256={signature}"

        # Send webhook. A refused or unreachable destination counts as a failure.
        try:
            response = await http_client.post(webhook["url"], data=body, headers=headers)
        except Exception as e:
            logger.warning(f"Webhook {webhook['webhook_id']} not delivered: {e}")
            response = None

        # Update last_triggered and failure_count
        db = db or shared_database()
        # Redirects are not followed, so a 3xx means the event was not delivered.
        if response is not None and 200 <= response.status_code < 300:
            await db.execute(
                """
                UPDATE webhooks SET
                    last_triggered = ?,
                    failure_count = 0,
                    updated_at = ?
                WHERE webhook_id = ?
                """,
                (time.time(), time.time(), webhook["webhook_id"])
            )
            return True
        else:
            failure_count = webhook.get("failure_count", 0) + 1
            await db.execute(
                """
                UPDATE webhooks SET
                    failure_count = ?,
                    updated_at = ?
                WHERE webhook_id = ?
                """,
                (failure_count, time.time(), webhook["webhook_id"])
            )
            
            # Deactivate after 5 failures
            if failure_count >= 5:
                await db.execute(
                    "UPDATE webhooks SET active = ? WHERE webhook_id = ?",
                    (False, webhook["webhook_id"])
                )
                logger.warning(f"Webhook {webhook['webhook_id']} deactivated after {failure_count} failures")
            
            return False
            
    except Exception as e:
        logger.error(f"Failed to trigger webhook {webhook.get('webhook_id')}: {e}", exc_info=True)
        return False


@router.post("/webhooks", response_model=WebhookResponse, status_code=201)
async def create_webhook(
    webhook_data: WebhookCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Create a new webhook.
    
    Args:
        webhook_data: Webhook creation data
        
    Returns:
        Created webhook
    """
    try:
        # Validate events
        invalid_events = [e for e in webhook_data.events if e not in AVAILABLE_EVENTS]
        if invalid_events:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid events: {invalid_events}. Available: {AVAILABLE_EVENTS}"
            )
        
        # Validate URL
        from urllib.parse import urlparse
        parsed = urlparse(webhook_data.url)
        if not parsed.scheme or not parsed.netloc:
            raise HTTPException(status_code=400, detail="Invalid webhook URL")
        
        if parsed.scheme not in ["http", "https"]:
            raise HTTPException(status_code=400, detail="Webhook URL must use http or https")
        _check_destination(webhook_data.url)

        db = shared_database()
        user_id = current_user.get("user_id")
        webhook_id = f"wh_{int(time.time())}_{user_id}"
        
        await db.execute(
            """
            INSERT INTO webhooks (
                webhook_id, user_id, url, events, secret, active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                webhook_id,
                user_id,
                webhook_data.url,
                json.dumps(webhook_data.events),
                webhook_data.secret,
                webhook_data.active,
                time.time(),
                time.time()
            )
        )
        
        return WebhookResponse(
            webhook_id=webhook_id,
            url=webhook_data.url,
            events=webhook_data.events,
            active=webhook_data.active,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create webhook: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create webhook. Please check logs.")


@router.get("/webhooks", response_model=List[WebhookResponse])
async def list_webhooks(
    current_user: Dict = Depends(get_current_user_dependency),
    active_only: bool = Query(False, description="Only return active webhooks")
):
    """
    List webhooks for current user.
    
    Args:
        active_only: Only return active webhooks
        
    Returns:
        List of webhooks
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        query = "SELECT * FROM webhooks WHERE user_id = ?"
        params = [user_id]
        
        if active_only:
            query += " AND active = ?"
            params.append(True)
        
        query += " ORDER BY created_at DESC"
        
        webhooks = await db.fetchall(query, tuple(params))
        
        result = []
        for wh in webhooks:
            result.append(WebhookResponse(
                webhook_id=wh.get("webhook_id"),
                url=wh.get("url"),
                events=json.loads(wh.get("events", "[]")),
                active=bool(wh.get("active", True)),
                created_at=wh.get("created_at", 0),
                updated_at=wh.get("updated_at", 0),
                last_triggered=wh.get("last_triggered"),
                failure_count=wh.get("failure_count", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list webhooks: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list webhooks. Please check logs.")


@router.get("/webhooks/{webhook_id}", response_model=WebhookResponse)
async def get_webhook(
    webhook_id: str,
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    Get webhook by ID.
    
    Args:
        webhook_id: Webhook ID
        
    Returns:
        Webhook details
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        webhook = await db.fetchone(
            "SELECT * FROM webhooks WHERE webhook_id = ? AND user_id = ?",
            (webhook_id, user_id)
        )
        
        if not webhook:
            raise HTTPException(status_code=404, detail="Webhook not found")
        
        return WebhookResponse(
            webhook_id=webhook.get("webhook_id"),
            url=webhook.get("url"),
            events=json.loads(webhook.get("events", "[]")),
            active=bool(webhook.get("active", True)),
            created_at=webhook.get("created_at", 0),
            updated_at=webhook.get("updated_at", 0),
            last_triggered=webhook.get("last_triggered"),
            failure_count=webhook.get("failure_count", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get webhook: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get webhook. Please check logs.")


@router.put("/webhooks/{webhook_id}", response_model=WebhookResponse)
async def update_webhook(
    webhook_id: str,
    webhook_data: WebhookUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Update webhook.
    
    Args:
        webhook_id: Webhook ID
        webhook_data: Webhook update data
        
    Returns:
        Updated webhook
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Check webhook exists and belongs to user
        existing = await db.fetchone(
            "SELECT * FROM webhooks WHERE webhook_id = ? AND user_id = ?",
            (webhook_id, user_id)
        )
        
        if not existing:
            raise HTTPException(status_code=404, detail="Webhook not found")
        
        # Validate events if provided
        if webhook_data.events:
            invalid_events = [e for e in webhook_data.events if e not in AVAILABLE_EVENTS]
            if invalid_events:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid events: {invalid_events}. Available: {AVAILABLE_EVENTS}"
                )
        
        # Validate URL if provided
        if webhook_data.url:
            from urllib.parse import urlparse
            parsed = urlparse(webhook_data.url)
            if not parsed.scheme or not parsed.netloc:
                raise HTTPException(status_code=400, detail="Invalid webhook URL")
            if parsed.scheme not in ["http", "https"]:
                raise HTTPException(status_code=400, detail="Webhook URL must use http or https")
            _check_destination(webhook_data.url)

        # Build update query
        updates = []
        params = []
        
        if webhook_data.url is not None:
            updates.append("url = ?")
            params.append(webhook_data.url)
        
        if webhook_data.events is not None:
            updates.append("events = ?")
            params.append(json.dumps(webhook_data.events))
        
        if webhook_data.secret is not None:
            updates.append("secret = ?")
            params.append(webhook_data.secret)
        
        if webhook_data.active is not None:
            updates.append("active = ?")
            params.append(webhook_data.active)
        
        if updates:
            updates.append("updated_at = ?")
            params.append(time.time())
            params.append(webhook_id)
            params.append(user_id)
            
            query = f"UPDATE webhooks SET {', '.join(updates)} WHERE webhook_id = ? AND user_id = ?"
            await db.execute(query, tuple(params))
        
        # Return updated webhook
        updated = await db.fetchone(
            "SELECT * FROM webhooks WHERE webhook_id = ? AND user_id = ?",
            (webhook_id, user_id)
        )
        
        return WebhookResponse(
            webhook_id=updated.get("webhook_id"),
            url=updated.get("url"),
            events=json.loads(updated.get("events", "[]")),
            active=bool(updated.get("active", True)),
            created_at=updated.get("created_at", 0),
            updated_at=updated.get("updated_at", 0),
            last_triggered=updated.get("last_triggered"),
            failure_count=updated.get("failure_count", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update webhook: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update webhook. Please check logs.")


@router.delete("/webhooks/{webhook_id}", status_code=200)
async def delete_webhook(
    webhook_id: str,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Delete webhook.
    
    Args:
        webhook_id: Webhook ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        result = await db.execute(
            "DELETE FROM webhooks WHERE webhook_id = ? AND user_id = ?",
            (webhook_id, user_id)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Webhook not found")
        
        return {"message": f"Webhook {webhook_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete webhook: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete webhook. Please check logs.")


@router.post("/webhooks/{webhook_id}/test")
async def test_webhook(
    webhook_id: str,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Send test event to webhook.
    
    Args:
        webhook_id: Webhook ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        webhook = await db.fetchone(
            "SELECT * FROM webhooks WHERE webhook_id = ? AND user_id = ?",
            (webhook_id, user_id)
        )
        
        if not webhook:
            raise HTTPException(status_code=404, detail="Webhook not found")
        
        # Send test event
        test_payload = {
            "test": True,
            "message": "This is a test webhook event from SIORF"
        }
        
        success = await _trigger_webhook(
            {
                "webhook_id": webhook_id,
                "url": webhook.get("url"),
                "secret": webhook.get("secret"),
                "failure_count": webhook.get("failure_count", 0)
            },
            "test.event",
            test_payload
        )
        
        if success:
            return {"message": "Test webhook sent successfully"}
        else:
            raise HTTPException(status_code=500, detail="Failed to send test webhook")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to test webhook: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to test webhook. Please check logs.")


# Function to trigger webhooks for events (called from other services)
async def trigger_webhook_event(event: str, payload: Dict, user_id: Optional[str] = None, db=None):
    """
    Deliver an event to the webhooks allowed to see it.

    A webhook receives the event only if its owner is an active user who is
    either the owner of the resource (``user_id``) or an administrator (who can
    already read every resource). There is no "everyone" delivery.

    Args:
        event: Event type
        payload: Event payload
        user_id: Owner of the resource the event is about, if known
        db: Database to read webhooks from (defaults to the shared one)
    """
    try:
        db = db or shared_database()

        webhooks = await db.fetchall(
            """
            SELECT w.*, u.role AS owner_role, u.active AS owner_active
            FROM webhooks w
            INNER JOIN users u ON u.user_id = w.user_id
            WHERE w.events LIKE ?
            """,
            (f"%{event}%",),
        )

        # Trigger all matching webhooks
        tasks = []
        for webhook in webhooks:
            if not webhook.get("active") or not webhook.get("owner_active"):
                continue
            is_admin = str(webhook.get("owner_role") or "").lower() == "admin"
            if not is_admin and not (user_id and webhook.get("user_id") == user_id):
                continue
            if event in json.loads(webhook.get("events") or "[]"):
                tasks.append(_trigger_webhook(
                    {
                        "webhook_id": webhook.get("webhook_id"),
                        "url": webhook.get("url"),
                        "secret": webhook.get("secret"),
                        "failure_count": webhook.get("failure_count", 0)
                    },
                    event,
                    payload,
                    db=db,
                ))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    except Exception as e:
        logger.error(f"Failed to trigger webhook event {event}: {e}", exc_info=True)


MAX_FINDINGS_PER_EVENT = 100
_pending_deliveries: set = set()


def _public_url(value) -> str:
    """The URL without credentials, query or fragment (they often hold tokens)."""
    text = str(value or "")
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return text.split("?")[0].split("#")[0][:500]
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))[:500]


def finding_summaries(findings: List[Dict]) -> Dict:
    """Payload part for finding.created: identifying fields only, never payloads or evidence."""
    items = [
        {
            "vulnerability": str(f.get("vulnerability") or f.get("vulnerability_type") or f.get("type") or "unknown")[:200],
            "severity": str(f.get("severity") or "unknown")[:20],
            "endpoint": _public_url(f.get("endpoint") or f.get("url")),
            "parameter": str(f.get("parameter") or "")[:200],
        }
        for f in findings if isinstance(f, dict)
    ]
    return {"total": len(items), "findings": items[:MAX_FINDINGS_PER_EVENT], "truncated": len(items) > MAX_FINDINGS_PER_EVENT}


def emit_scan_event(event: str, job, db, extra: Optional[Dict] = None) -> Optional[asyncio.Task]:
    """Schedule delivery of a scan event without delaying or failing the scan."""
    try:
        config = job.config if isinstance(getattr(job, "config", None), dict) else {}
        owner = config.get("_owner_user_id")
        payload = {"scan_id": job.job_id, "target": _public_url(job.target), **(extra or {})}
        task = asyncio.get_running_loop().create_task(
            trigger_webhook_event(event, payload, user_id=str(owner) if owner else None, db=db)
        )
        _pending_deliveries.add(task)  # keep a reference until it finishes
        task.add_done_callback(_pending_deliveries.discard)
        return task
    except Exception as e:  # noqa: BLE001 - notifications never break a scan
        logger.error(f"Could not schedule webhook event {event}: {e}")
        return None
