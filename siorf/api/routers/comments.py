"""
Comments Router - Comments on findings

Supports threaded comments, mentions, and notifications.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import re
import time
import json
import uuid

from siorf.api.models import ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.api.services.notification_service import NotificationService, get_notification_service
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission, Role
from siorf.api.routers.activity import log_activity
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["comments"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


def _is_admin(current_user: Dict) -> bool:
    if str(current_user.get("role", "")).lower() == Role.ADMIN.value:
        return True
    return Permission.SYSTEM_ADMIN.value in (current_user.get("permissions") or [])


async def _require_finding_access(finding_id: str, current_user: Dict) -> None:
    """404 unless ``finding_id`` (scan_id_index) is a finding the caller may open."""
    service = scan_service
    if service is None:
        from siorf.api.server import get_scan_service
        service = get_scan_service()
    if service is None:
        raise HTTPException(status_code=503, detail="Scan service is not available")
    scan_id, _, index = finding_id.rpartition("_")
    if not scan_id or not index.isdigit() or not await service.get_finding(
        scan_id, int(index), requesting_user=current_user
    ):
        raise HTTPException(status_code=404, detail="Finding not found")


class CommentCreate(BaseModel):
    """Comment creation model"""
    content: str = Field(..., description="Comment content (markdown supported)")
    parent_comment_id: Optional[str] = Field(None, description="Parent comment ID for threading")


class CommentUpdate(BaseModel):
    """Comment update model"""
    content: str = Field(..., description="Updated comment content")


class CommentResponse(BaseModel):
    """Comment response model"""
    comment_id: str
    finding_id: str
    user_id: str
    username: Optional[str]
    content: str
    parent_comment_id: Optional[str]
    mentions: List[str]
    created_at: float
    updated_at: float
    replies: Optional[List["CommentResponse"]] = None


def extract_mentions(content: str) -> List[str]:
    """
    Extract @username mentions from content.
    
    Args:
        content: Comment content
        
    Returns:
        List of mentioned usernames
    """
    mentions = re.findall(r'@(\w+)', content)
    return list(set(mentions))  # Remove duplicates


@router.get("/findings/{finding_id}/comments", response_model=List[CommentResponse])
async def list_comments(
    finding_id: str,
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    List comments for a finding.
    
    Args:
        finding_id: Finding ID
        limit: Maximum number of results
        offset: Offset for pagination
        
    Returns:
        List of comments (threaded)
    """
    try:
        await _require_finding_access(finding_id, current_user)
        db = shared_database()

        # Get comments
        comments = await db.fetchall(
            """
            SELECT c.*, u.username
            FROM comments c
            LEFT JOIN users u ON c.user_id = u.user_id
            WHERE c.finding_id = ?
            ORDER BY c.created_at ASC
            LIMIT ? OFFSET ?
            """,
            (finding_id, limit, offset)
        )
        
        # Build threaded structure (two passes so parents exist before linking replies)
        comment_map: Dict[str, CommentResponse] = {}
        for comment in comments:
            comment_id = comment.get("comment_id")
            parent_id = comment.get("parent_comment_id")
            raw_mentions = comment.get("mentions") or "[]"
            try:
                mentions = json.loads(raw_mentions) if isinstance(raw_mentions, str) else list(raw_mentions or [])
            except (json.JSONDecodeError, TypeError):
                mentions = []
            comment_map[str(comment_id)] = CommentResponse(
                comment_id=str(comment_id),
                finding_id=finding_id,
                user_id=comment.get("user_id"),
                username=comment.get("username"),
                content=comment.get("content"),
                parent_comment_id=parent_id,
                mentions=mentions,
                created_at=comment.get("created_at", 0),
                updated_at=comment.get("updated_at", 0),
                replies=[],
            )

        root_comments: List[CommentResponse] = []
        for comment in comments:
            cid = str(comment.get("comment_id"))
            parent_id = comment.get("parent_comment_id")
            obj = comment_map[cid]
            if parent_id and str(parent_id) in comment_map:
                comment_map[str(parent_id)].replies.append(obj)
            else:
                root_comments.append(obj)

        return root_comments

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list comments: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list comments. Please check logs.")


@router.post("/findings/{finding_id}/comments", response_model=CommentResponse, status_code=201)
async def create_comment(
    finding_id: str,
    comment_data: CommentCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Create a comment on a finding.
    
    Args:
        finding_id: Finding ID
        comment_data: Comment data
        
    Returns:
        Created comment
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        await _require_finding_access(finding_id, current_user)

        # Extract mentions
        mentions = extract_mentions(comment_data.content)
        
        # Create comment
        comment_id = f"comment_{uuid.uuid4().hex}"
        
        await db.execute(
            """
            INSERT INTO comments (
                comment_id, finding_id, user_id, content, parent_comment_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                comment_id,
                finding_id,
                user_id,
                comment_data.content,
                comment_data.parent_comment_id,
                time.time(),
                time.time()
            )
        )
        
        # Store mentions (for future notification)
        if mentions:
            await db.execute(
                """
                UPDATE comments SET mentions = ? WHERE comment_id = ?
                """,
                (json.dumps(mentions), comment_id)
            )
        
        # Get user info
        user = await db.get_user(user_id)
        username = user.get("username") if user else None
        
        # Send notifications to mentioned users
        if mentions:
            notification_service = get_notification_service(db)
            for mention in mentions:
                # Get mentioned user
                mentioned_user = await db.fetchone(
                    "SELECT user_id, email FROM users WHERE username = ?",
                    (mention,)
                )
                if mentioned_user:
                    await notification_service.log_notification(
                        user_id=mentioned_user.get("user_id"),
                        type="mention",
                        title=f"@{username} mentioned you in a comment",
                        message=f"Comment on finding {finding_id}: {comment_data.content[:100]}",
                        metadata={"comment_id": comment_id, "finding_id": finding_id}
                    )
        
        # Log activity
        await log_activity(
            user_id=user_id,
            activity_type="comment",
            action="comment_created",
            entity_type="comment",
            entity_id=comment_id,
            metadata={"finding_id": finding_id}
        )
        
        return CommentResponse(
            comment_id=comment_id,
            finding_id=finding_id,
            user_id=user_id,
            username=username,
            content=comment_data.content,
            parent_comment_id=comment_data.parent_comment_id,
            mentions=mentions,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create comment: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create comment. Please check logs.")


@router.put("/comments/{comment_id}", response_model=CommentResponse)
async def update_comment(
    comment_id: str,
    comment_data: CommentUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Update a comment.
    
    Args:
        comment_id: Comment ID
        comment_data: Updated comment data
        
    Returns:
        Updated comment
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Check ownership
        comment = await db.fetchone(
            "SELECT * FROM comments WHERE comment_id = ?",
            (comment_id,)
        )
        
        if not comment:
            raise HTTPException(status_code=404, detail="Comment not found")
        
        if comment.get("user_id") != user_id and not _is_admin(current_user):
            raise HTTPException(status_code=403, detail="Not authorized to update this comment")
        
        # Extract mentions
        mentions = extract_mentions(comment_data.content)
        
        # Update comment
        await db.execute(
            """
            UPDATE comments SET
                content = ?,
                mentions = ?,
                updated_at = ?
            WHERE comment_id = ?
            """,
            (comment_data.content, json.dumps(mentions), time.time(), comment_id)
        )
        
        # Get user info (the author's, who may differ from an editing admin)
        user = await db.get_user(comment.get("user_id"))
        username = user.get("username") if user else None

        # Log activity
        await log_activity(
            user_id=user_id,
            activity_type="comment",
            action="comment_updated",
            entity_type="comment",
            entity_id=comment_id,
            metadata={"finding_id": comment.get("finding_id")}
        )
        
        return CommentResponse(
            comment_id=comment_id,
            finding_id=comment.get("finding_id"),
            user_id=comment.get("user_id"),
            username=username,
            content=comment_data.content,
            parent_comment_id=comment.get("parent_comment_id"),
            mentions=mentions,
            created_at=comment.get("created_at", 0),
            updated_at=time.time()
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update comment: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update comment. Please check logs.")


@router.delete("/comments/{comment_id}", status_code=200)
async def delete_comment(
    comment_id: str,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
):
    """
    Delete a comment.
    
    Args:
        comment_id: Comment ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Check ownership
        comment = await db.fetchone(
            "SELECT * FROM comments WHERE comment_id = ?",
            (comment_id,)
        )
        
        if not comment:
            raise HTTPException(status_code=404, detail="Comment not found")
        
        if comment.get("user_id") != user_id and not _is_admin(current_user):
            raise HTTPException(status_code=403, detail="Not authorized to delete this comment")
        
        # Delete comment
        await db.execute(
            "DELETE FROM comments WHERE comment_id = ?",
            (comment_id,)
        )
        
        # Log activity
        await log_activity(
            user_id=user_id,
            activity_type="comment",
            action="comment_deleted",
            entity_type="comment",
            entity_id=comment_id,
            metadata={"finding_id": comment.get("finding_id")}
        )
        
        return {"message": f"Comment {comment_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete comment: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete comment. Please check logs.")

