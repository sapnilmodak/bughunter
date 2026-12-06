"""
Files Router - File upload and management endpoints
"""

from typing import List, Dict, Optional
from fastapi import APIRouter, HTTPException, UploadFile, File, Query, Depends, Response, Body
from fastapi.responses import StreamingResponse
import io

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.api.services.file_service import FileService, get_file_service
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["files"])
logger = Logger.get_logger(__name__)


async def _require_owner(file_service: FileService, file_id: str, current_user: Dict) -> None:
    """Same rule as download/delete: only the uploader may act on a file."""
    metadata = await file_service.db.get_file_metadata(file_id)
    if not metadata:
        raise HTTPException(status_code=404, detail="File not found")
    if metadata["uploaded_by"] != current_user.get("user_id"):
        raise HTTPException(status_code=403, detail="Not authorized to access this file")


async def _require_read(file_service: FileService, file_id: str, current_user: Dict) -> None:
    """The uploader, or a user the uploader shared the file with. Download and preview only."""
    metadata = await file_service.db.get_file_metadata(file_id)
    if not metadata:
        raise HTTPException(status_code=404, detail="File not found")
    user_id = current_user.get("user_id")
    if user_id and (metadata["uploaded_by"] == user_id or await file_service.has_share(file_id, user_id)):
        return
    raise HTTPException(status_code=403, detail="Not authorized to read this file")


@router.post("/files/upload")
async def upload_file(
    file: UploadFile = File(...),
    current_user: Dict = Depends(require_permission(Permission.FILES_UPLOAD)),
    file_service: FileService = Depends(get_file_service)
) -> Dict:
    """
    Upload a file.
    
    Args:
        file: File to upload
        current_user: Current authenticated user
        
    Returns:
        File metadata
    """
    try:
        user_id = current_user.get("user_id", "system")
        result = await file_service.upload_file(file, uploaded_by=user_id)
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"File upload failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="File upload failed")


@router.get("/files/shared")
async def list_shared_files(
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    List files shared with current user.
    
    Returns:
        List of shared files
    """
    try:
        user_id = current_user.get("user_id")
        shared = await file_service.list_shared_files(user_id=user_id)
        return shared
    except Exception as e:
        logger.error(f"Failed to list shared files: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list shared files")


@router.get("/files/{file_id}")
async def get_file(
    file_id: str,
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    Download a file.
    
    Args:
        file_id: File identifier
        current_user: Current authenticated user
        
    Returns:
        File content
    """
    try:
        await _require_read(file_service, file_id, current_user)
        content, metadata = await file_service.get_file(file_id)
        
        # Return file as streaming response
        return StreamingResponse(
            io.BytesIO(content),
            media_type=metadata.get("content_type", "application/octet-stream"),
            headers={
                "Content-Disposition": f'attachment; filename="{metadata["original_filename"]}"'
            }
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"File retrieval failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="File retrieval failed")


@router.delete("/files/{file_id}")
async def delete_file(
    file_id: str,
    current_user: Dict = Depends(require_permission(Permission.FILES_DELETE)),
    file_service: FileService = Depends(get_file_service)
) -> Dict[str, str]:
    """
    Delete a file.
    
    Args:
        file_id: File identifier
        current_user: Current authenticated user
        
    Returns:
        Success message
    """
    try:
        user_id = current_user.get("user_id")
        return await file_service.delete_file(file_id, user_id=user_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"File deletion failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="File deletion failed")


@router.get("/files")
async def list_files(
    uploaded_by: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
) -> List[Dict]:
    """
    List files with optional filtering.
    
    Args:
        uploaded_by: Optional filter by uploader
        limit: Maximum number of results
        offset: Offset for pagination
        current_user: Current authenticated user
        
    Returns:
        List of file metadata
    """
    try:
        # If user is not admin, only show their own files
        user_id = current_user.get("user_id")
        if current_user.get("role") != "admin" and uploaded_by != user_id:
            uploaded_by = user_id
        
        return await file_service.list_files(
            uploaded_by=uploaded_by,
            limit=limit,
            offset=offset
        )
    except Exception as e:
        logger.error(f"File listing failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="File listing failed")


@router.get("/files/{file_id}/versions")
async def list_file_versions(
    file_id: str,
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    List versions of a file.
    
    Args:
        file_id: File ID
        
    Returns:
        List of file versions
    """
    try:
        await _require_owner(file_service, file_id, current_user)
        versions = await file_service.list_file_versions(file_id)
        return versions
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list file versions: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list file versions")


@router.post("/files/{file_id}/versions/restore")
async def restore_file_version(
    file_id: str,
    version: int = Query(..., description="Version to restore"),
    current_user: Dict = Depends(require_permission(Permission.FILES_UPDATE)),
    file_service: FileService = Depends(get_file_service)
):
    """
    Restore a file to a previous version.
    
    Args:
        file_id: File ID
        version: Version number to restore
        
    Returns:
        Success message
    """
    try:
        await _require_owner(file_service, file_id, current_user)
        result = await file_service.restore_file_version(file_id, version)
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to restore file version: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to restore file version")


@router.post("/files/{file_id}/share")
async def share_file(
    file_id: str,
    shared_with_user_id: Optional[str] = Body(None, description="User ID to share with"),
    permission: str = Body("read", description="Only \"read\" is supported"),
    expires_in_days: Optional[int] = Body(None, description="Expiration in days"),
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    Give one user read access (download and preview) to a file you uploaded.

    Args:
        file_id: File ID
        shared_with_user_id: User ID to share with
        permission: "read"
        expires_in_days: Optional expiration in days
        
    Returns:
        Share information
    """
    try:
        import time
        
        await _require_owner(file_service, file_id, current_user)
        recipient = (shared_with_user_id or "").strip()
        if not recipient:
            raise HTTPException(status_code=400, detail="shared_with_user_id is required; share links are not supported")
        if permission != "read":
            raise HTTPException(status_code=400, detail="Only read shares are supported")
        if recipient == current_user.get("user_id"):
            raise HTTPException(status_code=400, detail="You already own this file")
        if not await file_service.db.get_user(recipient):
            raise HTTPException(status_code=404, detail=f"User {recipient} not found")
        if expires_in_days is not None and not 0 <= expires_in_days <= 3650:
            raise HTTPException(status_code=400, detail="expires_in_days must be between 0 and 3650")
        expires_at = None
        if expires_in_days:
            expires_at = time.time() + (expires_in_days * 24 * 60 * 60)
        
        share_info = await file_service.share_file(
            file_id=file_id,
            shared_with_user_id=recipient,
            permission=permission,
            expires_at=expires_at
        )
        return share_info
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to share file: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to share file")


@router.get("/files/{file_id}/shares")
async def list_file_shares(
    file_id: str,
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    List who a file is shared with (uploader only).
    """
    try:
        await _require_owner(file_service, file_id, current_user)
        return await file_service.list_file_shares(file_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list file shares: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list file shares")


@router.delete("/files/{file_id}/share")
async def unshare_file(
    file_id: str,
    shared_with_user_id: Optional[str] = Query(None, description="Recipient to remove"),
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    Remove shares of a file.

    The uploader revokes one recipient, or everyone when none is named. A
    recipient can only remove the share addressed to them.

    Args:
        file_id: File ID
        shared_with_user_id: Recipient to remove

    Returns:
        Success message and the number of shares removed
    """
    try:
        user_id = current_user.get("user_id")
        if not user_id:
            raise HTTPException(status_code=403, detail="Not authorized to unshare this file")
        metadata = await file_service.db.get_file_metadata(file_id)
        target = shared_with_user_id
        if not metadata or metadata["uploaded_by"] != user_id:
            if target is not None and target != user_id:
                raise HTTPException(status_code=403, detail="Only the uploader can revoke other users' shares")
            target = user_id

        revoked = await file_service.revoke_shares(file_id, target)
        if not revoked:
            raise HTTPException(status_code=404, detail="No matching share")

        return {"message": f"File {file_id} unshared", "revoked": revoked}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unshare file: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to unshare file")


@router.get("/files/{file_id}/preview")
async def get_file_preview(
    file_id: str,
    current_user: Dict = Depends(require_permission(Permission.FILES_READ)),
    file_service: FileService = Depends(get_file_service)
):
    """
    Get file preview (for images, PDFs, text files).
    
    Args:
        file_id: File ID
        
    Returns:
        Preview data
    """
    try:
        await _require_read(file_service, file_id, current_user)
        preview = await file_service.get_file_preview(file_id)
        return preview
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get file preview: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get file preview")
