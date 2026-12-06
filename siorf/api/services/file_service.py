"""
File Service - Business logic for file management.

Handles file upload, retrieval, and deletion with validation.
"""

import os
import hashlib
import time
from typing import Optional, List, Dict, Union, BinaryIO
from fastapi import UploadFile, HTTPException, Depends

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.storage.file_storage import FileStorage
from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database


class FileService:
    """
    Service layer for file management.
    
    Handles file operations with validation, security, and storage.
    """
    
    def __init__(self, db: Union[Database, PostgreSQLDatabase]):
        """
        Initialize file service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.file_storage = FileStorage()
        self.logger = Logger.get_logger(__name__)
        
        # Configuration
        self.max_file_size = int(os.getenv("MAX_FILE_SIZE", "1073741824"))  # 1GB default
        self.allowed_content_types = os.getenv(
            "ALLOWED_FILE_TYPES",
            "text/plain,text/csv,application/json,application/xml,application/pdf,image/png,image/jpeg"
        ).split(",")
    
    def _validate_file_type(self, content_type: Optional[str]) -> bool:
        """
        Validate file content type.
        
        Args:
            content_type: MIME type
            
        Returns:
            True if allowed, False otherwise
        """
        if not content_type:
            return True  # Allow unknown types (can be configured)
        
        return content_type in self.allowed_content_types
    
    def _validate_file_size(self, size: int) -> bool:
        """
        Validate file size.
        
        Args:
            size: File size in bytes
            
        Returns:
            True if within limit, False otherwise
        """
        return size <= self.max_file_size
    
    async def upload_file(
        self,
        file: UploadFile,
        uploaded_by: str,
        allow_any_type: bool = False,
    ) -> Dict[str, any]:
        """
        Upload a file.
        
        Args:
            file: Uploaded file
            uploaded_by: User ID who uploaded the file
            
        Returns:
            File metadata
            
        Raises:
            HTTPException: If validation fails
        """
        # Get file size without reading full content into memory
        file_size = getattr(file, "size", 0)
        if file_size == 0:
            content_length = file.headers.get("content-length")
            if content_length:
                file_size = int(content_length)
        
        # Validate file size (if size is known)
        if file_size > 0 and not self._validate_file_size(file_size):
            raise HTTPException(
                status_code=413,
                detail=f"File size exceeds maximum allowed size of {self.max_file_size} bytes"
            )
        
        # Validate content type
        # allow_any_type: for callers that analyse arbitrary binaries and never serve them inline.
        if not allow_any_type and not self._validate_file_type(file.content_type):
            raise HTTPException(
                status_code=400,
                detail=f"File type {file.content_type} is not allowed"
            )
        
        # Save file to storage using stream implementation
        file_id, stored_path, content_hash = await self.file_storage.save_file(
            file_content=file,
            original_filename=file.filename or "unnamed"
        )
        
        # If size wasn't known beforehand, calculate from stored file on disk
        if file_size == 0:
            file_size = os.path.getsize(stored_path)
            # Re-validate with actual size
            if not self._validate_file_size(file_size):
                # Clean up if invalid
                if os.path.exists(stored_path):
                    os.remove(stored_path)
                raise HTTPException(
                    status_code=413,
                    detail=f"File size exceeds maximum allowed size of {self.max_file_size} bytes"
                )
        
        # Save metadata to database
        async with self.db.transaction():
            await self.db.save_file_metadata(
                file_id=file_id,
                original_filename=file.filename or "unnamed",
                stored_path=str(stored_path),
                content_type=file.content_type,
                size=file_size,
                uploaded_by=uploaded_by
            )
            
            # Create initial version
            await self.db.execute(
                """
                INSERT INTO file_versions (file_id, version, content_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (file_id, 1, content_hash, time.time())
            )
        
        self.logger.info(f"File uploaded stream: {file_id} by {uploaded_by}")
        
        return {
            "file_id": file_id,
            "original_filename": file.filename or "unnamed",
            "content_type": file.content_type,
            "size": file_size,
            "uploaded_by": uploaded_by
        }
    
    async def get_file(self, file_id: str, user_id: Optional[str] = None) -> tuple[bytes, Dict[str, any]]:
        """
        Get file content and metadata.
        
        Args:
            file_id: File identifier
            user_id: Optional user ID for authorization check
            
        Returns:
            Tuple of (file_content, metadata)
            
        Raises:
            HTTPException: If file not found or unauthorized
        """
        # Get metadata
        metadata = await self.db.get_file_metadata(file_id)
        if not metadata:
            raise HTTPException(status_code=404, detail="File not found")
        
        # Check authorization: callers may read only their own uploaded files.
        # Internal service paths that have already enforced access can pass
        # user_id=None deliberately; authenticated API routes must pass the
        # current user id.
        if user_id and metadata["uploaded_by"] != user_id:
            raise HTTPException(status_code=403, detail="Not authorized to read this file")
        
        # Get file content
        content = await self.file_storage.get_file(file_id)
        if not content:
            raise HTTPException(status_code=404, detail="File not found in storage")
        
        return content, metadata
    
    async def delete_file(self, file_id: str, user_id: Optional[str] = None) -> Dict[str, str]:
        """
        Delete a file.
        
        Args:
            file_id: File identifier
            user_id: Optional user ID for authorization check
            
        Returns:
            Success message
            
        Raises:
            HTTPException: If file not found or unauthorized
        """
        # Get metadata
        metadata = await self.db.get_file_metadata(file_id)
        if not metadata:
            raise HTTPException(status_code=404, detail="File not found")
        
        # Check authorization
        if user_id and metadata["uploaded_by"] != user_id:
            raise HTTPException(status_code=403, detail="Not authorized to delete this file")
        
        # Delete from storage and database (transaction)
        async with self.db.transaction():
            await self.file_storage.delete_file(file_id)
            await self.db.delete_file_metadata(file_id)
            await self.db.execute("DELETE FROM file_shares WHERE file_id = ?", (file_id,))
        
        self.logger.info(f"File deleted: {file_id}")
        return {"message": f"File {file_id} deleted"}
    
    async def list_files(
        self,
        uploaded_by: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, any]]:
        """
        List files with optional filtering.
        
        Args:
            uploaded_by: Optional filter by uploader
            limit: Maximum number of results
            offset: Offset for pagination
            
        Returns:
            List of file metadata
        """
        return await self.db.list_files(
            uploaded_by=uploaded_by,
            limit=limit,
            offset=offset
        )
    
    async def create_file_version(self, file_id: str, content: bytes) -> Dict[str, any]:
        """
        Create a new version of a file.
        
        Args:
            file_id: File ID
            content: New file content
            
        Returns:
            Version information
        """
        import hashlib
        import time
        
        # Calculate content hash
        content_hash = hashlib.sha256(content).hexdigest()
        
        # Get current version count
        versions = await self.db.fetchall(
            "SELECT version FROM file_versions WHERE file_id = ? ORDER BY version DESC LIMIT 1",
            (file_id,)
        )
        
        next_version = 1
        if versions:
            next_version = versions[0].get("version", 0) + 1
        
        # Save version
        await self.db.execute(
            """
            INSERT INTO file_versions (file_id, version, content_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (file_id, next_version, content_hash, time.time())
        )
        
        return {
            "file_id": file_id,
            "version": next_version,
            "content_hash": content_hash,
            "created_at": time.time()
        }
    
    async def list_file_versions(self, file_id: str) -> List[Dict[str, any]]:
        """
        List versions of a file.
        
        Args:
            file_id: File ID
            
        Returns:
            List of versions
        """
        versions = await self.db.fetchall(
            "SELECT * FROM file_versions WHERE file_id = ? ORDER BY version DESC",
            (file_id,)
        )
        
        result = []
        for version in versions:
            result.append({
                "file_id": version.get("file_id"),
                "version": version.get("version"),
                "content_hash": version.get("content_hash"),
                "created_at": version.get("created_at", 0)
            })
        
        return result
    
    async def restore_file_version(self, file_id: str, version: int) -> Dict[str, str]:
        """
        Restore a file to a previous version.
        
        Args:
            file_id: File ID
            version: Version to restore
            
        Returns:
            Success message
        """
        # Get version info
        version_info = await self.db.fetchone(
            "SELECT * FROM file_versions WHERE file_id = ? AND version = ?",
            (file_id, version)
        )
        
        if not version_info:
            raise HTTPException(status_code=404, detail="Version not found")
        
        # Only content hashes are recorded per version, not the content itself, so
        # there is nothing to restore from. Say so instead of reporting success.
        raise HTTPException(
            status_code=501,
            detail="Restoring file content is not implemented; the file is unchanged",
        )
    
    async def share_file(
        self,
        file_id: str,
        shared_with_user_id: Optional[str] = None,
        share_token: Optional[str] = None,
        permission: str = "read",
        expires_at: Optional[float] = None
    ) -> Dict[str, any]:
        """
        Give one user read access to a file, replacing any earlier share to them.

        Args:
            file_id: File ID
            shared_with_user_id: User ID to share with
            share_token: Unused; no route accepts tokens
            permission: Permission level (only "read" grants anything)
            expires_at: Optional expiration timestamp

        Returns:
            Share information
        """
        await self.revoke_shares(file_id, shared_with_user_id)
        await self.db.execute(
            """
            INSERT INTO file_shares (
                file_id, shared_with_user_id, share_token, permission, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (file_id, shared_with_user_id, None, permission, expires_at, time.time())
        )

        return {
            "file_id": file_id,
            "shared_with_user_id": shared_with_user_id,
            "permission": permission,
            "expires_at": expires_at
        }

    async def has_share(self, file_id: str, user_id: str) -> bool:
        """Whether an unexpired share addresses this file to this user."""
        rows = await self.db.fetchall(
            "SELECT expires_at FROM file_shares WHERE file_id = ? AND shared_with_user_id = ?",
            (file_id, user_id)
        )
        now = time.time()
        return any(r.get("expires_at") is None or r["expires_at"] > now for r in rows)

    async def revoke_shares(self, file_id: str, shared_with_user_id: Optional[str] = None) -> int:
        """Remove the shares of a file (one recipient, or all). Returns how many were removed."""
        query = "DELETE FROM file_shares WHERE file_id = ?"
        params = [file_id]
        if shared_with_user_id is not None:
            query += " AND shared_with_user_id = ?"
            params.append(shared_with_user_id)
        result = await self.db.execute(query, tuple(params))
        return result.rowcount

    async def list_file_shares(self, file_id: str) -> List[Dict[str, any]]:
        """Every share of one file, for its owner."""
        rows = await self.db.fetchall(
            "SELECT * FROM file_shares WHERE file_id = ? ORDER BY created_at DESC",
            (file_id,)
        )
        return [
            {
                "file_id": r.get("file_id"),
                "shared_with_user_id": r.get("shared_with_user_id"),
                "permission": r.get("permission"),
                "expires_at": r.get("expires_at"),
                "created_at": r.get("created_at", 0),
            }
            for r in rows
        ]
    
    async def list_shared_files(self, user_id: Optional[str] = None) -> List[Dict[str, any]]:
        """
        List shared files.
        
        Args:
            user_id: Optional user ID filter
            
        Returns:
            List of shared files
        """
        # Inner join: a share of a deleted file grants nothing and is not listed.
        query = (
            "SELECT s.*, f.original_filename FROM file_shares s "
            "INNER JOIN files f ON f.file_id = s.file_id WHERE 1=1"
        )
        params = []

        if user_id:
            query += " AND s.shared_with_user_id = ?"
            params.append(user_id)

        query += " AND (s.expires_at IS NULL OR s.expires_at > ?)"
        params.append(time.time())
        
        shares = await self.db.fetchall(query, tuple(params))
        
        result = []
        for share in shares:
            result.append({
                "file_id": share.get("file_id"),
                "original_filename": share.get("original_filename"),
                "shared_with_user_id": share.get("shared_with_user_id"),
                "permission": share.get("permission"),
                "expires_at": share.get("expires_at"),
                "created_at": share.get("created_at", 0)
            })
        
        return result
    
    async def get_file_preview(self, file_id: str) -> Dict[str, any]:
        """
        Get file preview (for images, PDFs, text files).
        
        Args:
            file_id: File ID
            
        Returns:
            Preview information
        """
        # Get file metadata
        metadata = await self.db.get_file_metadata(file_id)
        if not metadata:
            raise HTTPException(status_code=404, detail="File not found")
        
        content_type = metadata.get("content_type", "")
        content, _ = await self.get_file(file_id)
        
        preview_data = {
            "file_id": file_id,
            "content_type": content_type,
            "preview_type": None,
            "preview_data": None
        }
        
        # Image preview
        if content_type.startswith("image/"):
            try:
                from PIL import Image
                from io import BytesIO
                import base64
                
                img = Image.open(BytesIO(content))
                img.thumbnail((200, 200))
                
                buffer = BytesIO()
                img.save(buffer, format="PNG")
                preview_data["preview_type"] = "image"
                preview_data["preview_data"] = base64.b64encode(buffer.getvalue()).decode()
            except ImportError:
                preview_data["preview_type"] = "unsupported"
            except Exception as e:
                self.logger.warning(f"Failed to generate image preview: {e}")
        
        # PDF preview (first page)
        elif content_type == "application/pdf":
            preview_data["preview_type"] = "pdf"
            preview_data["preview_data"] = "PDF preview requires PDF.js or similar library"
        
        # Text file preview (first N lines)
        elif content_type.startswith("text/"):
            try:
                text_content = content.decode('utf-8', errors='ignore')
                lines = text_content.split('\n')[:50]  # First 50 lines
                preview_data["preview_type"] = "text"
                preview_data["preview_data"] = '\n'.join(lines)
            except:
                preview_data["preview_type"] = "unsupported"
        
        return preview_data


def get_file_service(
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> FileService:
    """
    FastAPI dependency to get file service instance.
    
    Args:
        db: Database instance (injected)
        
    Returns:
        FileService instance
    """
    return FileService(db)

