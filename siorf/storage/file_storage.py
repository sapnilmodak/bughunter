"""
File Storage - Secure file storage with path traversal protection.

Handles file storage operations with validation and security.
"""

import os
import uuid
import hashlib
from pathlib import Path
from typing import Optional, BinaryIO
import aiofiles
from siorf.utils.logger import Logger


class FileStorage:
    """
    Secure file storage service.
    
    Provides file storage with path traversal protection,
    unique file ID generation, and directory management.
    """
    
    def __init__(self, storage_path: Optional[str] = None):
        """
        Initialize file storage.
        
        Args:
            storage_path: Base storage path (default: ./storage/uploads)
        """
        self.storage_path = Path(storage_path or os.getenv("STORAGE_PATH", "./storage/uploads"))
        self.logger = Logger.get_logger(__name__)
        self._ensure_storage_dir()
    
    def _ensure_storage_dir(self) -> None:
        """Ensure storage directory exists."""
        self.storage_path.mkdir(parents=True, exist_ok=True)
    
    def _validate_path(self, file_path: Path) -> bool:
        """
        Validate file path to prevent path traversal.
        
        Args:
            file_path: Path to validate
            
        Returns:
            True if path is safe, False otherwise
        """
        try:
            # Resolve to absolute path
            absolute_path = file_path.resolve()
            storage_absolute = self.storage_path.resolve()
            
            # Check if resolved path is within storage directory
            return str(absolute_path).startswith(str(storage_absolute))
        except Exception:
            return False
    
    def _generate_file_id(self, original_filename: str) -> str:
        """
        Generate unique file ID.
        
        Args:
            original_filename: Original filename
            
        Returns:
            Unique file ID
        """
        # Generate UUID-based ID with filename hash for uniqueness
        filename_hash = hashlib.md5(original_filename.encode()).hexdigest()[:8]
        file_uuid = str(uuid.uuid4())
        return f"{filename_hash}_{file_uuid}"
    
    def _get_stored_path(self, file_id: str) -> Path:
        """
        Get stored file path for a file ID.
        
        Args:
            file_id: File identifier
            
        Returns:
            Path to stored file
        """
        # Use subdirectory structure based on first 2 chars of file_id
        subdir = file_id[:2]
        subdir_path = self.storage_path / subdir
        subdir_path.mkdir(parents=True, exist_ok=True)
        return subdir_path / file_id
    
    from typing import Union
    from fastapi import UploadFile

    async def save_file(
        self,
        file_content: Union[bytes, UploadFile],
        original_filename: str,
        file_id: Optional[str] = None
    ) -> tuple[str, Path, str]:
        """
        Save file to storage.
        
        Args:
            file_content: File content as bytes or UploadFile stream
            original_filename: Original filename
            file_id: Optional file ID (generated if not provided)
            
        Returns:
            Tuple of (file_id, stored_path, content_hash)
        """
        if file_id is None:
            file_id = self._generate_file_id(original_filename)
        
        stored_path = self._get_stored_path(file_id)
        
        # Validate path
        if not self._validate_path(stored_path):
            raise ValueError(f"Invalid file path: {stored_path}")
        
        sha256 = hashlib.sha256()
        
        # Write file asynchronously
        async with aiofiles.open(stored_path, 'wb') as f:
            if isinstance(file_content, bytes):
                await f.write(file_content)
                sha256.update(file_content)
            else:
                # Stream from UploadFile
                # Ensure we are at the start of the stream
                await file_content.seek(0)
                while chunk := await file_content.read(81920):  # 80KB chunks
                    await f.write(chunk)
                    sha256.update(chunk)
        
        content_hash = sha256.hexdigest()
        self.logger.info(f"File saved: {file_id} -> {stored_path} (Hash: {content_hash})")
        return file_id, stored_path, content_hash

    async def save_file_from_path(
        self,
        source_path: Union[str, Path],
        original_filename: str,
        file_id: Optional[str] = None
    ) -> tuple[str, Path, str]:
        """
        Save a file from an existing filesystem path without loading it all into memory.

        Args:
            source_path: Existing source file path
            original_filename: Original filename
            file_id: Optional file ID (generated if not provided)

        Returns:
            Tuple of (file_id, stored_path, content_hash)
        """
        if file_id is None:
            file_id = self._generate_file_id(original_filename)

        stored_path = self._get_stored_path(file_id)
        if not self._validate_path(stored_path):
            raise ValueError(f"Invalid file path: {stored_path}")

        source = Path(source_path)
        if not source.exists():
            raise FileNotFoundError(f"Source file not found: {source}")

        sha256 = hashlib.sha256()
        async with aiofiles.open(stored_path, 'wb') as dest:
            with open(source, 'rb') as src:
                while True:
                    chunk = src.read(81920)
                    if not chunk:
                        break
                    await dest.write(chunk)
                    sha256.update(chunk)

        content_hash = sha256.hexdigest()
        self.logger.info(f"File saved from path: {file_id} -> {stored_path} (Hash: {content_hash})")
        return file_id, stored_path, content_hash
    
    async def get_file(self, file_id: str) -> Optional[bytes]:
        """
        Get file content by ID.
        
        Args:
            file_id: File identifier
            
        Returns:
            File content as bytes, or None if not found
        """
        stored_path = self._get_stored_path(file_id)
        
        # Validate path
        if not self._validate_path(stored_path):
            raise ValueError(f"Invalid file path: {file_id}")
        
        if not stored_path.exists():
            return None
        
        # Read file asynchronously
        async with aiofiles.open(stored_path, 'rb') as f:
            content = await f.read()
        
        return content
    
    async def delete_file(self, file_id: str) -> bool:
        """
        Delete file by ID.
        
        Args:
            file_id: File identifier
            
        Returns:
            True if deleted, False if not found
        """
        stored_path = self._get_stored_path(file_id)
        
        # Validate path
        if not self._validate_path(stored_path):
            raise ValueError(f"Invalid file path: {file_id}")
        
        if not stored_path.exists():
            return False
        
        stored_path.unlink()
        self.logger.info(f"File deleted: {file_id}")
        return True
    
    def get_file_path(self, file_id: str) -> Optional[Path]:
        """
        Get file path by ID (for direct file serving if needed).
        
        Args:
            file_id: File identifier
            
        Returns:
            Path to file, or None if not found
        """
        stored_path = self._get_stored_path(file_id)
        
        # Validate path
        if not self._validate_path(stored_path):
            return None
        
        if not stored_path.exists():
            return None
        
        return stored_path

