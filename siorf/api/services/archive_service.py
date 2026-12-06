"""
Archive Service - Data archiving and restore

Handles archiving scans to cold storage and restoring from archives.
"""

import os
import tarfile
import json
import time
from typing import Optional, List, Dict, Any
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.storage.database_factory import create_database
from siorf.api.services.scan_service import ScanService

# As for live scans: these roles see every owner's scans.
_BYPASS_ROLES = {"admin", "auditor"}


def _may_access(config: Any, user: Optional[Dict[str, Any]]) -> bool:
    """May ``user`` use a scan with this config? ``None`` is a trusted internal caller. A scan with
    no recorded owner (created before ownership tracking) is for administrators only."""
    if user is None:
        return True
    role = str(user.get("role", "")).lower()
    if role == "admin":
        return True
    owner = str((config if isinstance(config, dict) else {}).get("_owner_user_id") or "")
    if not owner:
        return False
    return role in _BYPASS_ROLES or owner == str(user.get("user_id") or "")


class ArchiveService:
    """
    Service for archiving and restoring scans.
    """
    
    def __init__(self, scan_service: Optional[ScanService] = None, archive_dir: Optional[str] = None):
        """
        Initialize archive service.
        
        Args:
            scan_service: Optional scan service instance
            archive_dir: Archive directory path (default: ./archives)
        """
        self.scan_service = scan_service
        self.logger = Logger.get_logger(__name__)
        
        self.archive_dir = archive_dir or os.path.join(os.getcwd(), "archives")
        os.makedirs(self.archive_dir, exist_ok=True)
    
    @staticmethod
    def _read_metadata(archive_path: str) -> Optional[Dict[str, Any]]:
        try:
            with tarfile.open(archive_path, "r:gz") as tar:
                member = tar.extractfile("metadata.json")
                return json.loads(member.read().decode("utf-8")) if member else None
        except (OSError, tarfile.TarError, KeyError, ValueError):
            return None

    async def archive_scan(self, scan_id: str, requesting_user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Archive a scan to cold storage.
        
        Args:
            scan_id: Scan ID to archive
            
        Returns:
            Archive information
        """
        if not self.scan_service:
            raise ValueError("Scan service not available")
        
        try:
            # Get scan
            scan = await self.scan_service.get_scan(scan_id)
            if not scan or not _may_access(scan.config, requesting_user):
                raise ValueError(f"Scan {scan_id} not found")
            
            # Create archive filename
            archive_id = f"archive_{scan_id}_{int(time.time())}"
            archive_path = os.path.join(self.archive_dir, f"{archive_id}.tar.gz")
            
            # Create archive
            with tarfile.open(archive_path, "w:gz") as tar:
                # Add scan metadata
                metadata = {
                    "scan_id": scan.job_id,
                    "target": scan.target,
                    "state": scan.state.value,
                    "created_at": scan.created_at,
                    "updated_at": scan.updated_at,
                    "config": scan.config,
                    "progress": scan.progress,
                    "stats": scan.stats,
                    "findings": scan.findings,
                    "archived_at": time.time()
                }
                
                metadata_str = json.dumps(metadata, indent=2, default=str)
                metadata_bytes = metadata_str.encode('utf-8')
                
                # Add metadata to archive
                import io
                metadata_file = io.BytesIO(metadata_bytes)
                tarinfo = tarfile.TarInfo(name="metadata.json")
                tarinfo.size = len(metadata_bytes)
                tar.addfile(tarinfo, metadata_file)
            
            # Store archive record
            db = create_database()
            await db.execute(
                """
                INSERT INTO archives (archive_id, scan_id, archive_path, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (archive_id, scan_id, archive_path, time.time())
            )
            
            self.logger.info(f"Archived scan {scan_id} to {archive_path}")
            
            return {
                "archive_id": archive_id,
                "scan_id": scan_id,
                "archive_path": archive_path,
                "size": os.path.getsize(archive_path),
                "created_at": time.time()
            }
            
        except Exception as e:
            self.logger.error(f"Failed to archive scan: {e}", exc_info=True)
            raise
    
    async def list_archives(self, requesting_user: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """
        List all archives.
        
        Returns:
            List of archives
        """
        try:
            db = create_database()
            
            archives = await db.fetchall(
                "SELECT * FROM archives ORDER BY created_at DESC"
            )
            
            result = []
            for archive in archives:
                archive_path = archive.get("archive_path")
                size = 0
                if archive_path and os.path.exists(archive_path):
                    size = os.path.getsize(archive_path)
                if requesting_user is not None and str(requesting_user.get("role", "")).lower() != "admin":
                    # The owner is recorded in the archived scan; an unreadable archive has none.
                    metadata = self._read_metadata(archive_path) if size else None
                    if not _may_access((metadata or {}).get("config"), requesting_user):
                        continue
                
                result.append({
                    "archive_id": archive.get("archive_id"),
                    "scan_id": archive.get("scan_id"),
                    "size": size,
                    "created_at": archive.get("created_at", 0)
                })
            
            return result
            
        except Exception as e:
            self.logger.error(f"Failed to list archives: {e}", exc_info=True)
            return []
    
    async def restore_archive(
        self, archive_id: str, requesting_user: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Restore a scan from archive.
        
        Args:
            archive_id: Archive ID
            
        Returns:
            Restored scan information
        """
        try:
            db = create_database()
            
            # Get archive record
            archive = await db.fetchone(
                "SELECT * FROM archives WHERE archive_id = ?",
                (archive_id,)
            )
            
            if not archive:
                raise ValueError(f"Archive {archive_id} not found")
            
            archive_path = archive.get("archive_path")
            if requesting_user is not None and str(requesting_user.get("role", "")).lower() != "admin":
                metadata = self._read_metadata(archive_path) if archive_path else None
                if not _may_access((metadata or {}).get("config"), requesting_user):
                    # The same answer as for an unknown id.
                    raise ValueError(f"Archive {archive_id} not found")
            if not os.path.exists(archive_path):
                raise ValueError(f"Archive file not found: {archive_path}")
            
            # Extract archive
            with tarfile.open(archive_path, "r:gz") as tar:
                metadata_file = tar.extractfile("metadata.json")
                if not metadata_file:
                    raise ValueError("Failed to extract archive")
                metadata = json.loads(metadata_file.read().decode('utf-8'))

            scan_id = metadata.get("scan_id")
            storage = getattr(self.scan_service.orchestrator, "storage", None) if self.scan_service else None
            if storage is None or not hasattr(storage, "upsert_job"):
                raise ValueError("Scan store not available for restore")

            if await storage.get_job(scan_id):
                raise ValueError(f"Scan {scan_id} already exists; cannot restore over a live record")

            config = metadata.get("config") if isinstance(metadata.get("config"), dict) else {}
            await storage.upsert_job({
                "job_id": scan_id,
                "target": metadata.get("target", ""),
                "state": metadata.get("state", ""),
                "config": config,
                "progress": metadata.get("progress", {}),
                "stats": metadata.get("stats", {}),
                "findings": metadata.get("findings", []),
                "report": None,
                "created_at": metadata.get("created_at", time.time()),
                "updated_at": time.time(),
                "workspace_id": config.get("_workspace_id"),
            })

            return {
                "archive_id": archive_id,
                "scan_id": scan_id,
                "restored": True,
                "metadata": metadata,
            }
            
        except Exception as e:
            self.logger.error(f"Failed to restore archive: {e}", exc_info=True)
            raise


def get_archive_service() -> ArchiveService:
    """
    FastAPI dependency to get archive service instance.
    
    Returns:
        ArchiveService instance
    """
    # Get global scan_service from archive router
    from siorf.api.routers.archive import scan_service
    return ArchiveService(scan_service)

