"""
Recon Service - Business logic for recon scan storage/retrieval, mirroring
CodeAuditService's upsert-on-scan_id pattern (siorf/api/services/code_audit_service.py).
"""

import json
import os
import time
from typing import Any, Dict, List, Optional

from siorf.api.services.record_tenancy import RecordAccess
from siorf.api.services.scan_tenancy import ensure_tenant_column
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class ReconService:
    """Service layer for recon-scan operations.

    ``access`` limits reads to what one user may see; ``None`` is for trusted internal callers.
    """

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._tenant_column_ready = False
        self.logger = Logger.get_logger(__name__)
        self.stale_running_seconds = int(os.getenv("SIORF_RECON_STALE_SECONDS", "1800"))

    async def _ensure_table_exists(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
                elif not hasattr(self.db, "_conn") and not hasattr(self.db, "_pool"):
                    await self.db.connect()
            except Exception:
                pass
        if not self._tenant_column_ready:
            await ensure_tenant_column(self.db, "recon_scans")
            self._tenant_column_ready = True

    async def _normalize_stale_status(
        self, status: str, updated_at: Optional[float]
    ) -> str:
        if status != "running":
            return status
        try:
            updated_ts = float(updated_at or 0)
        except (TypeError, ValueError):
            updated_ts = 0.0
        if not updated_ts:
            return status
        if (time.time() - updated_ts) > self.stale_running_seconds:
            return "failed"
        return status

    def _calculate_statistics(self, results: Dict[str, Any]) -> Dict[str, Any]:
        counts = results.get("counts", {}) or {}
        return {
            "subdomains": counts.get("subdomains", 0),
            "open_ports": counts.get("open_ports", 0),
            "endpoints": counts.get("endpoints", 0),
            "directories": counts.get("directories", 0),
        }

    async def save_scan(
        self,
        scan_id: str,
        target: str,
        results: Dict[str, Any],
        status: str = "completed",
        progress: Optional[Dict[str, Any]] = None,
        created_by: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> None:
        """``created_by`` and ``tenant_workspace_id`` are set on creation and never changed."""
        try:
            await self._ensure_table_exists()
            statistics = self._calculate_statistics(results or {})
            payload = (
                scan_id,
                target,
                status,
                json.dumps(results or {}),
                json.dumps(progress or {}),
                json.dumps(statistics),
                created_by,
                time.time(),
                time.time(),
                tenant_workspace_id,
            )
            await self.db.execute(
                """
                INSERT INTO recon_scans (
                    scan_id, target, status,
                    results, progress, statistics, created_by, created_at, updated_at, tenant_workspace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status=excluded.status,
                    results=excluded.results,
                    progress=excluded.progress,
                    statistics=excluded.statistics,
                    updated_at=excluded.updated_at
                """,
                payload,
            )
        except Exception as e:
            self.logger.error(f"Failed to save recon scan {scan_id}: {e}")
            raise

    async def update_scan_status(
        self, scan_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE recon_scans SET status = ?, progress = ?, updated_at = ? WHERE scan_id = ?",
                    (status, json.dumps(progress), time.time(), scan_id),
                )
            else:
                await self.db.execute(
                    "UPDATE recon_scans SET status = ?, updated_at = ? WHERE scan_id = ?",
                    (status, time.time(), scan_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update recon scan status {scan_id}: {e}")
            raise

    async def get_scan(self, scan_id: str, access: Optional[RecordAccess] = None) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM recon_scans WHERE scan_id = ?", (scan_id,)
            )
            if not row or (access is not None and not access.allows(row["tenant_workspace_id"], row["created_by"])):
                return None
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            return {
                "scan_id": row["scan_id"],
                "target": row["target"],
                "status": status,
                "results": results_dict,
                "progress": progress_dict,
                "created_by": row.get("created_by"),
                "tenant_workspace_id": row["tenant_workspace_id"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get recon scan {scan_id}: {e}")
            return None

    async def get_scan_progress_only(
        self, scan_id: str, access: Optional[RecordAccess] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT scan_id, target, status, progress, statistics, created_at, updated_at, "
                "created_by, tenant_workspace_id FROM recon_scans WHERE scan_id = ?",
                (scan_id,),
            )
            if not row or (access is not None and not access.allows(row["tenant_workspace_id"], row["created_by"])):
                return None
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
            return {
                "scan_id": row["scan_id"],
                "target": row["target"],
                "status": status,
                "progress": progress_dict,
                "statistics": statistics_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get recon scan progress {scan_id}: {e}")
            return None

    async def list_scans(
        self, access: Optional[RecordAccess] = None, limit: int = 100, offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Recent recon scans (newest first) the caller may see. Returns summary
        rows only - no full results blob - so it is cheap enough for a dashboard."""
        try:
            await self._ensure_table_exists()
            # Over-fetch then tenant-filter in Python (mirrors get_scan's model),
            # so the page-size still holds after access filtering.
            rows = await self.db.fetchall(
                "SELECT scan_id, target, status, statistics, created_by, created_at, "
                "updated_at, tenant_workspace_id FROM recon_scans "
                "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (int(limit) * 4, int(offset)),
            )
            out: List[Dict[str, Any]] = []
            for row in rows or []:
                if access is not None and not access.allows(row["tenant_workspace_id"], row.get("created_by")):
                    continue
                status = await self._normalize_stale_status(row["status"], row["updated_at"])
                stats = json.loads(row["statistics"]) if row["statistics"] else {}
                out.append({
                    "scan_id": row["scan_id"],
                    "target": row["target"],
                    "status": status,
                    "statistics": stats,
                    "created_by": row.get("created_by"),
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                })
                if len(out) >= int(limit):
                    break
            return out
        except Exception as e:
            self.logger.error(f"Failed to list recon scans: {e}")
            return []

    async def delete_scan(self, scan_id: str) -> None:
        try:
            await self._ensure_table_exists()
            await self.db.execute("DELETE FROM recon_scans WHERE scan_id = ?", (scan_id,))
        except Exception as e:
            self.logger.error(f"Failed to delete recon scan {scan_id}: {e}")
            raise


_recon_service: Optional[ReconService] = None


async def get_recon_service() -> ReconService:
    """FastAPI DI provider, mirrors get_code_audit_service()."""
    global _recon_service
    from siorf.api.dependencies import get_database

    if _recon_service is None:
        db = await get_database()
        _recon_service = ReconService(db)
    return _recon_service
