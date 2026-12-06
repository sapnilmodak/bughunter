"""
Mobile Service - Business logic for Android APK / iOS IPA static scans.

Handles storage and retrieval of mobile_scans results, mirroring
CSPMService's upsert-on-scan_id pattern with a platform column
(siorf/api/services/cspm_service.py) since this feature has two platforms.
"""

import json
import os
import time
from typing import Any, Dict, Optional

from siorf.api.services.saas_intake_service import ensure_column
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class MobileService:
    """Service layer for Mobile (APK/IPA static scan) operations."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self._tenant_column_ready = False
        self.stale_running_seconds = int(os.getenv("SIORF_MOBILE_STALE_SECONDS", "600"))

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
            await ensure_column(self.db, "mobile_scans", "tenant_workspace_id")
            await self.db.execute(
                "CREATE INDEX IF NOT EXISTS ix_mobile_scans_tenant ON mobile_scans(tenant_workspace_id)"
            )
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
        findings = results.get("findings")
        return {
            "platform": results.get("platform"),
            "package_identifier": results.get("package_identifier"),
            # None (not 0) until there is a result: a running or failed scan has
            # not found "nothing".
            "finding_count": len(findings) if findings is not None else None,
            "scan_status": results.get("scan_status"),
            "duration_ms": results.get("duration_ms"),
            "version": results.get("version"),
            "counts_by_category": results.get("counts_by_category", {}),
            "counts_by_severity": results.get("counts_by_severity", {}),
            "risk_score": results.get("risk_score"),
            "risk_band": results.get("risk_band"),
        }

    async def save_scan(
        self,
        scan_id: str,
        platform: str,
        file_path: str,
        file_hash: str,
        results: Dict[str, Any],
        status: str = "completed",
        progress: Optional[Dict[str, Any]] = None,
        owner_id: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> None:
        """Owner and tenant are set on insert only; a later upsert never changes them."""
        try:
            await self._ensure_table_exists()
            statistics = self._calculate_statistics(results or {})
            payload = (
                scan_id,
                platform,
                file_path,
                file_hash,
                status,
                json.dumps(results or {}),
                json.dumps(progress or {}),
                json.dumps(statistics),
                time.time(),
                time.time(),
                owner_id,
                tenant_workspace_id,
            )
            await self.db.execute(
                """
                INSERT INTO mobile_scans (
                    scan_id, platform, file_path, file_hash, status,
                    results, progress, statistics, created_at, updated_at, owner_id, tenant_workspace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    platform=excluded.platform,
                    status=excluded.status,
                    results=excluded.results,
                    progress=excluded.progress,
                    statistics=excluded.statistics,
                    updated_at=excluded.updated_at
                """,
                payload,
            )
        except Exception as e:
            self.logger.error(f"Failed to save Mobile scan {scan_id}: {e}")
            raise

    async def complete_scan(
        self, scan_id: str, results: Dict[str, Any], progress: Dict[str, Any]
    ) -> None:
        """Store a finished scan's results. Never inserts: if the row was deleted
        while the scan ran, nothing is written."""
        try:
            await self._ensure_table_exists()
            await self.db.execute(
                "UPDATE mobile_scans SET status = ?, results = ?, progress = ?, statistics = ?, "
                "updated_at = ? WHERE scan_id = ?",
                ("completed", json.dumps(results), json.dumps(progress),
                 json.dumps(self._calculate_statistics(results)), time.time(), scan_id),
            )
        except Exception as e:
            self.logger.error(f"Failed to complete Mobile scan {scan_id}: {e}")
            raise

    async def update_scan_status(
        self, scan_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE mobile_scans SET status = ?, progress = ?, updated_at = ? WHERE scan_id = ?",
                    (status, json.dumps(progress), time.time(), scan_id),
                )
            else:
                await self.db.execute(
                    "UPDATE mobile_scans SET status = ?, updated_at = ? WHERE scan_id = ?",
                    (status, time.time(), scan_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update Mobile scan status {scan_id}: {e}")
            raise

    async def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM mobile_scans WHERE scan_id = ?", (scan_id,)
            )
            if not row:
                return None
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            return {
                "scan_id": row["scan_id"],
                "platform": row["platform"],
                "file_path": row["file_path"],
                "file_hash": row["file_hash"],
                "status": status,
                "owner_id": dict(row).get("owner_id"),
                "tenant_workspace_id": dict(row).get("tenant_workspace_id"),
                "results": results_dict,
                "progress": progress_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get Mobile scan {scan_id}: {e}")
            return None

    async def get_scan_progress_only(self, scan_id: str) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT scan_id, platform, status, progress, statistics, created_at, updated_at, owner_id, "
                "tenant_workspace_id FROM mobile_scans WHERE scan_id = ?",
                (scan_id,),
            )
            if not row:
                return None
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
            return {
                "scan_id": row["scan_id"],
                "platform": row["platform"],
                "status": status,
                "owner_id": dict(row).get("owner_id"),
                "tenant_workspace_id": dict(row).get("tenant_workspace_id"),
                "progress": progress_dict,
                "statistics": statistics_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get Mobile scan progress {scan_id}: {e}")
            return None

    async def list_scans(
        self,
        platform: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        owner_id: Optional[str] = None,
        scope: Any = None,
        member_user_id: Optional[str] = None,
    ) -> list:
        """
        Lightweight scan listing - excludes the `results` column so a large
        findings JSON blob is never loaded just to render a list view.

        ``scope`` (TenantScope) limits the list to one tenant workspace.
        ``member_user_id`` limits it to scans in any workspace that user belongs to.
        The filters combine with ``owner_id``; each can only narrow the result.
        """
        try:
            await self._ensure_table_exists()
            query = (
                "SELECT scan_id, platform, file_path, file_hash, status, statistics, "
                "created_at, updated_at FROM mobile_scans"
            )
            clauses = []
            params: list = []
            if status:
                clauses.append("status = ?")
                params.append(status)
            if platform:
                clauses.append("platform = ?")
                params.append(platform)
            if owner_id is not None:
                # Rows with no recorded owner match nobody: callers that pass no
                # owner_id (administrators) are the only ones who see them.
                clauses.append("owner_id = ?")
                params.append(owner_id)
            if scope is not None:
                tenant_clause, tenant_params = scope.sql()
                clauses.append(tenant_clause)
                params.extend(tenant_params)
            if member_user_id is not None:
                clauses.append(
                    "tenant_workspace_id IN (SELECT workspace_id FROM workspace_members WHERE user_id = ?)"
                )
                params.append(member_user_id)
            if clauses:
                query += " WHERE " + " AND ".join(clauses)
            query += " ORDER BY updated_at DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            rows = await self.db.fetchall(query, tuple(params))
            out = []
            for row in rows:
                normalized_status = await self._normalize_stale_status(
                    row["status"], row["updated_at"]
                )
                statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
                out.append({
                    "scan_id": row["scan_id"],
                    "platform": row["platform"],
                    "file_path": row["file_path"],
                    "file_hash": row["file_hash"],
                    "status": normalized_status,
                    "statistics": statistics_dict,
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                })
            return out
        except Exception as e:
            self.logger.error(f"Failed to list Mobile scans: {e}")
            return []

    async def delete_scan(self, scan_id: str) -> None:
        try:
            await self._ensure_table_exists()
            await self.db.execute("DELETE FROM mobile_scans WHERE scan_id = ?", (scan_id,))
        except Exception as e:
            self.logger.error(f"Failed to delete Mobile scan {scan_id}: {e}")
            raise


_mobile_service: Optional[MobileService] = None


async def get_mobile_service() -> MobileService:
    """FastAPI DI provider, mirrors get_cspm_service()."""
    global _mobile_service
    from siorf.api.dependencies import get_database

    if _mobile_service is None:
        db = await get_database()
        _mobile_service = MobileService(db)
    return _mobile_service
