"""
Container Scan Service - Business logic for Dockerfile lint / image CVE /
K8s manifest misconfig scans.

Handles storage and retrieval of container_scans results, mirroring
SCAService's upsert-on-scan_id pattern (siorf/api/services/sca_service.py),
with an added scan_mode column since this feature has three scan modes.
"""

import json
import os
import time
from typing import Any, Dict, Optional

from siorf.api.auth.rbac import TenantScope
from siorf.api.services.scan_tenancy import ensure_tenant_column, tenant_filter
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class ContainerService:
    """Service layer for container/IaC scan operations."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self._tenant_column_ready = False
        self.stale_running_seconds = int(os.getenv("SIORF_CONTAINER_STALE_SECONDS", "900"))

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
            await ensure_tenant_column(self.db, "container_scans")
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
        ai_review = results.get("ai_review") if isinstance(results.get("ai_review"), dict) else {}
        return {
            "scan_mode": results.get("scan_mode"),
            "finding_count": (
                len(results.get("dockerfile_findings", []) or [])
                + len(results.get("image_findings", []) or [])
                + len(results.get("k8s_findings", []) or [])
            ),
            "counts_by_severity": results.get("counts_by_severity", {}),
            "packages_scanned": results.get("packages_scanned"),
            "packages_vulnerable": results.get("packages_vulnerable"),
            "documents_parsed": results.get("documents_parsed"),
            "risk_score": results.get("risk_score"),
            "risk_band": results.get("risk_band"),
            "ai_review_available": bool(ai_review.get("available")),
            "ai_review_provider": ai_review.get("provider"),
        }

    async def save_scan(
        self,
        scan_id: str,
        scan_mode: str,
        file_path: str,
        file_hash: str,
        results: Dict[str, Any],
        status: str = "completed",
        progress: Optional[Dict[str, Any]] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> None:
        """The tenant is set on insert only; a later upsert never changes it."""
        try:
            await self._ensure_table_exists()
            statistics = self._calculate_statistics(results or {})
            payload = (
                scan_id,
                scan_mode,
                file_path,
                file_hash,
                status,
                json.dumps(results or {}),
                json.dumps(progress or {}),
                json.dumps(statistics),
                time.time(),
                time.time(),
                tenant_workspace_id,
            )
            await self.db.execute(
                """
                INSERT INTO container_scans (
                    scan_id, scan_mode, file_path, file_hash, status,
                    results, progress, statistics, created_at, updated_at, tenant_workspace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    scan_mode=excluded.scan_mode,
                    status=excluded.status,
                    results=excluded.results,
                    progress=excluded.progress,
                    statistics=excluded.statistics,
                    updated_at=excluded.updated_at
                """,
                payload,
            )
        except Exception as e:
            self.logger.error(f"Failed to save container scan {scan_id}: {e}")
            raise

    async def update_scan_status(
        self, scan_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE container_scans SET status = ?, progress = ?, updated_at = ? WHERE scan_id = ?",
                    (status, json.dumps(progress), time.time(), scan_id),
                )
            else:
                await self.db.execute(
                    "UPDATE container_scans SET status = ?, updated_at = ? WHERE scan_id = ?",
                    (status, time.time(), scan_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update container scan status {scan_id}: {e}")
            raise

    async def get_scan(
        self, scan_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM container_scans WHERE scan_id = ?", (scan_id,)
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            return {
                "scan_id": row["scan_id"],
                "scan_mode": row["scan_mode"],
                "file_path": row["file_path"],
                "file_hash": row["file_hash"],
                "status": status,
                "tenant_workspace_id": row["tenant_workspace_id"],
                "results": results_dict,
                "progress": progress_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get container scan {scan_id}: {e}")
            return None

    async def get_scan_progress_only(
        self, scan_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT scan_id, scan_mode, status, progress, statistics, created_at, updated_at, tenant_workspace_id "
                "FROM container_scans WHERE scan_id = ?",
                (scan_id,),
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
            return {
                "scan_id": row["scan_id"],
                "scan_mode": row["scan_mode"],
                "status": status,
                "progress": progress_dict,
                "statistics": statistics_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get container scan progress {scan_id}: {e}")
            return None

    async def list_scans(
        self,
        scan_mode: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        scope: Optional[TenantScope] = None,
        member_user_id: Optional[str] = None,
    ) -> list:
        """
        Lightweight scan listing - excludes the `results` column so a large
        findings JSON blob is never loaded just to render a list view.
        """
        try:
            await self._ensure_table_exists()
            query = (
                "SELECT scan_id, scan_mode, file_path, file_hash, status, statistics, "
                "created_at, updated_at FROM container_scans"
            )
            clauses, params = tenant_filter(scope, member_user_id)
            if status:
                clauses.append("status = ?")
                params.append(status)
            if scan_mode:
                clauses.append("scan_mode = ?")
                params.append(scan_mode)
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
                    "scan_mode": row["scan_mode"],
                    "file_path": row["file_path"],
                    "file_hash": row["file_hash"],
                    "status": normalized_status,
                    "statistics": statistics_dict,
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                })
            return out
        except Exception as e:
            self.logger.error(f"Failed to list container scans: {e}")
            return []

    async def delete_scan(self, scan_id: str, scope: Optional[TenantScope] = None) -> None:
        try:
            await self._ensure_table_exists()
            clauses, params = tenant_filter(scope)
            await self.db.execute(
                "DELETE FROM container_scans WHERE " + " AND ".join(["scan_id = ?", *clauses]),
                (scan_id, *params),
            )
        except Exception as e:
            self.logger.error(f"Failed to delete container scan {scan_id}: {e}")
            raise


_container_service: Optional[ContainerService] = None


async def get_container_service() -> ContainerService:
    """FastAPI DI provider, mirrors get_sca_service()."""
    global _container_service
    from siorf.api.dependencies import get_database

    if _container_service is None:
        db = await get_database()
        _container_service = ContainerService(db)
    return _container_service
