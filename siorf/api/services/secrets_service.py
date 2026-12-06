"""
Secrets Scan Service - Business logic for working-tree + git-history
secrets scans.

Handles storage and retrieval of secrets_scans results, mirroring
SASTService's upsert-on-scan_id pattern (siorf/api/services/sast_service.py).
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


class SecretsService:
    """Service layer for secrets scan operations."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self._tenant_column_ready = False
        self.stale_running_seconds = int(os.getenv("SIORF_SECRETS_STALE_SECONDS", "900"))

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
            await ensure_tenant_column(self.db, "secrets_scans")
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
            "files_scanned": results.get("files_scanned", 0),
            "finding_count": len(results.get("findings", []) or []),
            "counts_by_category": results.get("counts_by_category", {}),
            "counts_by_severity": results.get("counts_by_severity", {}),
            "counts_by_source": results.get("counts_by_source", {}),
            "git_history_scanned": results.get("git_history_scanned", False),
            "commits_scanned": results.get("commits_scanned", 0),
            "risk_score": results.get("risk_score"),
            "risk_band": results.get("risk_band"),
            "ai_review_available": bool(ai_review.get("available")),
            "ai_review_provider": ai_review.get("provider"),
        }

    async def save_scan(
        self,
        scan_id: str,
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
                INSERT INTO secrets_scans (
                    scan_id, file_path, file_hash, status,
                    results, progress, statistics, created_at, updated_at, tenant_workspace_id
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
            self.logger.error(f"Failed to save secrets scan {scan_id}: {e}")
            raise

    async def update_scan_status(
        self, scan_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE secrets_scans SET status = ?, progress = ?, updated_at = ? WHERE scan_id = ?",
                    (status, json.dumps(progress), time.time(), scan_id),
                )
            else:
                await self.db.execute(
                    "UPDATE secrets_scans SET status = ?, updated_at = ? WHERE scan_id = ?",
                    (status, time.time(), scan_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update secrets scan status {scan_id}: {e}")
            raise

    async def get_scan(
        self, scan_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM secrets_scans WHERE scan_id = ?", (scan_id,)
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            return {
                "scan_id": row["scan_id"],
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
            self.logger.error(f"Failed to get secrets scan {scan_id}: {e}")
            return None

    async def get_scan_progress_only(
        self, scan_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT scan_id, status, progress, statistics, created_at, updated_at, tenant_workspace_id "
                "FROM secrets_scans WHERE scan_id = ?",
                (scan_id,),
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
            return {
                "scan_id": row["scan_id"],
                "status": status,
                "progress": progress_dict,
                "statistics": statistics_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get secrets scan progress {scan_id}: {e}")
            return None

    async def list_scans(
        self,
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
                "SELECT scan_id, file_path, file_hash, status, statistics, "
                "created_at, updated_at FROM secrets_scans"
            )
            clauses, params = tenant_filter(scope, member_user_id)
            if status:
                clauses.append("status = ?")
                params.append(status)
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
                    "file_path": row["file_path"],
                    "file_hash": row["file_hash"],
                    "status": normalized_status,
                    "statistics": statistics_dict,
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                })
            return out
        except Exception as e:
            self.logger.error(f"Failed to list secrets scans: {e}")
            return []

    async def delete_scan(self, scan_id: str, scope: Optional[TenantScope] = None) -> None:
        try:
            await self._ensure_table_exists()
            clauses, params = tenant_filter(scope)
            await self.db.execute(
                "DELETE FROM secrets_scans WHERE " + " AND ".join(["scan_id = ?", *clauses]),
                (scan_id, *params),
            )
        except Exception as e:
            self.logger.error(f"Failed to delete secrets scan {scan_id}: {e}")
            raise


_secrets_service: Optional[SecretsService] = None


async def get_secrets_service() -> SecretsService:
    """FastAPI DI provider, mirrors get_sast_service()."""
    global _secrets_service
    from siorf.api.dependencies import get_database

    if _secrets_service is None:
        db = await get_database()
        _secrets_service = SecretsService(db)
    return _secrets_service
