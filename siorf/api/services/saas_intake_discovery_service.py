"""
SaaS Intake Discovery Service - storage/retrieval for auto-discovery jobs
that pre-populate a SaaS intake profile from a URL/domain (recon) or an
uploaded codebase zip (static route/auth-keyword analysis).

Mirrors ReconService's upsert-on-job_id pattern (siorf/api/services/recon_service.py).
Each job's `candidate` column holds an already intake-shaped suggestion
payload (see saas_intake_discovery_mapping.py) - never applied to an intake
automatically; a separate /apply endpoint does that only after explicit
user review.
"""

import json
import os
import time
from typing import Any, Dict, List, Optional

from siorf.api.services.saas_intake_service import ensure_column
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class SaaSIntakeDiscoveryService:
    """Service layer for SaaS-intake discovery-job operations."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self._tenant_column_ready = False
        self.stale_running_seconds = int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_STALE_SECONDS", "1800"))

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
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS saas_intake_discovery_jobs (
                job_id TEXT PRIMARY KEY,
                intake_id TEXT,
                source_type TEXT NOT NULL,
                source_ref TEXT,
                status TEXT NOT NULL,
                candidate TEXT NOT NULL DEFAULT '{}',
                progress TEXT NOT NULL DEFAULT '{}',
                applied INTEGER NOT NULL DEFAULT 0,
                applied_at REAL,
                applied_by TEXT,
                recon_scan_id TEXT,
                created_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_saas_intake_discovery_jobs_intake ON saas_intake_discovery_jobs(intake_id)"
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_saas_intake_discovery_jobs_status ON saas_intake_discovery_jobs(status)"
        )
        if not self._tenant_column_ready:
            await ensure_column(self.db, "saas_intake_discovery_jobs", "tenant_workspace_id")
            self._tenant_column_ready = True

    async def _normalize_stale_status(self, status: str, updated_at: Optional[float]) -> str:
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

    async def save_job(
        self,
        job_id: str,
        intake_id: Optional[str],
        source_type: str,
        source_ref: Optional[str],
        status: str,
        candidate: Optional[Dict[str, Any]] = None,
        progress: Optional[Dict[str, Any]] = None,
        recon_scan_id: Optional[str] = None,
        created_by: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> None:
        """``tenant_workspace_id`` is set when the job is created and never changed afterwards."""
        try:
            await self._ensure_table_exists()
            now = time.time()
            await self.db.execute(
                """
                INSERT INTO saas_intake_discovery_jobs (
                    job_id, intake_id, source_type, source_ref, status,
                    candidate, progress, applied, recon_scan_id, created_by,
                    created_at, updated_at, tenant_workspace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    intake_id=excluded.intake_id,
                    status=excluded.status,
                    candidate=excluded.candidate,
                    progress=excluded.progress,
                    recon_scan_id=excluded.recon_scan_id,
                    updated_at=excluded.updated_at
                """,
                (
                    job_id,
                    intake_id,
                    source_type,
                    source_ref,
                    status,
                    json.dumps(candidate or {}),
                    json.dumps(progress or {}),
                    recon_scan_id,
                    created_by,
                    now,
                    now,
                    tenant_workspace_id,
                ),
            )
        except Exception as e:
            self.logger.error(f"Failed to save discovery job {job_id}: {e}")
            raise

    async def update_job_status(
        self, job_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE saas_intake_discovery_jobs SET status = ?, progress = ?, updated_at = ? WHERE job_id = ?",
                    (status, json.dumps(progress), time.time(), job_id),
                )
            else:
                await self.db.execute(
                    "UPDATE saas_intake_discovery_jobs SET status = ?, updated_at = ? WHERE job_id = ?",
                    (status, time.time(), job_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update discovery job status {job_id}: {e}")
            raise

    async def complete_job(
        self,
        job_id: str,
        candidate: Dict[str, Any],
        progress: Optional[Dict[str, Any]] = None,
        recon_scan_id: Optional[str] = None,
    ) -> None:
        """Mark a job completed with its candidate payload, in place - unlike
        save_job's upsert, this never touches intake_id/source_type/source_ref."""
        try:
            await self._ensure_table_exists()
            await self.db.execute(
                """
                UPDATE saas_intake_discovery_jobs
                SET status = 'completed', candidate = ?, progress = ?, recon_scan_id = COALESCE(?, recon_scan_id), updated_at = ?
                WHERE job_id = ?
                """,
                (json.dumps(candidate or {}), json.dumps(progress or {}), recon_scan_id, time.time(), job_id),
            )
        except Exception as e:
            self.logger.error(f"Failed to complete discovery job {job_id}: {e}")
            raise

    def _decode(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "job_id": row["job_id"],
            "intake_id": row.get("intake_id"),
            "source_type": row["source_type"],
            "source_ref": row.get("source_ref"),
            "status": row["status"],
            "candidate": json.loads(row["candidate"]) if row.get("candidate") else {},
            "progress": json.loads(row["progress"]) if row.get("progress") else {},
            "applied": bool(row.get("applied")),
            "applied_at": row.get("applied_at"),
            "applied_by": row.get("applied_by"),
            "recon_scan_id": row.get("recon_scan_id"),
            "created_by": row.get("created_by"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def get_job(self, job_id: str, scope: Any = None) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone("SELECT * FROM saas_intake_discovery_jobs WHERE job_id = ?", (job_id,))
            if not row or (scope and not scope.allows(row.get("tenant_workspace_id"))):
                return None
            decoded = self._decode(row)
            decoded["status"] = await self._normalize_stale_status(decoded["status"], decoded["updated_at"])
            return decoded
        except Exception as e:
            self.logger.error(f"Failed to get discovery job {job_id}: {e}")
            return None

    async def get_job_progress_only(self, job_id: str, scope: Any = None) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT job_id, source_type, status, progress, created_at, updated_at, tenant_workspace_id "
                "FROM saas_intake_discovery_jobs WHERE job_id = ?",
                (job_id,),
            )
            if not row or (scope and not scope.allows(row["tenant_workspace_id"])):
                return None
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            return {
                "job_id": row["job_id"],
                "source_type": row["source_type"],
                "status": status,
                "progress": json.loads(row["progress"]) if row.get("progress") else {},
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get discovery job progress {job_id}: {e}")
            return None

    async def list_jobs_for_intake(self, intake_id: str, limit: int = 50, scope: Any = None) -> List[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            where, params = scope.sql() if scope else ("1=1", ())
            rows = await self.db.fetchall(
                f"SELECT * FROM saas_intake_discovery_jobs WHERE intake_id = ? AND {where} "
                "ORDER BY created_at DESC LIMIT ?",
                (intake_id, *params, limit),
            )
            out = []
            for row in rows:
                decoded = self._decode(row)
                decoded["status"] = await self._normalize_stale_status(decoded["status"], decoded["updated_at"])
                out.append(decoded)
            return out
        except Exception as e:
            self.logger.error(f"Failed to list discovery jobs for intake {intake_id}: {e}")
            return []

    async def mark_applied(self, job_id: str, applied_by: Optional[str]) -> None:
        try:
            await self._ensure_table_exists()
            await self.db.execute(
                "UPDATE saas_intake_discovery_jobs SET applied = 1, applied_at = ?, applied_by = ? WHERE job_id = ?",
                (time.time(), applied_by, job_id),
            )
        except Exception as e:
            self.logger.error(f"Failed to mark discovery job applied {job_id}: {e}")
            raise

    async def delete_job(self, job_id: str) -> None:
        try:
            await self._ensure_table_exists()
            await self.db.execute("DELETE FROM saas_intake_discovery_jobs WHERE job_id = ?", (job_id,))
        except Exception as e:
            self.logger.error(f"Failed to delete discovery job {job_id}: {e}")
            raise


_saas_intake_discovery_service: Optional[SaaSIntakeDiscoveryService] = None


async def get_saas_intake_discovery_service() -> SaaSIntakeDiscoveryService:
    """FastAPI DI provider, mirrors get_recon_service()."""
    global _saas_intake_discovery_service
    from siorf.api.dependencies import get_database

    if _saas_intake_discovery_service is None:
        db = await get_database()
        _saas_intake_discovery_service = SaaSIntakeDiscoveryService(db)
    return _saas_intake_discovery_service
