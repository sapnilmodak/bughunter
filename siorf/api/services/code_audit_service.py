"""
Code Audit Service - Business logic for the code-honesty audit scan.

Handles storage and retrieval of code_audit results, mirroring
BinaryAnalysisService's upsert-on-audit_id pattern (siorf/api/services/binary_analysis_service.py).
"""

import json
import os
import time
from collections import Counter
from typing import Any, Dict, Optional

from siorf.api.auth.rbac import TenantScope
from siorf.api.services.scan_tenancy import ensure_tenant_column, tenant_filter
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class CodeAuditService:
    """Service layer for code-audit operations."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)
        self._tenant_column_ready = False
        self.stale_running_seconds = int(os.getenv("SIORF_CODE_AUDIT_STALE_SECONDS", "600"))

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
            await ensure_tenant_column(self.db, "code_audits")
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
        sast = results.get("sast") if isinstance(results.get("sast"), dict) else {}
        findings = [
            f for f in [*(results.get("findings") or []), *(sast.get("findings") or [])]
            if isinstance(f, dict)
        ]
        # Rows created before tiering existed carry no confidence_tier; they
        # count as unreviewed rather than as confirmed.
        tiers = Counter(str(f.get("confidence_tier") or "needs_review") for f in findings)
        comments = [c for c in (results.get("pr_comments") or []) if isinstance(c, dict)]
        return {
            "source_type": results.get("source_type"),
            "files_scanned": results.get("files_scanned", 0),
            "finding_count": tiers.get("confirmed", 0) + tiers.get("needs_review", 0),
            "confirmed_count": tiers.get("confirmed", 0),
            "needs_review_count": tiers.get("needs_review", 0),
            "suppressed_count": tiers.get("suppressed", 0),
            "confirmed_blocking_count": sum(
                1 for c in comments if c.get("confidence") == "confirmed" and c.get("severity") in {"critical", "high"}
            ),
            "final_verdict": results.get("final_verdict"),
            "evidence_count": len(results.get("evidence_cards", []) or []),
            "workbook_sheet_count": len(results.get("workbook_tables", []) or []),
            "counts_by_category": results.get("counts_by_category", {}),
            "counts_by_severity": results.get("counts_by_severity", {}),
            "review_buckets": results.get("review_buckets", {}),
            "honesty_score": results.get("honesty_score"),
            "honesty_band": results.get("honesty_band"),
            "ai_review_available": bool(ai_review.get("available")),
            "ai_review_provider": ai_review.get("provider"),
        }

    async def save_audit(
        self,
        audit_id: str,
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
                audit_id,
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
                INSERT INTO code_audits (
                    audit_id, file_path, file_hash, status,
                    results, progress, statistics, created_at, updated_at, tenant_workspace_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(audit_id) DO UPDATE SET
                    status=excluded.status,
                    results=excluded.results,
                    progress=excluded.progress,
                    statistics=excluded.statistics,
                    updated_at=excluded.updated_at
                """,
                payload,
            )
        except Exception as e:
            self.logger.error(f"Failed to save code audit {audit_id}: {e}")
            raise

    async def update_audit_status(
        self, audit_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        try:
            await self._ensure_table_exists()
            if progress:
                await self.db.execute(
                    "UPDATE code_audits SET status = ?, progress = ?, updated_at = ? WHERE audit_id = ?",
                    (status, json.dumps(progress), time.time(), audit_id),
                )
            else:
                await self.db.execute(
                    "UPDATE code_audits SET status = ?, updated_at = ? WHERE audit_id = ?",
                    (status, time.time(), audit_id),
                )
        except Exception as e:
            self.logger.error(f"Failed to update code audit status {audit_id}: {e}")
            raise

    async def get_audit(
        self, audit_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT * FROM code_audits WHERE audit_id = ?", (audit_id,)
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            results_dict = json.loads(row["results"]) if row["results"] else {}
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            findings = results_dict.get("findings") or []
            if (
                results_dict.get("source_type") == "zip_source"
                and findings
                and not any(isinstance(f, dict) and "evidence_strength" in f for f in findings)
            ):
                # Produced by the earlier score-based triage, whose "confirmed"
                # tier included keyword matches. The source zip is not stored,
                # so it cannot be re-triaged here; the UI asks for a re-run.
                results_dict["legacy_triage"] = True
            return {
                "audit_id": row["audit_id"],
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
            self.logger.error(f"Failed to get code audit {audit_id}: {e}")
            return None

    async def get_audit_progress_only(
        self, audit_id: str, scope: Optional[TenantScope] = None
    ) -> Optional[Dict[str, Any]]:
        try:
            await self._ensure_table_exists()
            row = await self.db.fetchone(
                "SELECT audit_id, status, progress, statistics, created_at, updated_at, tenant_workspace_id "
                "FROM code_audits WHERE audit_id = ?",
                (audit_id,),
            )
            if not row or (scope is not None and not scope.allows(row["tenant_workspace_id"])):
                return None
            progress_dict = json.loads(row["progress"]) if row["progress"] else {}
            status = await self._normalize_stale_status(row["status"], row["updated_at"])
            statistics_dict = json.loads(row["statistics"]) if row["statistics"] else {}
            return {
                "audit_id": row["audit_id"],
                "status": status,
                "progress": progress_dict,
                "statistics": statistics_dict,
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        except Exception as e:
            self.logger.error(f"Failed to get code audit progress {audit_id}: {e}")
            return None

    async def list_audits(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        scope: Optional[TenantScope] = None,
        member_user_id: Optional[str] = None,
    ) -> list:
        """
        Lightweight audit listing - excludes the `results` column so a large
        findings JSON blob is never loaded just to render a list view.
        """
        try:
            await self._ensure_table_exists()
            query = (
                "SELECT audit_id, file_path, file_hash, status, statistics, "
                "created_at, updated_at FROM code_audits"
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
                    "audit_id": row["audit_id"],
                    "file_path": row["file_path"],
                    "file_hash": row["file_hash"],
                    "status": normalized_status,
                    "statistics": statistics_dict,
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                })
            return out
        except Exception as e:
            self.logger.error(f"Failed to list code audits: {e}")
            return []

    async def delete_audit(self, audit_id: str, scope: Optional[TenantScope] = None) -> None:
        try:
            await self._ensure_table_exists()
            clauses, params = tenant_filter(scope)
            await self.db.execute(
                "DELETE FROM code_audits WHERE " + " AND ".join(["audit_id = ?", *clauses]),
                (audit_id, *params),
            )
        except Exception as e:
            self.logger.error(f"Failed to delete code audit {audit_id}: {e}")
            raise


_code_audit_service: Optional[CodeAuditService] = None


async def get_code_audit_service() -> CodeAuditService:
    """FastAPI DI provider, mirrors get_binary_analysis_service()."""
    global _code_audit_service
    from siorf.api.dependencies import get_database

    if _code_audit_service is None:
        db = await get_database()
        _code_audit_service = CodeAuditService(db)
    return _code_audit_service
