"""
Remediation Service - persistence for GenAI auto-remediation PR attempts.

Deliberately self-sufficient (_ensure_table_exists runs its own
CREATE TABLE IF NOT EXISTS), matching ScannerModulesService's pattern
rather than ReconService's - see the network_discovery_scans bug this
session found and fixed (siorf/api/services/network_discovery_service.py)
for why relying on an external schema-bootstrap step is fragile.

Never persists the caller-supplied github_token - it's used in-memory for
one request (fetch file, create PR) and discarded, never written here.
"""

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class RemediationService:
    """Service layer for GenAI auto-remediation attempt records."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self.logger = Logger.get_logger(__name__)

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
            CREATE TABLE IF NOT EXISTS remediation_attempts (
                attempt_id TEXT PRIMARY KEY,
                finding_id TEXT,
                scan_id TEXT,
                github_owner TEXT,
                github_repo TEXT,
                file_path TEXT NOT NULL,
                status TEXT NOT NULL,
                pr_url TEXT,
                pr_number INTEGER,
                branch TEXT,
                explanation TEXT,
                error TEXT,
                created_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_remediation_attempts_finding_id ON remediation_attempts(finding_id)"
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_remediation_attempts_status ON remediation_attempts(status)"
        )

    async def create_attempt(
        self,
        finding_id: Optional[str],
        scan_id: Optional[str],
        github_owner: str,
        github_repo: str,
        file_path: str,
        status: str,
        pr_url: Optional[str] = None,
        pr_number: Optional[int] = None,
        branch: Optional[str] = None,
        explanation: Optional[str] = None,
        error: Optional[str] = None,
        created_by: Optional[str] = None,
    ) -> str:
        await self._ensure_table_exists()
        attempt_id = uuid.uuid4().hex
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO remediation_attempts (
                attempt_id, finding_id, scan_id, github_owner, github_repo, file_path,
                status, pr_url, pr_number, branch, explanation, error, created_by,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                attempt_id, finding_id, scan_id, github_owner, github_repo, file_path,
                status, pr_url, pr_number, branch, explanation, error, created_by,
                now, now,
            ),
        )
        return attempt_id

    async def get_attempt(self, attempt_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure_table_exists()
        row = await self.db.fetchone(
            "SELECT * FROM remediation_attempts WHERE attempt_id = ?", (attempt_id,)
        )
        return dict(row) if row else None

    async def list_attempts(
        self,
        finding_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        query = "SELECT * FROM remediation_attempts"
        clauses = []
        params: List[Any] = []
        if finding_id:
            clauses.append("finding_id = ?")
            params.append(finding_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = await self.db.fetchall(query, tuple(params))
        return [dict(row) for row in rows]


_remediation_service: Optional[RemediationService] = None


async def get_remediation_service() -> RemediationService:
    """FastAPI DI provider."""
    global _remediation_service
    from siorf.api.dependencies import get_database

    if _remediation_service is None:
        db = await get_database()
        _remediation_service = RemediationService(db)
    return _remediation_service
