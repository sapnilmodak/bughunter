"""Service layer for advanced scanner module runs."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from siorf.api.services.record_tenancy import RecordAccess, owner_id
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


class ScannerModulesService:
    """Persist scanner module run records.

    ``access`` limits reads to what one user may see; ``None`` is for trusted internal callers.
    """

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._schema_ready = False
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
            except Exception:
                pass
        # Once per service: on SQLite a "duplicate column: locked_by" error is mistaken for a
        # locked database and retried for seconds.
        if self._schema_ready:
            return
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS scanner_module_runs (
                run_id TEXT PRIMARY KEY,
                module_id TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                idempotency_key TEXT UNIQUE,
                config TEXT,
                results TEXT,
                progress TEXT,
                statistics TEXT,
                queue_attempts INTEGER DEFAULT 0,
                locked_by TEXT,
                locked_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_scanner_module_runs_module_id ON scanner_module_runs(module_id)"
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_scanner_module_runs_status ON scanner_module_runs(status)"
        )
        for column, definition in {
            "idempotency_key": "TEXT",
            "queue_attempts": "INTEGER DEFAULT 0",
            "locked_by": "TEXT",
            "locked_at": "REAL",
            "created_by": "TEXT",
            "tenant_workspace_id": "TEXT",
        }.items():
            try:
                await self.db.execute(f"ALTER TABLE scanner_module_runs ADD COLUMN {column} {definition}")
            except Exception:
                pass
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_scanner_module_runs_tenant ON scanner_module_runs(tenant_workspace_id)"
        )
        try:
            await self.db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_scanner_module_runs_idempotency ON scanner_module_runs(idempotency_key)"
            )
        except Exception:
            pass
        self._schema_ready = True

    def _statistics(self, results: Dict[str, Any]) -> Dict[str, Any]:
        if isinstance(results.get("statistics"), dict):
            return results["statistics"]
        findings = results.get("findings", []) if isinstance(results, dict) else []
        counts: Dict[str, int] = {}
        for finding in findings or []:
            severity = finding.get("severity", "info")
            counts[severity] = counts.get(severity, 0) + 1
        return {"finding_count": len(findings or []), "counts_by_severity": counts}

    async def save_run(
        self,
        run_id: str,
        module_id: str,
        target: str,
        config: Dict[str, Any],
        results: Dict[str, Any],
        status: str,
        progress: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        queue_attempts: Optional[int] = None,
        locked_by: Optional[str] = None,
        locked_at: Optional[float] = None,
        created_by: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> None:
        """``created_by`` and ``tenant_workspace_id`` are set on creation and never changed here."""
        await self._ensure_table_exists()
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO scanner_module_runs (
                run_id, module_id, target, status, idempotency_key, config, results,
                progress, statistics, queue_attempts, locked_by, locked_at, created_at, updated_at,
                created_by, tenant_workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                module_id=excluded.module_id,
                target=excluded.target,
                status=excluded.status,
                idempotency_key=COALESCE(excluded.idempotency_key, scanner_module_runs.idempotency_key),
                config=excluded.config,
                results=excluded.results,
                progress=excluded.progress,
                statistics=excluded.statistics,
                queue_attempts=COALESCE(excluded.queue_attempts, scanner_module_runs.queue_attempts),
                locked_by=excluded.locked_by,
                locked_at=excluded.locked_at,
                updated_at=excluded.updated_at
            """,
            (
                run_id,
                module_id,
                target,
                status,
                idempotency_key,
                json.dumps(config or {}),
                json.dumps(results or {}),
                json.dumps(progress or {}),
                json.dumps(self._statistics(results or {})),
                queue_attempts,
                locked_by,
                locked_at,
                now,
                now,
                owner_id(created_by),
                tenant_workspace_id,
            ),
        )

    async def attribute_run(
        self, run_id: str, created_by: Optional[str], tenant_workspace_id: Optional[str]
    ) -> None:
        """Record who a run belongs to, only while it has no owner and no workspace."""
        await self._ensure_table_exists()
        await self.db.execute(
            "UPDATE scanner_module_runs SET created_by = ?, tenant_workspace_id = ? "
            "WHERE run_id = ? AND created_by IS NULL AND tenant_workspace_id IS NULL",
            (owner_id(created_by), tenant_workspace_id, run_id),
        )

    async def update_status(
        self, run_id: str, status: str, progress: Optional[Dict[str, Any]] = None
    ) -> None:
        await self._ensure_table_exists()
        await self.db.execute(
            "UPDATE scanner_module_runs SET status = ?, progress = ?, updated_at = ? WHERE run_id = ?",
            (status, json.dumps(progress or {}), time.time(), run_id),
        )

    async def claim_run(self, run_id: str, worker_id: str) -> None:
        await self._ensure_table_exists()
        await self.db.execute(
            """
            UPDATE scanner_module_runs
            SET queue_attempts = COALESCE(queue_attempts, 0) + 1,
                locked_by = ?,
                locked_at = ?,
                updated_at = ?
            WHERE run_id = ?
            """,
            (worker_id, time.time(), time.time(), run_id),
        )

    async def find_by_idempotency_key(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
        await self._ensure_table_exists()
        row = await self.db.fetchone(
            "SELECT * FROM scanner_module_runs WHERE idempotency_key = ?",
            (idempotency_key,),
        )
        return self._decode(row, include_results=True) if row else None

    async def get_run(self, run_id: str, access: Optional[RecordAccess] = None) -> Optional[Dict[str, Any]]:
        await self._ensure_table_exists()
        row = await self.db.fetchone("SELECT * FROM scanner_module_runs WHERE run_id = ?", (run_id,))
        if not row or (access is not None and not access.allows(row["tenant_workspace_id"], row["created_by"])):
            return None
        return self._decode(row, include_results=True)

    async def list_runs(
        self,
        module_id: Optional[str] = None,
        status: Optional[str] = None,
        target: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        access: Optional[RecordAccess] = None,
    ) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        query = (
            "SELECT run_id, module_id, target, status, config, progress, statistics, created_at, updated_at, "
            "created_by, tenant_workspace_id FROM scanner_module_runs"
        )
        where = []
        params: List[Any] = []
        if module_id:
            where.append("module_id = ?")
            params.append(module_id)
        if status:
            where.append("status = ?")
            params.append(status)
        if target:
            where.append("target = ?")
            params.append(target)
        if access is not None:
            owned, values = access.sql()
            where.extend(owned)
            params.extend(values)
        if where:
            query += " WHERE " + " AND ".join(where)
        query += " ORDER BY updated_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = await self.db.fetchall(query, tuple(params))
        return [self._decode(row, include_results=False) for row in rows]

    async def delete_run(self, run_id: str) -> None:
        await self._ensure_table_exists()
        await self.db.execute("DELETE FROM scanner_module_runs WHERE run_id = ?", (run_id,))

    def _decode(self, row: Dict[str, Any], include_results: bool) -> Dict[str, Any]:
        payload = {
            "run_id": row["run_id"],
            "module_id": row["module_id"],
            "target": row["target"],
            "status": row["status"],
            "config": json.loads(row.get("config") or "{}"),
            "progress": json.loads(row.get("progress") or "{}"),
            "statistics": json.loads(row.get("statistics") or "{}"),
            "idempotency_key": row.get("idempotency_key"),
            "queue_attempts": row.get("queue_attempts") or 0,
            "locked_by": row.get("locked_by"),
            "locked_at": row.get("locked_at"),
            "created_by": row.get("created_by"),
            "tenant_workspace_id": row.get("tenant_workspace_id"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_results:
            payload["results"] = json.loads(row.get("results") or "{}")
        return payload


_scanner_modules_service: Optional[ScannerModulesService] = None


async def get_scanner_modules_service() -> ScannerModulesService:
    global _scanner_modules_service
    from siorf.api.dependencies import get_database

    if _scanner_modules_service is None:
        db = await get_database()
        _scanner_modules_service = ScannerModulesService(db)
    return _scanner_modules_service
