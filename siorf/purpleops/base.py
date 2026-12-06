"""Shared plumbing for Phase 6 services: schema, atomic bulk insert, JSON helpers, paging, audit (reuses the 4A campaign audit chain for workspace-scoped actions)."""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from siorf.purpleops import schema as sch


class PXBase:
    def __init__(self, db: Any, clock: Any = time.time):
        self.db = db
        self.clock = clock
        self._ready = False

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in sch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    def _now(self) -> float:
        return self.clock()

    @staticmethod
    def js(o: Any) -> str:
        return json.dumps(o, sort_keys=True, default=str)

    @staticmethod
    def jl(s: Any, default: Any) -> Any:
        if s is None:
            return default
        try:
            return json.loads(s)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def page(limit: int, offset: int, cap: int = 500) -> Tuple[int, int]:
        return max(1, min(int(limit or 50), cap)), max(0, int(offset or 0))

    async def bulk_insert(self, sql: str, rows: Sequence[tuple]) -> None:
        """All rows or none. `Database.transaction()` cannot be used with `execute()` (non-reentrant lock on SQLite, a different connection on PostgreSQL), so each backend is handled here."""
        if not rows:
            return
        await self.db._ensure_connected()
        if hasattr(self.db, "_pool"):                                          # PostgreSQL
            q = self.db._convert_query(sql)
            async with self.db._pool.acquire() as conn:
                async with conn.transaction():
                    await conn.executemany(q, [tuple(r) for r in rows])
            return

        def _run() -> None:
            conn = self.db._conn
            try:
                conn.executemany(sql, rows)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        async with self.db._lock:
            await asyncio.to_thread(_run)
