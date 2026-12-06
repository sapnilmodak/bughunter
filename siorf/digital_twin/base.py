"""Shared plumbing for the Digital Twin services: schema, JSON helpers, paging. Mirrors
`siorf.purpleops.base.PXBase` exactly (same contract: `ensure_schema()` is idempotent and safe to call
on every request; `js`/`jl` are the JSON encode/decode helpers every service uses for TEXT columns)."""
from __future__ import annotations

import json
import time
from typing import Any, Tuple

from siorf.digital_twin import schema as sch


class DigitalTwinBase:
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
