"""Shared plumbing for the validation service: schema bootstrap, hash-chained audit events, tenant/campaign visibility, metrics. Follows the Phase 4B conventions."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err, _j, _l
from siorf.redteam_ops.base import clean
from siorf.validation import schema as sch

EVENT_HASHED: List[str] = ["event_id", "campaign_id", "event_type", "actor", "resource_kind", "resource_id", "result", "occurred_at", "correlation_id", "payload"]

try:
    from prometheus_client import Counter, Gauge
    _PROM = True
except Exception:                                        # pragma: no cover
    _PROM = False


class VMetrics:
    def __init__(self) -> None:
        self.ok = _PROM
        if _PROM:
            self.results = Counter("anaveshak_validation_results_total", "Validation results by status", ["status"])
            self.rejected = Counter("anaveshak_validation_module_rejections_total", "Rejected module registrations by reason", ["reason"])
            self.modules = Gauge("anaveshak_validation_module_versions", "Module versions by status", ["status"])

    def inc(self, name: str, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).inc()

    def set(self, name: str, v: float, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).set(v)


VMETRICS = VMetrics()


class VBase:
    def __init__(self, cg: Any):
        self.cg, self.db = cg, cg.db
        self._ready = False

    def _now(self) -> float:
        return self.cg._now()

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.cg.ensure_schema()
        for stmt in sch.DDL:
            await self.db.execute(stmt)
        postgres = type(self.db).__name__ == "PostgreSQLDatabase"
        for stmt in sch.trigger_ddl(postgres):
            await self.db.execute(stmt)
        self._ready = True

    async def _event(self, ws: str, cid: Optional[str], actor: str, etype: str, kind: Optional[str], rid: Optional[str], result: str = "success", payload: Optional[Dict[str, Any]] = None,
                     corr: Optional[str] = None) -> Dict[str, Any]:
        row = {"event_id": str(uuid.uuid4()), "campaign_id": cid, "event_type": etype, "actor": actor, "resource_kind": kind, "resource_id": rid, "result": result, "occurred_at": self._now(),
               "correlation_id": corr or str(uuid.uuid4()), "payload": _j(clean(payload or {})), "workspace_id": ws}
        try:
            full = await chain.append(self.db, "vm_events", "workspace_id", ws, row, EVENT_HASHED)
        except chain.ChainConflict as exc:
            raise _err(str(exc), 409)
        try:
            await self.cg._audit_log(actor, f"validation.{etype}", {"workspace_id": ws, "campaign_id": cid, "resource_kind": kind, "resource_id": rid, "result": result, "correlation_id": row["correlation_id"]})
        except Exception:
            pass
        return full

    async def visibility(self, ws: str, actor: Actor) -> Optional[Set[str]]:
        if actor.admin or "audits:read" in actor.perms:
            return None
        rows = await self.db.fetchall("SELECT campaign_id FROM cg_members WHERE workspace_id=? AND user_id=? AND removed_at IS NULL", (ws, actor.user_id))
        return {r["campaign_id"] for r in rows}

    @staticmethod
    def vis_sql(vis: Optional[Set[str]], col: str = "campaign_id") -> Tuple[str, tuple]:
        if vis is None:
            return "", ()
        if not vis:
            return " AND 1=0", ()
        return f" AND {col} IN ({','.join('?' for _ in vis)})", tuple(sorted(vis))

    @staticmethod
    def need_visible(vis: Optional[Set[str]], campaign_id: Optional[str], what: str) -> None:
        if vis is not None and campaign_id not in vis:
            raise _err(f"{what} not found", 404)

    @staticmethod
    def page(limit: int, offset: int) -> Tuple[int, int]:
        return max(1, min(int(limit or 50), 500)), max(0, int(offset or 0))

    @staticmethod
    def jl(s: Optional[str], d: Any = None) -> Any:
        return _l(s, d)

    @staticmethod
    def js(o: Any) -> str:
        return _j(o)
