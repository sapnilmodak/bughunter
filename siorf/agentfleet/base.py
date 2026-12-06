"""Shared plumbing for the Phase 5 fleet service. Everything that is evidence of an action goes through the Phase 4B hash-chained audit trail (`ro_events` via OpsService._event), so the
4E campaign journal, checkpoints and replay include fleet activity without a second audit system."""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from siorf.campaigns.governance import Actor, _err, _j, _l
from siorf.agentfleet import schema as sch

try:
    from prometheus_client import Counter, Gauge
    _PROM = True
except Exception:                                        # pragma: no cover
    _PROM = False


class FMetrics:
    def __init__(self) -> None:
        self.ok = _PROM
        if _PROM:
            self.diagnostics = Counter("anaveshak_fleet_diagnostics_total", "Diagnostic tasks by outcome", ["outcome"])
            self.refusals = Counter("anaveshak_fleet_refusals_total", "Refused fleet operations by reason class", ["klass"])
            self.sync_fail = Counter("anaveshak_fleet_sync_rejected_total", "Rejected agent sync requests by reason class", ["klass"])
            self.policy = Counter("anaveshak_fleet_policy_total", "Policy lifecycle events", ["event"])
            self.updates = Counter("anaveshak_fleet_updates_total", "Update lifecycle events", ["event"])
            self.agents = Gauge("anaveshak_fleet_agents", "Agents by derived health", ["health"])

    def inc(self, name: str, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).inc()

    def set(self, name: str, v: float, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).set(v)


FMET = FMetrics()


def load_catalog() -> Dict[str, Any]:
    with open(os.path.join(os.path.dirname(__file__), "catalog.json"), "r", encoding="utf-8") as f:
        return json.load(f)


class FBase:
    def __init__(self, ops: Any, signer: Any):
        self.ops, self.cg, self.db = ops, ops.cg, ops.db
        self.signer = signer                         # Ed25519 fleet signing key (siorf.campaigns.store.Signer)
        self._ready = False

    def _now(self) -> float:
        return self.cg._now()

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.ops.ensure_schema()
        for stmt in sch.TABLES:
            await self.db.execute(stmt)
        postgres = type(self.db).__name__ == "PostgreSQLDatabase"
        for stmt in sch.trigger_ddl(postgres):
            await self.db.execute(stmt)
        self._ready = True

    async def _audit(self, ws: str, cid: Optional[str], actor: str, etype: str, kind: Optional[str], rid: Optional[str], result: str = "success", payload: Optional[Dict[str, Any]] = None,
                     corr: Optional[str] = None) -> None:
        await self.ops._event(ws, cid, actor, f"fleet.{etype}", kind, rid, result, payload or {}, corr)

    async def visibility(self, ws: str, actor: Actor) -> Optional[Set[str]]:
        return await self.ops.visibility(ws, actor)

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
