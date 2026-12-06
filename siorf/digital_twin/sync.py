"""Twin synchronization. For this stage, "sync" means: load the REAL, current unified graph
(`siorf.reasoning.graph.load_graph`, reused as-is -- no second graph loader), resolve the twin's
`asset_scope` against it, and record what was in scope plus any detected conflicts.

Conflict detection is intentionally narrow and is documented here rather than faked broader:
for each in-scope asset, we look at `ic_asset_observations` (joined to `ic_source_records` for
`source_engine`) and compare, per attribute field, the values different source engines recorded for
that asset. If two or more distinct source engines recorded two or more distinct values for the same
field on the same asset, that is reported as ONE conflict for that (asset, field) pair.

What this DOES detect: disagreement between source engines on an asset's own recorded attributes
(e.g. one scanner says `os: windows`, another says `os: linux` for the same asset).
What this does NOT detect: conflicts on relationships (`ic_relationships` observations are not
diffed field-by-field here -- there is no per-observation attribute blob on a relationship the way
there is on an asset), conflicts on findings, or disagreement about whether an asset/relationship
exists at all (that is a completeness question, not a conflict one; see `quality.py`)."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.graph_scope import scoped_assets, scoped_relationships
from siorf.reasoning.graph import load_graph

STATUSES = ("running", "completed", "failed")
RESOLUTIONS = ("unresolved", "kept_existing", "kept_new", "manual")
CONFLICT_ASSET_CAP = 2000  # bound on how many in-scope assets a single sync inspects for conflicts


def _chunks(items: List[str], size: int) -> Any:
    for i in range(0, len(items), size):
        yield items[i:i + size]


class TwinSyncService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, identity_service: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.identity_service = identity_service

    async def _detect_conflicts(self, ws: str, in_scope_ids: List[str]) -> List[Dict[str, Any]]:
        ids = in_scope_ids[:CONFLICT_ASSET_CAP]
        if not ids:
            return []
        by_asset: Dict[str, Dict[str, Dict[str, Any]]] = {}   # asset_id -> field -> engine -> value
        for chunk in _chunks(ids, 500):
            marks = ",".join("?" for _ in chunk)
            rows = await self.db.fetchall(
                f"SELECT o.asset_id, o.attributes, sr.source_engine FROM ic_asset_observations o "
                f"JOIN ic_source_records sr ON sr.source_record_id=o.source_record_id "
                f"WHERE o.workspace_id=? AND o.asset_id IN ({marks})", (ws, *chunk))
            for r in rows:
                attrs = self.jl(r["attributes"], {}) or {}
                if not isinstance(attrs, dict):
                    continue
                fields = by_asset.setdefault(r["asset_id"], {})
                for field, value in attrs.items():
                    fields.setdefault(field, {}).setdefault(r["source_engine"], value)
        conflicts: List[Dict[str, Any]] = []
        for aid, fields in by_asset.items():
            for field, by_engine in fields.items():
                distinct = {self.js(v) for v in by_engine.values()}
                if len(by_engine) < 2 or len(distinct) < 2:
                    continue
                engines = sorted(by_engine)
                a, b = engines[0], engines[1]
                conflicts.append({"entity_kind": "asset", "entity_id": aid, "field": field,
                                   "observed_value": str(by_engine[b])[:2000], "existing_value": str(by_engine[a])[:2000],
                                   "source_a": a, "source_b": b})
        return conflicts

    async def run_sync(self, ws: str, actor: Actor, twin_id: str, sources: Optional[List[str]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        twin = await self.registry.get_twin(ws, twin_id)
        if twin["archived"]:
            raise _err("cannot sync an archived digital twin", 409)
        sources_synced = sources if sources is not None else (twin["data_sources"] or ["workspace_graph"])
        sid, started = str(uuid.uuid4()), self._now()
        try:
            g = await load_graph(self.db, ws, self.identity_service)
            in_scope = scoped_assets(g, twin["asset_scope"])
            rels = scoped_relationships(g, in_scope)
            conflicts = await self._detect_conflicts(ws, list(in_scope))
            status, error = "completed", None
        except Exception as exc:
            in_scope, rels, conflicts = {}, [], []
            status, error = "failed", str(exc)[:2000]
        finished = self._now()
        await self.db.execute(
            "INSERT INTO dt_sync_jobs (sync_id,twin_id,workspace_id,status,started_at,finished_at,sources_synced,entities_seen,relationships_seen,conflicts_found,error,created_by) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, twin_id, ws, status, started, finished, self.js(sources_synced), len(in_scope), len(rels), len(conflicts), error, actor.user_id))
        for c in conflicts:
            await self.db.execute(
                "INSERT INTO dt_sync_conflicts (conflict_id,sync_id,workspace_id,entity_kind,entity_id,field,observed_value,existing_value,source_a,source_b,resolution,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), sid, ws, c["entity_kind"], c["entity_id"], c["field"], c["observed_value"], c["existing_value"], c["source_a"], c["source_b"], "unresolved", finished))
        return await self.get_sync(ws, sid)

    async def get_sync(self, ws: str, sync_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_sync_jobs WHERE workspace_id=? AND sync_id=?", (ws, sync_id))
        if not r:
            raise _err("sync job not found", 404)
        conflicts = await self.db.fetchall("SELECT * FROM dt_sync_conflicts WHERE workspace_id=? AND sync_id=? ORDER BY created_at", (ws, sync_id))
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["sources_synced"] = self.jl(r["sources_synced"], [])
        out["conflicts"] = [{k: v for k, v in c.items() if k != "workspace_id"} for c in conflicts]
        return out

    async def list_syncs(self, ws: str, twin_id: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT sync_id, status, started_at, finished_at, entities_seen, relationships_seen, conflicts_found, error, created_by FROM dt_sync_jobs "
            "WHERE workspace_id=? AND twin_id=? ORDER BY started_at DESC LIMIT ?", (ws, twin_id, max(1, min(limit, 100))))
        return [dict(r) for r in rows]
