"""Twin snapshots. A snapshot is NOT a second storage format: it is one `rs_graphs` row (Phase 3's
existing content-addressed graph snapshot table, reused via `ReasoningService.graph_snapshot`, which
already implements the digest/digest-dedup/pack logic -- nothing here reimplements that) plus a thin
`dt_snapshots` row carrying twin-specific metadata (the twin's in-scope asset/relationship counts and
a control-coverage summary) that points at it by `rs_graph_id`."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.graph_scope import scoped_assets, scoped_relationships

LABEL_MAX = 200
DIFF_LIST_CAP = 500


class TwinSnapshotService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, reasoning: Any, quality: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.reasoning = reasoning            # ReasoningService: owns graph_snapshot()/load_stored_graph()
        self.quality = quality                # ModelQualityService: reused for the control-coverage summary

    async def create_snapshot(self, ws: str, actor: Actor, twin_id: str, label: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        twin = await self.registry.get_twin(ws, twin_id)
        if label is not None:
            label = label.strip()[:LABEL_MAX] or None
        graph_id, g, reused = await self.reasoning.graph_snapshot(ws, actor.user_id)
        in_scope = scoped_assets(g, twin["asset_scope"])
        rels = scoped_relationships(g, in_scope)
        control_pct, control_note = await self.quality._control_coverage(ws, list(in_scope))
        summary = {"control_coverage_pct": control_pct, "note": control_note, "graph_reused": reused}
        sid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_snapshots (dt_snapshot_id,twin_id,workspace_id,rs_graph_id,label,asset_count,relationship_count,control_coverage_summary,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (sid, twin_id, ws, graph_id, label, len(in_scope), len(rels), self.js(summary), actor.user_id, now))
        return await self.get_snapshot(ws, sid)

    async def get_snapshot(self, ws: str, dt_snapshot_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_snapshots WHERE workspace_id=? AND dt_snapshot_id=?", (ws, dt_snapshot_id))
        if not r:
            raise _err("snapshot not found", 404)
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["control_coverage_summary"] = self.jl(r["control_coverage_summary"], {})
        return out

    async def list_snapshots(self, ws: str, twin_id: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        rows = await self.db.fetchall(
            "SELECT dt_snapshot_id, rs_graph_id, label, asset_count, relationship_count, control_coverage_summary, created_by, created_at FROM dt_snapshots "
            "WHERE workspace_id=? AND twin_id=? ORDER BY created_at DESC LIMIT ?", (ws, twin_id, max(1, min(limit, 100))))
        return [{**r, "control_coverage_summary": self.jl(r["control_coverage_summary"], {})} for r in rows]

    async def compare_snapshots(self, ws: str, a_id: str, b_id: str) -> Dict[str, Any]:
        """A real diff between the two referenced `rs_graphs` blobs. Not scoped to either twin's
        current asset_scope (a twin's scope can change between two of its own snapshots, and nothing
        stops comparing snapshots from two different twins in the same workspace): this reports what
        actually changed in the underlying graph data each snapshot captured."""
        sa, sb = await self.get_snapshot(ws, a_id), await self.get_snapshot(ws, b_id)
        ga = await self.reasoning.load_stored_graph(ws, sa["rs_graph_id"])
        gb = await self.reasoning.load_stored_graph(ws, sb["rs_graph_id"])

        ids_a, ids_b = set(ga.assets), set(gb.assets)
        added_ids, removed_ids = sorted(ids_b - ids_a), sorted(ids_a - ids_b)
        changed = []
        for aid in sorted(ids_a & ids_b):
            a, b = ga.assets[aid], gb.assets[aid]
            if a.get("criticality") != b.get("criticality") or a.get("lifecycle_status") != b.get("lifecycle_status"):
                changed.append({"asset_id": aid, "display_name": b.get("display_name"),
                                 "from": {"criticality": a.get("criticality"), "lifecycle_status": a.get("lifecycle_status")},
                                 "to": {"criticality": b.get("criticality"), "lifecycle_status": b.get("lifecycle_status")}})

        def _rel_key(r: Dict[str, Any]) -> tuple:
            return (r["rel_type"], r["source_id"], r["target_id"])
        rels_a, rels_b = {_rel_key(r) for r in ga.rels}, {_rel_key(r) for r in gb.rels}
        rels_added, rels_removed = sorted(rels_b - rels_a), sorted(rels_a - rels_b)

        return {
            "snapshot_a": a_id, "snapshot_b": b_id, "graph_a": sa["rs_graph_id"], "graph_b": sb["rs_graph_id"],
            "assets_added": {"total": len(added_ids), "items": [{"asset_id": i, "display_name": gb.assets[i]["display_name"]} for i in added_ids[:DIFF_LIST_CAP]]},
            "assets_removed": {"total": len(removed_ids), "items": [{"asset_id": i, "display_name": ga.assets[i]["display_name"]} for i in removed_ids[:DIFF_LIST_CAP]]},
            "assets_changed": {"total": len(changed), "items": changed[:DIFF_LIST_CAP]},
            "relationships_added": {"total": len(rels_added), "items": [{"rel_type": k[0], "source_id": k[1], "target_id": k[2]} for k in rels_added[:DIFF_LIST_CAP]]},
            "relationships_removed": {"total": len(rels_removed), "items": [{"rel_type": k[0], "source_id": k[1], "target_id": k[2]} for k in rels_removed[:DIFF_LIST_CAP]]},
        }
