"""Graph extensions: bounded path finding, filtered subgraph query, node search, relationship provenance/history.

Every query is workspace-scoped at every hop and bounded (depth, visited nodes, rows). Rejected relationships are never
traversed unless explicitly requested. Results are exactly what is stored: no edge is synthesised.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional

from siorf.intelligence.errors import IntelligenceError

PATH_MAX_DEPTH = 4
PATH_MAX_VISITED = 2000
SEARCH_MAX = 50


class GraphMixin:
    async def _edges_of(self, ws: str, nid: str, include_rejected: bool, rel_types: Optional[List[str]], min_confidence: float, cap: int = 300) -> List[Dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT * FROM (SELECT * FROM ic_relationships WHERE workspace_id=? AND source_id=? "
            "UNION ALL SELECT * FROM ic_relationships WHERE workspace_id=? AND target_id=? AND source_id<>?) t ORDER BY confidence DESC, rel_id LIMIT ?",
            (ws, nid, ws, nid, nid, cap))
        return [r for r in rows if (include_rejected or r["status"] != "rejected") and r["confidence"] >= min_confidence and (not rel_types or r["rel_type"] in rel_types)]

    async def find_paths(self, ws: str, from_id: str, to_id: str, max_depth: int = 3, rel_types: Optional[List[str]] = None,
                         min_confidence: float = 0.0, include_rejected: bool = False) -> Dict[str, Any]:
        """Shortest path (fewest hops) between two nodes by breadth-first search. Returns the path edges as stored, plus the
        weakest confidence on the path. `found=false` with `exhausted` tells whether the bound or the graph ended the search."""
        await self.ensure_schema()
        max_depth = max(1, min(max_depth, PATH_MAX_DEPTH))
        kinds: Dict[str, str] = {}
        for nid in (from_id, to_id):
            for kind in ("asset", "finding"):
                if await self._node_exists(ws, kind, nid):
                    kinds[nid] = kind
                    break
            else:
                raise IntelligenceError(f"Node {nid} not found in this workspace", 404)
        if from_id == to_id:
            return {"found": True, "hops": 0, "nodes": [await self._node_brief(ws, kinds[from_id], from_id)], "edges": [], "weakest_confidence": None, "exhausted": True}
        prev: Dict[str, Optional[tuple]] = {from_id: None}
        q = deque([(from_id, 0)])
        truncated = False
        found = False
        while q and not found:
            nid, d = q.popleft()
            if d >= max_depth:
                continue
            for r in await self._edges_of(ws, nid, include_rejected, rel_types, min_confidence):
                other = r["target_id"] if r["source_id"] == nid else r["source_id"]
                if other in prev:
                    continue
                if len(prev) >= PATH_MAX_VISITED:
                    truncated = True
                    continue
                prev[other] = (nid, r)
                if other == to_id:
                    found = True
                    break
                q.append((other, d + 1))
        if not found:
            return {"found": False, "hops": None, "nodes": [], "edges": [], "weakest_confidence": None,
                    "exhausted": not truncated and not any(d >= max_depth for _, d in q),
                    "note": f"No path within {max_depth} hops" + (" (search bound reached; a longer path may exist)" if truncated else "") + ". Absence of a path is not proof of no relationship."}
        chain, cur = [], to_id
        while prev[cur] is not None:
            p, r = prev[cur]
            chain.append((cur, r))
            cur = p
        chain.reverse()
        nodes = [await self._node_brief(ws, kinds.get(from_id, "asset"), from_id)]
        edges = []
        for nid, r in chain:
            edges.append({k: r[k] for k in ("rel_id", "rel_type", "source_id", "target_id", "status", "confidence", "first_observed", "last_observed")})
            kind = r["target_kind"] if r["target_id"] == nid else r["source_kind"]
            nodes.append(await self._node_brief(ws, kind, nid))
        return {"found": True, "hops": len(edges), "nodes": nodes, "edges": edges, "weakest_confidence": min(e["confidence"] for e in edges), "exhausted": True}

    async def _node_brief(self, ws: str, kind: str, nid: str) -> Dict[str, Any]:
        if kind == "asset":
            a = await self.db.fetchone("SELECT asset_id, asset_type, display_name, lifecycle_status FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, nid))
            return {"id": nid, "kind": "asset", "type": a["asset_type"], "label": a["display_name"], "status": a["lifecycle_status"]} if a else {"id": nid, "kind": "asset", "label": None}
        f = await self.db.fetchone("SELECT finding_id, title, severity, lifecycle_status FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, nid))
        return {"id": nid, "kind": "finding", "type": "finding", "label": f["title"], "status": f["lifecycle_status"], "severity": f["severity"]} if f else {"id": nid, "kind": "finding", "label": None}

    async def graph_query(self, ws: str, asset_types: Optional[List[str]] = None, rel_types: Optional[List[str]] = None, statuses: Optional[List[str]] = None,
                          min_confidence: float = 0.0, include_findings: bool = True, limit: int = 200) -> Dict[str, Any]:
        """Filtered subgraph: relationships matching the filters (strongest first), with their endpoints. Bounded; `truncated` says so."""
        await self.ensure_schema()
        limit = max(1, min(limit, 500))
        where, p = "workspace_id=? AND status<>'rejected' AND confidence>=?", [ws, float(min_confidence)]
        if rel_types:
            where += f" AND rel_type IN ({','.join('?' * len(rel_types))})"; p += list(rel_types)
        if statuses:
            where += f" AND status IN ({','.join('?' * len(statuses))})"; p += list(statuses)
        if not include_findings:
            where += " AND source_kind='asset' AND target_kind='asset'"
        rows = await self.db.fetchall(f"SELECT * FROM ic_relationships WHERE {where} ORDER BY confidence DESC, last_observed DESC, rel_id LIMIT ?", tuple(p) + (limit + 1,))
        truncated = len(rows) > limit
        rows = rows[:limit]
        nodes: Dict[str, Dict[str, Any]] = {}
        edges = []
        for r in rows:
            ok = True
            for kind, nid in ((r["source_kind"], r["source_id"]), (r["target_kind"], r["target_id"])):
                if nid not in nodes:
                    nodes[nid] = await self._node_brief(ws, kind, nid)
                if nodes[nid].get("label") is None:
                    ok = False
            if not ok:
                continue
            if asset_types and not all(nodes[x["id"]].get("kind") != "asset" or nodes[x["id"]].get("type") in asset_types for x in (nodes[r["source_id"]], nodes[r["target_id"]])):
                continue
            edges.append({k: r[k] for k in ("rel_id", "rel_type", "source_id", "target_id", "status", "confidence", "first_observed", "last_observed")})
        used = {e["source_id"] for e in edges} | {e["target_id"] for e in edges}
        return {"nodes": [n for i, n in nodes.items() if i in used], "edges": edges, "truncated": truncated, "limit": limit}

    async def search_nodes(self, ws: str, q: str, kinds: Optional[List[str]] = None, limit: int = 20) -> List[Dict[str, Any]]:
        """Find graph entry points by identifier/name substring. Uses identifier equality-prefix on canonical keys; never fuzzy-matches."""
        await self.ensure_schema()
        q = (q or "").strip().lower()
        if len(q) < 2:
            raise IntelligenceError("Search text must be at least 2 characters", 422)
        limit = max(1, min(limit, SEARCH_MAX))
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        out: List[Dict[str, Any]] = []
        if not kinds or "asset" in kinds:
            for r in await self.db.fetchall("SELECT asset_id, asset_type, display_name, canonical_key FROM ic_assets WHERE workspace_id=? AND (LOWER(canonical_key) LIKE ? ESCAPE '\\' OR LOWER(display_name) LIKE ? ESCAPE '\\') ORDER BY last_seen DESC LIMIT ?", (ws, like, like, limit)):
                out.append({"id": r["asset_id"], "kind": "asset", "type": r["asset_type"], "label": r["display_name"], "key": r["canonical_key"]})
        if (not kinds or "finding" in kinds) and len(out) < limit:
            for r in await self.db.fetchall("SELECT finding_id, title, severity FROM ic_findings WHERE workspace_id=? AND LOWER(title) LIKE ? ESCAPE '\\' ORDER BY last_seen DESC LIMIT ?", (ws, like, limit - len(out))):
                out.append({"id": r["finding_id"], "kind": "finding", "type": "finding", "label": r["title"], "severity": r["severity"]})
        return out

    async def relationship_history(self, ws: str, rel_id: str) -> Dict[str, Any]:
        """Full provenance of one relationship: the relationship, each observation, and the source record behind it."""
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM ic_relationships WHERE workspace_id=? AND rel_id=?", (ws, rel_id))
        if not r:
            raise IntelligenceError("Relationship not found", 404)
        obs = await self.db.fetchall(
            "SELECT o.obs_id, o.observed_at, o.batch_id, s.source_engine, s.source_table, s.source_id AS source_row_id, s.content_hash AS payload_hash "
            "FROM ic_relationship_observations o JOIN ic_source_records s ON s.source_record_id=o.source_record_id "
            "WHERE o.workspace_id=? AND o.rel_id=? ORDER BY o.observed_at DESC LIMIT 200", (ws, rel_id))
        return {"relationship": r, "observations": obs, "observation_count": len(obs),
                "source": await self._node_brief(ws, r["source_kind"], r["source_id"]), "target": await self._node_brief(ws, r["target_kind"], r["target_id"])}
