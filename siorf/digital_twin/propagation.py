"""Bounded risk propagation over the existing asset graph (spec section 21). Reuses
`siorf.reasoning.graph.load_graph`/`UnifiedGraph` directly for the graph itself -- no second graph
loader is built here -- and reuses `TwinRiskService.assess` for the source entity's starting score, so
this module never invents its own scoring formula either.

Traversal direction: `ic_relationships` edges (`UnifiedGraph.rels`) are followed as UNDIRECTED
connections. A recorded relationship direction (e.g. DEPLOYED_ON, RUNS_AS) encodes how the data was
OBSERVED, not which way security impact flows: compromising the host of a DEPLOYED_ON edge affects the
guest, and compromising the guest can affect the host too. (This is a different, narrower question
than `siorf.identity.analysis.GraphView`'s directed traversal, which models effective PERMISSION
reachability, not generic blast radius -- that is intentionally left alone.)

No-double-counting rule (the spec's explicit "prevent double-counting when multiple relationships
lead to the same affected entity"): we use ONE global `visited` map (entity_id -> shortest hop
distance) per traversal, not a per-path visited set. A node is first visited at its SHORTEST hop
distance by construction of BFS. Since `propagated_score = source_score * attenuation_factor ** hop`
is monotonically non-increasing in hop (0 < attenuation_factor <= 1), the shortest hop distance always
yields the HIGHEST score that node could receive from this source -- so "first-visit-wins, at the
shortest hop" IS the max-merge rule; an entity reached by two converging paths gets the score for
whichever path is shortest (or the shared distance, if tied), NEVER the sum of both paths'
contributions. `paths_contributing` records every DISTINCT immediate predecessor that reaches the node
at that same shortest hop distance (deduplicated by predecessor id, not by raw path), so the record is
honest about convergence without inflating the score. This is proven in
`tests/digital_twin/test_propagation.py::test_two_paths_converge_without_double_counting`.

Cycle detection: the same global (not per-path) `visited` map is what keeps a cyclic graph's traversal
finite, and `max_hops` additionally bounds how deep it goes regardless. `cycles_detected` counts the
non-tree edges encountered during the BFS: an edge whose target is already visited and is NOT simply
the direct parent edge that discovered the current node (that trivial mirror of the tree edge is
excluded, since every undirected tree edge would otherwise flag itself). Any other edge into an
already-visited node means the reached subgraph contains a cycle (an undirected graph has exactly
`|edges| - |nodes| + |components|` independent cycles; each non-tree edge beyond the spanning tree
corresponds to one of them). A single physical edge can be counted from both of its endpoints if both
get explored within `max_hops`, so this is a cycle-PRESENCE signal / upper bound, not a minimal
cycle-basis count -- documented here rather than oversold as exact.
"""
from __future__ import annotations

import time
import uuid
from collections import deque
from typing import Any, Dict, List, Set, Tuple

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import risk_schema as rsch
from siorf.digital_twin.base import DigitalTwinBase
from siorf.reasoning.graph import load_graph

MAX_HOPS_CAP = 10
MIN_ATTENUATION, MAX_ATTENUATION = 0.01, 1.0
SUPPORTED_SOURCE_KINDS = ("asset",)  # UnifiedGraph.rels only connects 'asset' entities today


class RiskPropagationService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, risk_service: Any, identity_service: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.risk_service = risk_service          # TwinRiskService: supplies the source entity's current score (never re-derived here)
        self.identity_service = identity_service  # passed through to load_graph, same dependency shape as sync.py/quality.py

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in rsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    @staticmethod
    def _adjacency(rels: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        adj: Dict[str, List[str]] = {}
        for r in rels:
            adj.setdefault(r["source_id"], []).append(r["target_id"])
            adj.setdefault(r["target_id"], []).append(r["source_id"])
        return adj

    async def propagate(self, ws: str, actor: Actor, twin_id: str, source_entity_kind: str, source_entity_id: str,
                         attenuation_factor: float = 0.5, max_hops: int = 3) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        if not (MIN_ATTENUATION <= attenuation_factor <= MAX_ATTENUATION):
            raise _err(f"attenuation_factor must be between {MIN_ATTENUATION} and {MAX_ATTENUATION}", 422)
        max_hops = max(1, min(int(max_hops), MAX_HOPS_CAP))

        if source_entity_kind not in SUPPORTED_SOURCE_KINDS:
            return {"status": "insufficient_data",
                    "reason": f"entity_kind '{source_entity_kind}' has no edges in the asset relationship graph this propagation traverses"}

        source_assessment = await self.risk_service.assess(ws, actor, twin_id, source_entity_kind, source_entity_id)
        source_score = source_assessment["score"]
        if source_score is None:
            return {"status": "insufficient_data", "reason": "the source entity has no scorable risk factors yet (score_factors returned no score)"}

        g = await load_graph(self.db, ws, self.identity_service)
        if source_entity_id not in g.assets:
            raise _err("source entity not found in this workspace's asset graph", 404)
        adj = self._adjacency(g.rels)

        visited: Dict[str, int] = {source_entity_id: 0}
        parent: Dict[str, str] = {}
        contributing: Dict[str, Set[str]] = {}
        cycles_detected = 0
        frontier: deque = deque([source_entity_id])

        while frontier:
            u = frontier.popleft()
            hop_u = visited[u]
            if hop_u >= max_hops:
                continue
            for v in adj.get(u, []):
                if v == u:
                    cycles_detected += 1  # self-loop relationship row
                    continue
                if v not in visited:
                    visited[v] = hop_u + 1
                    parent[v] = u
                    contributing[v] = {u}
                    frontier.append(v)
                    continue
                if parent.get(u) == v:
                    continue  # trivial reverse of the tree edge that discovered u -- not a cycle, not a second path
                cycles_detected += 1
                if visited[v] == hop_u + 1:
                    contributing[v].add(u)  # another shortest-distance path into v: dedup by predecessor id, score is not re-added

        results = []
        for eid, hop in visited.items():
            if eid == source_entity_id:
                continue
            propagated_score = round(source_score * (attenuation_factor ** hop), 4)
            results.append({
                "entity_kind": "asset", "entity_id": eid, "propagated_score": propagated_score,
                "hop_distance": hop, "paths_contributing": sorted(contributing.get(eid, set())),
            })
        results.sort(key=lambda r: (-r["propagated_score"], r["hop_distance"], r["entity_id"]))

        run_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_risk_propagation_runs (run_id,workspace_id,twin_id,source_entity_kind,source_entity_id,attenuation_factor,max_hops,results,cycles_detected,computed_at,created_by) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, ws, twin_id, source_entity_kind, source_entity_id, attenuation_factor, max_hops, self.js(results), cycles_detected, now, actor.user_id),
        )
        return {
            "status": "ok", "run_id": run_id, "twin_id": twin_id, "source_entity_kind": source_entity_kind, "source_entity_id": source_entity_id,
            "source_score": source_score, "attenuation_factor": attenuation_factor, "max_hops": max_hops,
            "results": results, "cycles_detected": cycles_detected, "computed_at": now,
        }

    async def get_run(self, ws: str, run_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_risk_propagation_runs WHERE workspace_id=? AND run_id=?", (ws, run_id))
        if not r:
            raise _err("propagation run not found", 404)
        return {**r, "results": self.jl(r["results"], [])}

    async def list_runs(self, ws: str, twin_id: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT run_id, source_entity_kind, source_entity_id, attenuation_factor, max_hops, cycles_detected, computed_at, created_by FROM dt_risk_propagation_runs "
            "WHERE workspace_id=? AND twin_id=? ORDER BY computed_at DESC LIMIT ?", (ws, twin_id, max(1, min(limit, 100))),
        )
        return [dict(r) for r in rows]
