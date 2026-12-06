"""Model quality assessment. Every metric is either a REAL number derived from existing data, or
`None` ("UNKNOWN") with an explicit reason in the returned `methodology` dict -- nothing here is a
fabricated or assumed-100% number. See the field-by-field notes below."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.campaigns.governance import Actor
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.graph_scope import scoped_assets
from siorf.reasoning.graph import load_graph

METHODOLOGY_VERSION = "dt-quality-v1"


def _chunks(items: List[str], size: int) -> Any:
    for i in range(0, len(items), size):
        yield items[i:i + size]


class ModelQualityService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, identity_service: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.identity_service = identity_service

    async def _control_coverage(self, ws: str, ids: List[str]) -> Tuple[Optional[float], str]:
        if not ids:
            return None, "no assets are in this twin's scope; nothing to measure control coverage over"
        try:
            covered = set()
            for chunk in _chunks(ids, 500):
                marks = ",".join("?" for _ in chunk)
                rows = await self.db.fetchall(
                    f"SELECT DISTINCT a.asset_id FROM px_control_assets a JOIN px_controls c ON c.control_id=a.control_id "
                    f"WHERE a.workspace_id=? AND c.active=1 AND a.asset_id IN ({marks})", (ws, *chunk))
                covered |= {r["asset_id"] for r in rows}
            pct = round(len(covered) / len(ids) * 100.0, 2)
            return pct, f"{len(covered)}/{len(ids)} in-scope assets have >=1 active security control attached (siorf.purpleops px_control_assets/px_controls join)"
        except Exception as exc:
            return None, f"the Phase 6 control registry (px_controls) is not available in this deployment: {str(exc)[:200]}"

    @staticmethod
    def _evidence_completeness(g: Any, in_scope: Dict[str, Any]) -> Tuple[Optional[float], str]:
        findings = [f for f in g.findings.values() if f["asset_id"] in in_scope]
        if not findings:
            return None, "no findings exist on in-scope assets yet; nothing to measure evidence completeness over"
        with_evidence = sum(1 for f in findings if f["evidence"])
        pct = round(with_evidence / len(findings) * 100.0, 2)
        return pct, f"{with_evidence}/{len(findings)} findings on in-scope assets have >=1 linked evidence item (ic_evidence_links, via siorf.reasoning.graph.load_graph)"

    async def _data_freshness_days(self, ws: str, twin_id: str) -> Tuple[Optional[float], str]:
        r = await self.db.fetchone("SELECT MAX(created_at) AS m FROM dt_snapshots WHERE workspace_id=? AND twin_id=?", (ws, twin_id))
        if not r or r["m"] is None:
            return None, "no snapshot has been taken yet for this twin; nothing to measure freshness against"
        days = round((self._now() - r["m"]) / 86400.0, 3)
        return days, f"days since the most recent dt_snapshots row for this twin (created_at={r['m']})"

    async def _conflicting_observation_rate(self, ws: str, twin_id: str) -> Tuple[Optional[float], str]:
        r = await self.db.fetchone("SELECT conflicts_found, entities_seen FROM dt_sync_jobs WHERE workspace_id=? AND twin_id=? AND status='completed' ORDER BY started_at DESC LIMIT 1", (ws, twin_id))
        if not r or not r["entities_seen"]:
            return None, "no completed sync has run yet for this twin"
        rate = round(r["conflicts_found"] / r["entities_seen"], 4)
        return rate, f"from the most recent completed sync job: {r['conflicts_found']} conflicts / {r['entities_seen']} entities seen"

    async def assess(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        twin = await self.registry.get_twin(ws, twin_id)
        g = await load_graph(self.db, ws, self.identity_service)
        in_scope = scoped_assets(g, twin["asset_scope"])
        ids = list(in_scope)

        control_coverage_pct, control_note = await self._control_coverage(ws, ids)
        evidence_completeness, evidence_note = self._evidence_completeness(g, in_scope)
        data_freshness_days, freshness_note = await self._data_freshness_days(ws, twin_id)
        conflicting_observation_rate, conflict_note = await self._conflicting_observation_rate(ws, twin_id)

        methodology = {
            "asset_inventory_completeness": "UNKNOWN by design: there is no independent expected-asset-population source to compare discovered assets against. Returning None, never a fabricated 100%, just because every discovered asset was imported.",
            "identity_completeness": "UNKNOWN by design, same reasoning as asset_inventory_completeness: no independent expected-identity-population source exists in this platform.",
            "network_topology_completeness": "UNKNOWN by design: network_discovery only confirms what it actually probed; there is no independent 'total topology' to compare against.",
            "control_coverage_pct": control_note,
            "evidence_completeness": evidence_note,
            "data_freshness_days": freshness_note,
            "source_reliability": "not computed: no independent per-source reliability signal exists yet in this platform.",
            "conflicting_observation_rate": conflict_note,
        }
        assessment_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_quality_assessments (assessment_id,twin_id,workspace_id,asset_inventory_completeness,identity_completeness,network_topology_completeness,"
            "control_coverage_pct,evidence_completeness,data_freshness_days,source_reliability,conflicting_observation_rate,methodology_version,computed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (assessment_id, twin_id, ws, None, None, None, control_coverage_pct, evidence_completeness, data_freshness_days, None, conflicting_observation_rate, METHODOLOGY_VERSION, now))
        return {"assessment_id": assessment_id, "twin_id": twin_id, "computed_at": now, "methodology_version": METHODOLOGY_VERSION, "scope_asset_count": len(ids),
                "asset_inventory_completeness": None, "identity_completeness": None, "network_topology_completeness": None,
                "control_coverage_pct": control_coverage_pct, "evidence_completeness": evidence_completeness, "data_freshness_days": data_freshness_days,
                "source_reliability": None, "conflicting_observation_rate": conflicting_observation_rate, "methodology": methodology}

    async def latest(self, ws: str, twin_id: str) -> Optional[Dict[str, Any]]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_quality_assessments WHERE workspace_id=? AND twin_id=? ORDER BY computed_at DESC LIMIT 1", (ws, twin_id))
        return {k: v for k, v in r.items() if k != "workspace_id"} if r else None
