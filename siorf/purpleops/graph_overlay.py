"""Defensive-coverage overlay on Phase 2/3 attack paths and assets. Read-only: the graph is not modified, and a path is never reported as impossible because a rule or a control exists."""
from __future__ import annotations

from typing import Any, Dict, List

from siorf.purpleops.base import PXBase

PATH_CLASSES = ("detection_gap", "insufficient_telemetry", "unknown_coverage", "requires_assessment", "validated_coverage")
TELEMETRY_DAYS = 30


class GraphOverlay(PXBase):
    def __init__(self, db: Any, reasoning: Any, coverage: Any, **kw: Any):
        super().__init__(db, **kw)
        self.reasoning, self.coverage = reasoning, coverage

    async def asset(self, ws: str, asset_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        since = self._now() - TELEMETRY_DAYS * 86400
        controls = await self.db.fetchall("SELECT c.control_id, c.name, c.category, c.health_status, c.integration_status FROM px_control_assets a JOIN px_controls c ON c.control_id=a.control_id WHERE a.workspace_id=? AND a.asset_id=? AND c.active=1", (ws, asset_id))
        telemetry = await self.db.fetchall("SELECT category, COUNT(*) AS events, MAX(event_time) AS latest FROM px_events WHERE workspace_id=? AND asset_id=? AND ingested_at>=? GROUP BY category", (ws, asset_id, since))
        vals = await self.db.fetchall("SELECT validation_id, scenario_key, technique_ids, telemetry_status, detection_status, prevention_status, response_status, ended_at, evidence_artifact_id FROM px_validations WHERE workspace_id=? AND asset_id=? AND execution_status='COMPLETED' ORDER BY ended_at DESC LIMIT 200", (ws, asset_id))
        gaps = await self.db.fetchall("SELECT gap_id, category, technique_id, severity, status FROM px_gaps WHERE workspace_id=? AND asset_id=? AND status NOT IN ('verified_fixed','closed','dismissed')", (ws, asset_id))
        return {"asset_id": asset_id, "controls": controls, "telemetry_last_30_days": telemetry, "validations": [{**v, "technique_ids": self.jl(v["technique_ids"], [])} for v in vals], "open_gaps": gaps}

    async def path(self, ws: str, analysis_id: str, path_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        path = await self.reasoning.get_path(ws, analysis_id, path_id)          # 404 for other tenants happens here
        steps: List[Dict[str, Any]] = []
        cache: Dict[str, Dict[str, Any]] = {}
        known = {r["asset_id"] for r in await self.db.fetchall("SELECT asset_id FROM ic_assets WHERE workspace_id=? LIMIT 100000", (ws,))}
        for s in path["steps"]:
            asset_id = next((str(x) for x in (s["to"]["state"][-1], s["from"]["state"][-1]) if str(x) in known), None)
            techniques = list(s.get("techniques") or [])
            if asset_id and asset_id not in cache:
                cache[asset_id] = await self.asset(ws, asset_id)
            info = cache.get(asset_id or "")
            cov = []
            if techniques:
                c = await self.coverage._context(ws, {"asset_id": asset_id} if asset_id else {})
                cov = [self.coverage._technique(t, c) for t in techniques]
            gaps = [g for g in (info or {}).get("open_gaps", []) if not techniques or g["technique_id"] in techniques]
            statuses = {x["status"] for x in cov}
            if gaps or "VALIDATION_FAILED" in statuses:
                cls = "detection_gap"
            elif not asset_id or not techniques:
                cls = "unknown_coverage"                                      # nothing to attach evidence to
            elif "NO_TELEMETRY" in statuses or not info["telemetry_last_30_days"]:
                cls = "insufficient_telemetry"
            elif statuses <= {"DETECTION_VALIDATED", "PREVENTION_VALIDATED"}:
                cls = "validated_coverage"
            else:
                cls = "requires_assessment"
            steps.append({"index": s["index"], "label": s["label"], "asset_id": asset_id, "techniques": [{"technique_id": x["technique_id"], "status": x["status"]} for x in cov], "classification": cls,
                          "controls": (info or {}).get("controls", []), "open_gaps": gaps, "telemetry": (info or {}).get("telemetry_last_30_days", []),
                          "validations": [v["validation_id"] for v in (info or {}).get("validations", []) if set(v["technique_ids"]) & set(techniques)]})
        overall = next((c for c in PATH_CLASSES if any(s["classification"] == c for s in steps)), "unknown_coverage")
        return {"analysis_id": analysis_id, "path_id": path_id, "classification": overall, "steps": steps,
                "note": "defensive coverage does not make a path impossible; 'validated_coverage' means every step has recent evidence of detection or prevention on that asset"}

    async def analysis(self, ws: str, analysis_id: str, limit: int = 50) -> Dict[str, Any]:
        listed = await self.reasoning.list_paths(ws, analysis_id, limit=min(max(limit, 1), 100))
        items = []
        for p in listed["items"]:
            o = await self.path(ws, analysis_id, p["path_id"])
            items.append({"path_id": p["path_id"], "entry": p["entry"], "goal": p["goal"], "score": p["score"], "classification": o["classification"]})
        return {"analysis_id": analysis_id, "total_paths": listed["total"], "classified": len(items), "items": items, "counts": {c: sum(i["classification"] == c for i in items) for c in PATH_CLASSES}}
