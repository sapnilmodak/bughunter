"""Blast-radius correlation service: extracts malware behaviors from a completed binary-analysis
result (behaviors.py) and reuses the existing Phase-3 attack-path reasoning engine
(ReasoningService.analyze_attack_paths) to compute what an attacker/malware could actually reach
from a target asset in this org's real identity/attack graph. No new path-finding algorithm is
implemented here -- `correlate()` is a thin orchestration layer in front of the existing engine."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.blast_radius import schema as sch
from siorf.blast_radius.behaviors import extract_behaviors
from siorf.intelligence.errors import IntelligenceError
from siorf.reasoning.service import ReasoningService

# Behavior kinds that imply the attacker could plausibly use harvested credentials to move
# through the identity graph -- these drive the "privileged_identity" goal.
_CREDENTIAL_KINDS = ("credential_access_attempt",)
# Behavior kinds that imply the attacker is trying to reach/affect other assets (network,
# persistence, process injection, sensitive-file writes) -- these drive the "critical_asset" goal.
_ASSET_IMPACT_KINDS = ("network_connect", "persistence_write", "privilege_escalation_attempt", "file_write_sensitive")


def _j(o: Any) -> str:
    return json.dumps(o, default=str, sort_keys=True)


def _l(s: Optional[str], d: Any = None) -> Any:
    return json.loads(s) if s else d


def _goals_from_behaviors(behaviors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Translate extracted behavior kinds into the Entry/Goal shapes `analyze_attack_paths` already
    expects (see siorf/api/routers/reasoning.py's Goal model and GOAL_TYPES in siorf/reasoning/service.py).
    Always returns at least one goal so the reasoning call is never empty."""
    kinds = {b.get("kind") for b in behaviors}
    goals: List[Dict[str, Any]] = []

    def add(goal: Dict[str, Any]) -> None:
        if goal not in goals:
            goals.append(goal)

    if kinds & set(_CREDENTIAL_KINDS):
        add({"type": "privileged_identity"})
    if kinds & set(_ASSET_IMPACT_KINDS):
        add({"type": "critical_asset"})
    if not goals:
        # Fallback: every other kind we extract (process_exec, crash_dos, ...) still means the
        # sample ran something on the asset, so ask the engine what else that asset can reach.
        add({"type": "critical_asset"})
    return goals


class BlastRadiusService(ReasoningService):
    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await super().ensure_schema()
        for stmt in sch.DDL:
            await self.db.execute(stmt)

    async def correlate(self, ws: str, binary_analysis_id: str, asset_id: str, binary_analysis_result: Dict[str, Any], actor: str) -> Dict[str, Any]:
        await self.ensure_schema()
        behaviors = extract_behaviors(binary_analysis_result)
        cid, now = str(uuid.uuid4()), time.time()
        entry = {"type": "asset", "id": asset_id}
        analysis_id: Optional[str] = None

        if not behaviors:
            status = "no_behaviors"
            summary: Dict[str, Any] = {
                "note": "No recognizable malware behaviors were extracted from this binary-analysis result; "
                        "this is the expected, honest outcome for a benign or undetermined sample. No attack-path "
                        "analysis was run.",
                "behaviors": 0,
            }
        else:
            goals = _goals_from_behaviors(behaviors)
            analysis_result = await self.analyze_attack_paths(ws, entry, goals, None, actor)
            analysis_id = analysis_result["analysis_id"]
            status = "completed"
            summary = {
                "behaviors": len(behaviors),
                "behavior_kinds": sorted({b["kind"] for b in behaviors}),
                "goals": goals,
                "paths_found": analysis_result.get("paths", 0),
            }

        async with self.db.transaction():
            await self.db.execute(
                "INSERT INTO bz_correlations (correlation_id,workspace_id,binary_analysis_id,asset_id,entry_type,analysis_id,status,summary,created_by,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (cid, ws, binary_analysis_id, asset_id, entry["type"], analysis_id, status, _j(summary), actor, now),
            )
            for b in behaviors:
                await self.db.execute(
                    "INSERT INTO bz_behaviors (behavior_id,workspace_id,correlation_id,source,kind,mitre_technique,severity,detail,created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()), ws, cid, b["source"], b["kind"], b["mitre_technique"], b["severity"], _j(b["detail"]), now),
                )
        await self._audit(actor, "blast_radius.correlate", {
            "workspace_id": ws, "correlation_id": cid, "binary_analysis_id": binary_analysis_id, "asset_id": asset_id,
            "behaviors": len(behaviors), "analysis_id": analysis_id, "status": status,
        })
        return await self.get_correlation(ws, cid)

    async def get_correlation(self, ws: str, correlation_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        row = await self.db.fetchone("SELECT * FROM bz_correlations WHERE workspace_id=? AND correlation_id=?", (ws, correlation_id))
        if not row:
            raise IntelligenceError("Correlation not found", 404)
        behaviors = await self.db.fetchall(
            "SELECT behavior_id, source, kind, mitre_technique, severity, detail, created_at FROM bz_behaviors WHERE workspace_id=? AND correlation_id=? ORDER BY created_at",
            (ws, correlation_id),
        )
        return {**row, "summary": _l(row["summary"]), "behaviors": [{**b, "detail": _l(b["detail"])} for b in behaviors]}

    async def list_correlations(self, ws: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall(
            "SELECT correlation_id, binary_analysis_id, asset_id, entry_type, analysis_id, status, summary, created_by, created_at "
            "FROM bz_correlations WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?",
            (ws, max(1, min(limit, 100))),
        )
        return [{**r, "summary": _l(r["summary"])} for r in rows]
