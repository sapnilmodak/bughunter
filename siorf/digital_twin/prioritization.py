"""Remediation prioritization (spec section 25; the `candidates` part of section 32's "Remediation"
route group -- `/remediation/impact` itself belongs to the parallel Stage-2 agent that owns
`siorf.digital_twin.twin_remediation`/`sim_schema`).

This ranks candidates already evaluated into `dt_remediation_impacts` (migration 057,
`siorf.digital_twin.sim_schema`), which is OWNED by that other Stage-2 agent; this module never
builds its own impact model and never invents a field that table doesn't actually have.

Real columns used (confirmed by reading `siorf/digital_twin/sim_schema.py` and
`siorf/digital_twin/twin_remediation.py` once that agent's work landed in this repository):
  - `reduced_exposure_summary` (JSON: `{paths_before, paths_after, eliminated, introduced, method}`) --
    `eliminated` is ALWAYS a real int set by `TwinRemediationImpactService.evaluate()` from
    `ReasoningService.simulate_whatif()`'s actual before/after attack-path counts; never null for a
    legitimately-created row.
  - `confidence` -- a nullable REAL column. As of this writing `TwinRemediationImpactService.evaluate()`
    always stores it as `None` ("not computed: no confidence model exists for remediation impact in
    this platform" -- its own docstring). It is still read here and used whenever it IS present,
    rather than assumed to always be null.
  - `addressed_finding_ids` (JSON list of `ic_findings.finding_id`) -- joined back to `ic_findings` to
    derive a real "how severe are the findings this candidate addresses" factor; this is a genuine
    derived signal, not a fabricated one.

Because this agent ran in parallel with the one that owns `dt_remediation_impacts`, that table might
not have existed at all, or might exist with zero rows for a given twin, at any point in time. Both
are treated the same honest way: `{"status": "insufficient_data", ...}`, never a crash and never a
fabricated ranking. If the real column names ever change, the defensive `try/except` below still
degrades gracefully rather than crashing on an unexpected shape.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import risk_schema as rsch
from siorf.digital_twin.base import DigitalTwinBase

METHODOLOGY_VERSION = "dt-remediation-rank-v1"
SEVERITY_ORDER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEVERITY_NORM = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.05}
_MISSING_TABLE_MARKERS = ("no such table", "does not exist", "undefined table", "unknown table", "no such column")


class RemediationPrioritizationService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in rsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    async def _finding_severities(self, ws: str, finding_ids: List[str]) -> Dict[str, str]:
        if not finding_ids:
            return {}
        marks = ",".join("?" for _ in finding_ids)
        rows = await self.db.fetchall(f"SELECT finding_id, severity FROM ic_findings WHERE workspace_id=? AND finding_id IN ({marks})", (ws, *finding_ids))
        return {r["finding_id"]: r["severity"] for r in rows}

    async def rank(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        try:
            rows = await self.db.fetchall("SELECT * FROM dt_remediation_impacts WHERE workspace_id=? AND twin_id=?", (ws, twin_id))
        except Exception as exc:
            msg = str(exc).lower()
            if any(m in msg for m in _MISSING_TABLE_MARKERS):
                return {"status": "insufficient_data",
                        "reason": "dt_remediation_impacts does not exist in this deployment yet (owned by another Stage-2 agent; not built at the time this ran)"}
            raise

        if not rows:
            return {"status": "insufficient_data", "reason": "dt_remediation_impacts exists but has no rows for this twin yet"}

        candidates, all_finding_ids = [], set()
        for r in rows:
            row = dict(r)
            summary = self.jl(row.get("reduced_exposure_summary"), {}) or {}
            finding_ids = self.jl(row.get("addressed_finding_ids"), []) or []
            all_finding_ids.update(finding_ids)
            candidates.append({
                "impact_id": row["impact_id"], "candidate_description": row.get("candidate_description"),
                "eliminated": summary.get("eliminated"), "introduced": summary.get("introduced") or 0,
                "finding_ids": finding_ids, "confidence": row.get("confidence"),
            })

        usable = [c for c in candidates if isinstance(c["eliminated"], (int, float))]
        if not usable:
            return {"status": "insufficient_data",
                    "reason": "dt_remediation_impacts has rows for this twin, but none has a computed 'eliminated' attack-path count in reduced_exposure_summary yet"}

        sev_by_finding = await self._finding_severities(ws, sorted(all_finding_ids))
        nets = [c["eliminated"] - c["introduced"] for c in usable]
        lo, hi = min(nets), max(nets)

        ranked = []
        for c, net in zip(usable, nets):
            net_norm = 1.0 if hi == lo else (net - lo) / (hi - lo)
            factors = [{
                "factor": "net_attack_path_reduction", "raw_value": net, "normalized": round(net_norm, 4), "weight": 0.5, "missing": 0,
                "basis": "eliminated-minus-introduced attack-path count from this candidate's reduced_exposure_summary (siorf.reasoning.service.ReasoningService.simulate_whatif), min-max normalized across this twin's candidate set",
            }]
            num, den = 0.5 * net_norm, 0.5

            sevs = [sev_by_finding[fid] for fid in c["finding_ids"] if fid in sev_by_finding]
            if sevs:
                worst = max(sevs, key=lambda s: SEVERITY_ORDER.get(s, 0))
                sev_norm = SEVERITY_NORM.get(worst, 0.0)
                factors.append({"factor": "max_addressed_finding_severity", "raw_value": worst, "normalized": sev_norm, "weight": 0.3, "missing": 0,
                                "basis": "highest severity among ic_findings this candidate's addressed_finding_ids actually reference"})
                num += 0.3 * sev_norm
                den += 0.3
            else:
                factors.append({"factor": "max_addressed_finding_severity", "raw_value": None, "normalized": None, "weight": 0.3, "missing": 1,
                                "basis": "no addressed_finding_ids on this row resolve to a known ic_findings row"})

            if c["confidence"] is not None:
                conf_norm = max(0.0, min(1.0, float(c["confidence"])))
                factors.append({"factor": "confidence", "raw_value": c["confidence"], "normalized": conf_norm, "weight": 0.2, "missing": 0,
                                "basis": "confidence value stored on the dt_remediation_impacts row"})
                num += 0.2 * conf_norm
                den += 0.2
            else:
                factors.append({"factor": "confidence", "raw_value": None, "normalized": None, "weight": 0.2, "missing": 1,
                                "basis": "no confidence model is wired into TwinRemediationImpactService.evaluate() yet (documented there as not computed); excluded, never treated as 0"})

            composite = round(100.0 * num / den, 2) if den > 0 else None
            ranked.append({"impact_id_or_description": c["impact_id"], "candidate_description": c["candidate_description"], "score": composite, "factors": factors})

        ranked.sort(key=lambda r: -(r["score"] if r["score"] is not None else -1.0))
        for i, r in enumerate(ranked, start=1):
            r["rank"] = i

        ranking_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_remediation_rankings (ranking_id,workspace_id,twin_id,ranked_items,methodology_version,computed_at,created_by) VALUES (?,?,?,?,?,?,?)",
            (ranking_id, ws, twin_id, self.js(ranked), METHODOLOGY_VERSION, now, actor.user_id),
        )
        return {"status": "ok", "ranking_id": ranking_id, "twin_id": twin_id, "methodology_version": METHODOLOGY_VERSION,
                "ranked_items": ranked, "computed_at": now}

    async def get_ranking(self, ws: str, ranking_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_remediation_rankings WHERE workspace_id=? AND ranking_id=?", (ws, ranking_id))
        if not r:
            raise _err("remediation ranking not found", 404)
        return {**r, "ranked_items": self.jl(r["ranked_items"], [])}
