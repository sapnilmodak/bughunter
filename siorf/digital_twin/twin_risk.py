"""Twin-scoped predictive risk assessment and trends (Phase 7 Stage 2, spec section 18 + the "Risk
Intelligence" routes of section 32).

This module does NOT build a second scoring engine. It reuses `siorf.intelligence.risk.score_factors`
(and `validate_policy`) directly for the arithmetic -- the exact same completeness-aware,
missing-is-excluded-not-zero, per-factor-explainable methodology Phase 1 already uses for
findings/assets. What is new here is only the twin-scoped `raw` facts fed into it:

  TWIN_RISK_POLICY (methodology_version "dt-risk-v1") is a NEW policy definition, separate from
  Phase 1's `POLICY_V1` (that one is finding-centric: severity/verification/confidence/cvss/...).
  This one scores a twin-scoped ENTITY directly from:
    - max_open_finding_severity: the worst severity among the entity's own open/active findings
      (`ic_findings`, same INACTIVE lifecycle exclusion Phase 1 uses).
    - finding_breadth: how many open findings the entity has (breadth of exposure).
    - asset_criticality: `ic_assets.criticality`, the analyst-set business criticality.
    - control_coverage_gap: 100 minus the Phase 6 active-control coverage pct for the entity, using
      the EXACT SAME `px_control_assets`/`px_controls` join
      `siorf.digital_twin.quality.ModelQualityService._control_coverage` already implements (reused
      via composition, not re-queried a second way).
  It still goes through `siorf.intelligence.risk.validate_policy`/`score_factors`, so it keeps the
  same guarantees: a missing input is excluded (never treated as 0 or 100), and `completeness` says
  how much of the policy's weight was actually backed by evidence.

Supported entity_kind: 'asset' only, for now. Stage 1 has no business-service table yet (a different
Stage-2 agent, running in parallel, owns that surface) and no identity-level risk facts are wired here.
Requesting entity_kind in ('identity', 'business_service') raises a clear 422 rather than fabricating
a score for data that doesn't exist in this deployment yet.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import risk_schema as rsch
from siorf.digital_twin.base import DigitalTwinBase
from siorf.intelligence import normalize as nz
from siorf.intelligence.risk import score_factors, validate_policy

METHODOLOGY_VERSION = "dt-risk-v1"
TRENDS_MIN_SAMPLES = 2  # a "trend" needs at least two points to show a direction; one point is just a score, not a trend.
INACTIVE_FINDING = ("closed", "false_positive", "accepted_risk", "remediated")
SUPPORTED_ENTITY_KINDS = ("asset",)

TWIN_RISK_POLICY: Dict[str, Any] = {
    "factors": {
        "max_open_finding_severity": {
            "weight": 0.40, "map": {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.05},
            "basis": "highest severity among this asset's open/active findings (ic_findings, excluding closed/false_positive/accepted_risk/remediated); missing if the asset has no open findings",
        },
        "finding_breadth": {
            "weight": 0.15, "scale": 10.0,
            "basis": "count of this asset's open findings, divided by 10 and capped at 1.0 (more concurrent open findings means broader exposure); 0 open findings is a real value, never treated as missing",
        },
        "asset_criticality": {
            "weight": 0.25, "map": {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25},
            "basis": "ic_assets.criticality, the analyst-set business criticality of the asset; missing until an analyst sets it",
        },
        "control_coverage_gap": {
            "weight": 0.20, "scale": 100.0,
            "basis": "100 minus the Phase 6 active-control coverage pct for this asset, via the same px_control_assets/px_controls join siorf.digital_twin.quality.ModelQualityService._control_coverage already uses; missing if the control registry itself is unavailable in this deployment",
        },
    },
    "levels": [{"min": 80, "level": "critical"}, {"min": 60, "level": "high"}, {"min": 40, "level": "medium"}, {"min": 20, "level": "low"}, {"min": 0, "level": "info"}],
    "min_completeness_for_final": 0.5,
    "asset": {"method": "dt_risk_v1_single_entity", "uplift_per_extra_finding": 0, "uplift_cap": 0},
    "not_modelled": ["dependency/business-service impact (no business-service table exists in this deployment yet)", "exploit-in-the-wild feeds"],
}
validate_policy(TWIN_RISK_POLICY)
POLICY_DIGEST = nz.content_hash(TWIN_RISK_POLICY)


class TwinRiskService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, quality: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry
        self.quality = quality  # ModelQualityService: reused for the exact control-coverage join, never re-implemented here

    async def ensure_schema(self) -> None:
        # NOT the inherited DigitalTwinBase.ensure_schema(): that default creates Stage 1's
        # siorf.digital_twin.schema.TABLES (dt_models/dt_sync_jobs/...), which this service doesn't
        # own. This service's tables are risk_schema.TABLES (dt_risk_assessments and friends).
        if self._ready:
            return
        for stmt in rsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    async def _asset_raw(self, ws: str, asset_id: str) -> tuple:
        asset = await self.db.fetchone("SELECT asset_id, criticality FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not asset:
            raise _err("asset not found in this workspace", 404)
        findings = await self.db.fetchall("SELECT severity, lifecycle_status FROM ic_findings WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        open_findings = [f for f in findings if f["lifecycle_status"] not in INACTIVE_FINDING]
        sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        sev_values = [f["severity"] for f in open_findings if f["severity"] in sev_order]
        max_sev = max(sev_values, key=lambda s: sev_order[s]) if sev_values else None
        control_pct, control_note = await self.quality._control_coverage(ws, [asset_id])
        raw = {
            "max_open_finding_severity": max_sev,
            "finding_breadth": len(open_findings),
            "asset_criticality": asset["criticality"],
            "control_coverage_gap": (100.0 - control_pct) if control_pct is not None else None,
        }
        return raw, control_note

    async def assess(self, ws: str, actor: Actor, twin_id: str, entity_kind: str, entity_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if entity_kind not in SUPPORTED_ENTITY_KINDS:
            raise _err(
                f"entity_kind '{entity_kind}' is not supported yet: Stage 2 only has real twin-scoped risk facts wired for "
                f"{list(SUPPORTED_ENTITY_KINDS)} (no business-service table exists in this deployment, and no identity-level risk facts are wired here)",
                422,
            )
        await self.registry.get_twin(ws, twin_id)  # 404s if the twin doesn't exist / isn't in this workspace
        raw, control_note = await self._asset_raw(ws, entity_id)
        calc = score_factors(TWIN_RISK_POLICY, raw)
        risk_id, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_risk_assessments (risk_id,workspace_id,twin_id,entity_kind,entity_id,score,level,factors,methodology_version,policy_digest,computed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (risk_id, ws, twin_id, entity_kind, entity_id, calc["score"], calc["level"], self.js(calc["rows"]), METHODOLOGY_VERSION, POLICY_DIGEST, now),
        )
        return {
            "risk_id": risk_id, "twin_id": twin_id, "entity_kind": entity_kind, "entity_id": entity_id,
            "score": calc["score"], "level": calc["level"], "completeness": calc["completeness"],
            "factors": calc["rows"], "methodology_version": METHODOLOGY_VERSION, "policy_digest": POLICY_DIGEST,
            "control_coverage_note": control_note, "computed_at": now,
        }

    async def latest(self, ws: str, twin_id: str, entity_kind: str, entity_id: str) -> Optional[Dict[str, Any]]:
        await self.ensure_schema()
        r = await self.db.fetchone(
            "SELECT * FROM dt_risk_assessments WHERE workspace_id=? AND twin_id=? AND entity_kind=? AND entity_id=? ORDER BY computed_at DESC LIMIT 1",
            (ws, twin_id, entity_kind, entity_id),
        )
        if not r:
            return None
        return {**r, "factors": self.jl(r["factors"], [])}

    async def trends(self, ws: str, twin_id: str, limit: int = 50) -> Dict[str, Any]:
        """A real query over this twin's `dt_risk_assessments` history, ordered by time. This is a
        mixed series across whatever entities have been assessed under this twin -- there is no
        single aggregation rule yet for "the twin's overall risk" (that would be a new design
        decision, not something Stage 1/2 define) -- documented plainly, not hidden. Fewer than
        TRENDS_MIN_SAMPLES (2) real scored rows -> insufficient_data: a single point cannot show a
        trend."""
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        rows = await self.db.fetchall(
            "SELECT computed_at, entity_kind, entity_id, score, level FROM dt_risk_assessments WHERE workspace_id=? AND twin_id=? AND score IS NOT NULL ORDER BY computed_at ASC LIMIT ?",
            (ws, twin_id, max(1, min(limit, 500))),
        )
        if len(rows) < TRENDS_MIN_SAMPLES:
            return {
                "status": "insufficient_data", "sample_count": len(rows), "minimum_required": TRENDS_MIN_SAMPLES,
                "reason": "fewer than 2 scored dt_risk_assessments rows exist for this twin; a single point cannot show a trend",
            }
        first, last = rows[0]["score"], rows[-1]["score"]
        return {
            "status": "ok", "sample_count": len(rows), "series": rows, "delta": round(last - first, 2),
            "direction": "up" if last > first else ("down" if last < first else "flat"),
        }


class RiskIntelligence(DigitalTwinBase):
    """Stage-2 risk-intelligence bundle. `DigitalTwinPlatform` attaches exactly ONE new attribute for
    this agent's scope (per the parallel-work constraint: each of the three Stage-2 agents gets one
    attribute-attachment line in `platform.py`'s constructor); the individual services underneath are
    reached as `platform.risk_intel.risk`, `.propagation`, `.prioritization`, `.forecasting`."""

    def __init__(self, db: Any, registry: Any, quality: Any, identity_service: Any, clock: Any = time.time):
        super().__init__(db, clock)
        from siorf.digital_twin.forecasting import SecurityForecastingService
        from siorf.digital_twin.prioritization import RemediationPrioritizationService
        from siorf.digital_twin.propagation import RiskPropagationService

        self.risk = TwinRiskService(db, registry, quality, clock)
        self.propagation = RiskPropagationService(db, registry, self.risk, identity_service, clock)
        self.prioritization = RemediationPrioritizationService(db, registry, clock)
        self.forecasting = SecurityForecastingService(db, registry, self.risk, clock)

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in rsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True
