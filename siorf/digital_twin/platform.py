"""Composition of the Digital Twin Stage-1 services over one database handle. Mirrors
`siorf.purpleops.platform.PurplePlatform`'s exact pattern: one object owns the shared `db`/clock,
constructs (or accepts already-built) the services it depends on, and exposes each as a plain
attribute.

Extension point for LATER Phase 7 stages (business-service modeling, blast-radius/simulation
extensions, risk propagation, forecasting, AI assistant, frontend wiring): those stages attach their
OWN services onto THIS SAME `DigitalTwinPlatform` instance as new attributes (e.g.
`platform.business = BusinessServiceModel(db, platform.registry, ...)`), the same way
`PurplePlatform` grows new attributes increment by increment in `siorf/purpleops/platform.py`. Do
not construct a second platform object for a later stage -- extend this one, sharing its `db`/clock
and its already-built `.registry`/`.sync`/`.quality`/`.snapshots` services rather than re-querying or
re-deriving twin state.

Attributes:
  .registry   TwinRegistry        -- the `dt_models` CRUD surface
  .sync       TwinSyncService     -- `dt_sync_jobs` / `dt_sync_conflicts`
  .quality    ModelQualityService -- `dt_quality_assessments`
  .snapshots  TwinSnapshotService -- `dt_snapshots` (wraps `rs_graphs` via `.reasoning`)
  .reasoning  ReasoningService    -- the Phase 3 service this platform reuses for graph load/snapshot
"""
from __future__ import annotations

from typing import Any

from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.quality import ModelQualityService
from siorf.digital_twin.registry import TwinRegistry
from siorf.digital_twin.simulation import DigitalTwinSimulationStage
from siorf.digital_twin.snapshot import TwinSnapshotService
from siorf.digital_twin.sync import TwinSyncService


class DigitalTwinPlatform(DigitalTwinBase):
    def __init__(self, db: Any, reasoning: Any = None, clock: Any = None):
        kw = {"clock": clock} if clock else {}
        super().__init__(db, **kw)
        if reasoning is None:
            from siorf.reasoning.service import ReasoningService
            reasoning = ReasoningService(db)
        self.reasoning = reasoning
        self.registry = TwinRegistry(db, **kw)
        self.sync = TwinSyncService(db, self.registry, self.reasoning, **kw)
        self.quality = ModelQualityService(db, self.registry, self.reasoning, **kw)
        self.snapshots = TwinSnapshotService(db, self.registry, self.reasoning, self.quality, **kw)
        self.sim_stage = DigitalTwinSimulationStage(db, self, **kw)  # Phase 7 Stage 2: blast radius / simulation / remediation impact (siorf.digital_twin.simulation)
        from siorf.digital_twin.business import BusinessServiceModel
        from siorf.digital_twin.critical_assets import CriticalAssetService
        from siorf.digital_twin.exposure import ExposureAnalysisService
        self.business = BusinessServiceModel(db, self.registry, **kw)              # Phase 7 Stage 2: business service / dependency model (siorf.digital_twin.business)
        self.critical_assets = CriticalAssetService(db, self.registry, self.business, self.quality, **kw)  # siorf.digital_twin.critical_assets
        self.exposure = ExposureAnalysisService(db, self.registry, self.reasoning, self.quality, **kw)      # siorf.digital_twin.exposure
        from siorf.digital_twin.twin_risk import RiskIntelligence
        self.risk_intel = RiskIntelligence(db, self.registry, self.quality, self.reasoning, **kw)  # Phase 7 Stage 2: predictive risk / propagation / remediation prioritization / forecasting (siorf.digital_twin.twin_risk, .propagation, .prioritization, .forecasting)
        from siorf.digital_twin.evidence_link import DigitalTwinKnowledgeStage
        self.knowledge = DigitalTwinKnowledgeStage(db, self, **kw)  # Phase 7 Stage 3: evidence integration / AI assistant / reporting (siorf.digital_twin.evidence_link, .ai_assistant, .reporting)

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.reasoning.ensure_schema()
        from siorf.digital_twin import schema as sch
        for stmt in sch.TABLES:
            await self.db.execute(stmt)
        self._ready = True
