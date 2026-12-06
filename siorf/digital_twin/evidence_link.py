"""Twin evidence integration (spec sections 23/30 -- Twin Evidence Service / Phase 4E evidence
integration). THIN linking layer only: it associates a Twin artifact (a snapshot, an exposure, a risk
assessment, a simulation result, a blast-radius assessment) with an evidence reference, the same
by-value convention `siorf.digital_twin.business.BusinessServiceModel.add_dependency` already uses for
`dt_dependencies.evidence_ref`. It does NOT reimplement `siorf.evidence_intel`'s signing, custody
ledger or manifest store (that module is read-only for this stage) -- `evidence_ref` is stored and
returned as an opaque string, never re-validated against the evidence_intel store itself.

What IS verified before a link is accepted: that `artifact_id` actually names a REAL row of
`artifact_kind`, in this workspace, belonging to this twin. A caller cannot link evidence to a
fabricated id -- see `_ARTIFACT_TABLES` and `_verify_artifact`.

`is_analytical_output` encodes the spec's "simulation-generated artifacts must be explicitly labeled
as analytical outputs, not original observed security evidence" requirement explicitly, as a real
column, rather than leaving it implicit:
  - snapshot: False (an `rs_graphs`-backed capture of OBSERVED asset/relationship state).
  - exposure: False (a `dt_exposures` row is built from real `ic_findings`/`px_control_assets`/
    identity-privilege evidence -- see `siorf.digital_twin.exposure`'s own docstring; every exposure
    already carries >=1 real `evidence_refs` entry).
  - risk_assessment: True (a `dt_risk_assessments` score is a MODELED composite over several factors,
    not a directly observed fact).
  - simulation_result: True (a `dt_simulation_jobs` result is, by definition, hypothetical --
    `siorf.digital_twin.simulation`'s own `DISCLAIMER`: "All results are hypothetical until actual
    remediation and retest").
  - blast_radius_assessment: True (a `dt_blast_radius_assessments` row is a reachability PROJECTION
    over the graph, not a directly observed compromise).
The caller still supplies `is_analytical_output` explicitly (never silently overridden), but a value
that contradicts the artifact kind's own nature above is rejected with a clear 422 -- this stage will
not let an analyst mislabel a simulation result as "real observed evidence" by mistake.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import evidence_schema as esch
from siorf.digital_twin.base import DigitalTwinBase

ARTIFACT_KINDS = ("snapshot", "exposure", "risk_assessment", "simulation_result", "blast_radius_assessment")

# artifact_kind -> (table, primary_key_column, expected is_analytical_output)
_ARTIFACT_TABLES: Dict[str, tuple] = {
    "snapshot": ("dt_snapshots", "dt_snapshot_id", False),
    "exposure": ("dt_exposures", "exposure_id", False),
    "risk_assessment": ("dt_risk_assessments", "risk_id", True),
    "simulation_result": ("dt_simulation_jobs", "job_id", True),
    "blast_radius_assessment": ("dt_blast_radius_assessments", "assessment_id", True),
}
EVIDENCE_REF_MAX, LABEL_MAX = 500, 300


class TwinEvidenceService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.registry = registry

    async def ensure_schema(self) -> None:
        # Stage 1's dt_models (needed by the FK) is ensured by self.registry.get_twin() on every
        # call below, the same division of responsibility siorf.digital_twin.twin_risk.TwinRiskService
        # already uses: this service only owns its own tables.
        if self._ready:
            return
        for stmt in esch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["is_analytical_output"] = bool(r["is_analytical_output"])
        return out

    async def _verify_artifact(self, ws: str, twin_id: str, artifact_kind: str, artifact_id: str) -> None:
        table, pk, expected_analytical = _ARTIFACT_TABLES[artifact_kind]
        row = await self.db.fetchone(f"SELECT 1 AS x FROM {table} WHERE workspace_id=? AND twin_id=? AND {pk}=?", (ws, twin_id, artifact_id))
        if not row:
            raise _err(f"artifact_kind='{artifact_kind}' artifact_id={artifact_id!r} does not exist in this twin's {table}; cannot link evidence to a fabricated id", 422)

    async def link(self, ws: str, actor: Actor, twin_id: str, artifact_kind: str, artifact_id: str, evidence_ref: str,
                    is_analytical_output: bool, label: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)  # 404s if the twin doesn't exist / isn't in this workspace
        if artifact_kind not in ARTIFACT_KINDS:
            raise _err(f"artifact_kind must be one of {list(ARTIFACT_KINDS)}", 422)
        artifact_id = (artifact_id or "").strip()
        if not artifact_id:
            raise _err("artifact_id is required", 422)
        evidence_ref = (evidence_ref or "").strip()[:EVIDENCE_REF_MAX]
        if not evidence_ref:
            raise _err("evidence_ref is required", 422)
        if not isinstance(is_analytical_output, bool):
            raise _err("is_analytical_output must be a boolean", 422)
        await self._verify_artifact(ws, twin_id, artifact_kind, artifact_id)
        _, _, expected = _ARTIFACT_TABLES[artifact_kind]
        if is_analytical_output != expected:
            raise _err(
                f"is_analytical_output={is_analytical_output} is inconsistent with artifact_kind='{artifact_kind}': "
                f"this kind of artifact must be labeled is_analytical_output={expected} "
                f"({'a modeled/hypothetical result, not observed evidence' if expected else 'an observation-backed artifact'})",
                422,
            )
        label = (label or "").strip()[:LABEL_MAX] or None

        lid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_evidence_links (link_id,workspace_id,twin_id,artifact_kind,artifact_id,evidence_ref,is_analytical_output,label,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (lid, ws, twin_id, artifact_kind, artifact_id, evidence_ref, 1 if is_analytical_output else 0, label, actor.user_id, now),
        )
        r = await self.db.fetchone("SELECT * FROM dt_evidence_links WHERE workspace_id=? AND link_id=?", (ws, lid))
        return self._out(r)

    async def list_links(self, ws: str, twin_id: str, artifact_kind: Optional[str] = None) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        where, p = "workspace_id=? AND twin_id=?", [ws, twin_id]
        if artifact_kind:
            if artifact_kind not in ARTIFACT_KINDS:
                raise _err(f"artifact_kind must be one of {list(ARTIFACT_KINDS)}", 422)
            where += " AND artifact_kind=?"
            p.append(artifact_kind)
        rows = await self.db.fetchall(f"SELECT * FROM dt_evidence_links WHERE {where} ORDER BY created_at DESC", tuple(p))
        return [self._out(r) for r in rows]


class DigitalTwinKnowledgeStage(DigitalTwinBase):
    """Bundles Stage-3's three services behind one attribute (`DigitalTwinPlatform.knowledge`), the
    same bundling trick `siorf.digital_twin.simulation.DigitalTwinSimulationStage` and
    `siorf.digital_twin.twin_risk.RiskIntelligence` already use, so `platform.py` only needs ONE new
    attribute-attachment line. Reached as `platform.knowledge.evidence` / `.ai` / `.reporting`."""

    def __init__(self, db: Any, platform: Any, clock: Any = time.time):
        super().__init__(db, clock)
        from siorf.digital_twin.ai_assistant import TwinAIAssistant
        from siorf.digital_twin.reporting import TwinReportingService

        self.evidence = TwinEvidenceService(db, platform.registry, clock)
        self.ai = TwinAIAssistant(db, platform, clock=clock)
        self.reporting = TwinReportingService(db, platform, clock=clock)

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in esch.TABLES:
            await self.db.execute(stmt)
        self._ready = True
