"""Twin Reporting Service (spec section 36 "Reporting Engine" + the Digital Twin report kinds of
section 33.13 + section 25's reporting-adjacent executive-decision-support material, which lands here
rather than being duplicated). Extends `siorf.purpleops.reporting.ReportService`'s EXACT pattern:
every number in a report comes from the stored/live record at generation time, the report body is
hashed and stored so it never silently changes afterwards, and export reuses the platform's existing
formula-safe CSV/PDF renderers -- nothing here reimplements CSV escaping or PDF layout.

Storage decision (brief asked this be justified): a NEW, small `dt_reports` table
(`siorf.digital_twin.evidence_schema`), NOT a reuse of `px_reports` directly. `px_reports.campaign_id`
is a real, by-value reference to an ACTUAL `px_campaigns` row -- `ReportService.build()` calls
`self.p.validations.campaign(ws, campaign_id)` whenever `campaign_id` is given, which would 404 on a
`twin_id` that is not a real campaign. Reusing that column to smuggle a `twin_id` through would
either break that lookup or require editing `siorf.purpleops.reporting` (explicitly read-only for this
stage). `dt_reports` mirrors `px_reports`'s shape field-for-field (`report_id`/`kind`/`title`/`data`
.../`created_by`/`created_at`, plus the same `*_sha256` integrity column, here `data_sha256`) with one
real column added that `px_reports` has no use for: `twin_id`.

Export reuses `siorf.purpleops.reporting.render_csv`/`render_pdf` directly: both functions operate on
any dict shaped `{"title", "kind", "body_sha256", "created_at", "data": {...}}`, which is exactly what
`get()` below reshapes a `dt_reports` row into (`shape()`) -- no PDF/CSV code is duplicated here.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import evidence_schema as esch
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.graph_scope import scoped_assets
from siorf.purpleops.reporting import render_csv, render_pdf
from siorf.reasoning.graph import load_graph

KINDS = ("enterprise_posture", "exposure_assessment", "blast_radius", "critical_asset_protection",
         "remediation_impact", "security_control_coverage", "historical_comparison", "predictive_risk")
TITLE_MAX = 200


class TwinReportingService(DigitalTwinBase):
    def __init__(self, db: Any, platform: Any, clock: Any = time.time):
        super().__init__(db, clock)
        self.p = platform  # DigitalTwinPlatform: .registry/.quality/.exposure/.critical_assets/.business/.snapshots/.risk_intel/.sim_stage/.reasoning

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in esch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    # ------------------------------------------------------------------------------------ per-kind data gathering
    async def _data_enterprise_posture(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        quality = await self.p.quality.assess(ws, actor, twin_id)
        exposures = await self.p.exposure.list_exposures(ws, twin_id, limit=1000)
        by_category: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        for e in exposures["items"]:
            by_category[e["category"]] = by_category.get(e["category"], 0) + 1
            by_severity[e["severity"]] = by_severity.get(e["severity"], 0) + 1
        trends = await self.p.risk_intel.risk.trends(ws, twin_id)
        services = (await self.p.business.list_services(ws, twin_id, limit=500))["items"]
        by_crit: Dict[str, int] = {}
        for s in services:
            by_crit[s["criticality"]] = by_crit.get(s["criticality"], 0) + 1
        return {"quality": quality, "exposure_summary": {"total": exposures["total"], "by_category": by_category, "by_severity": by_severity},
                "risk_trend": trends, "business_services": {"total": len(services), "by_criticality": by_crit}}

    async def _data_exposure_assessment(self, ws: str, _actor: Actor, twin_id: str) -> Dict[str, Any]:
        exposures = await self.p.exposure.list_exposures(ws, twin_id, limit=1000)
        return {"total": exposures["total"], "exposures": exposures["items"]}

    async def _data_blast_radius(self, ws: str, _actor: Actor, twin_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
        assessment_id = (params or {}).get("assessment_id")
        if not assessment_id:
            raise _err("params.assessment_id is required for kind='blast_radius'", 422)
        row = await self.p.sim_stage.blast_radius.get(ws, assessment_id)
        if row["twin_id"] != twin_id:
            raise _err("params.assessment_id does not belong to this twin", 422)
        return {"assessment": row}

    async def _data_critical_asset_protection(self, ws: str, _actor: Actor, twin_id: str) -> Dict[str, Any]:
        items = await self.p.critical_assets.list_critical_assets(ws, twin_id)
        return {"total": len(items), "critical_assets": items}

    async def _data_remediation_impact(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        ranking = await self.p.risk_intel.prioritization.rank(ws, actor, twin_id)
        impacts = await self.db.fetchall(
            "SELECT impact_id, job_id, candidate_description, affected_asset_ids, addressed_finding_ids, reduced_exposure_summary, confidence, created_at "
            "FROM dt_remediation_impacts WHERE workspace_id=? AND twin_id=? ORDER BY created_at DESC LIMIT 200", (ws, twin_id))
        return {"ranking": ranking, "candidates": [{**r, "reduced_exposure_summary": self.jl(r["reduced_exposure_summary"], {})} for r in impacts]}

    async def _data_security_control_coverage(self, ws: str, _actor: Actor, twin_id: str) -> Dict[str, Any]:
        twin = await self.p.registry.get_twin(ws, twin_id)
        g = await load_graph(self.db, ws, self.p.reasoning)
        in_scope = scoped_assets(g, twin["asset_scope"])
        pct, note = await self.p.quality._control_coverage(ws, list(in_scope))
        return {"scope_asset_count": len(in_scope), "control_coverage_pct": pct, "methodology": note}

    async def _data_historical_comparison(self, ws: str, _actor: Actor, twin_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
        a, b = (params or {}).get("snapshot_a"), (params or {}).get("snapshot_b")
        if not a or not b:
            raise _err("params.snapshot_a and params.snapshot_b are required for kind='historical_comparison'", 422)
        sa, sb = await self.p.snapshots.get_snapshot(ws, a), await self.p.snapshots.get_snapshot(ws, b)
        if sa["twin_id"] != twin_id or sb["twin_id"] != twin_id:
            raise _err("params.snapshot_a/snapshot_b must both belong to this twin", 422)
        return await self.p.snapshots.compare_snapshots(ws, a, b)

    async def _data_predictive_risk(self, ws: str, _actor: Actor, twin_id: str) -> Dict[str, Any]:
        forecasts = await self.p.risk_intel.forecasting.list_forecasts(ws, twin_id, limit=25)
        trends = await self.p.risk_intel.risk.trends(ws, twin_id)
        return {"forecasts": forecasts, "risk_trend": trends}

    # ------------------------------------------------------------------------------------ build / get / list / export
    async def build(self, ws: str, actor: Actor, twin_id: str, kind: str, title: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        twin = await self.p.registry.get_twin(ws, twin_id)
        if kind not in KINDS:
            raise _err(f"kind must be one of {list(KINDS)}", 422)
        title = (title or "").strip()[:TITLE_MAX]
        if not title:
            raise _err("title is required", 422)
        params = params or {}

        if kind == "enterprise_posture":
            section = await self._data_enterprise_posture(ws, actor, twin_id)
        elif kind == "exposure_assessment":
            section = await self._data_exposure_assessment(ws, actor, twin_id)
        elif kind == "blast_radius":
            section = await self._data_blast_radius(ws, actor, twin_id, params)
        elif kind == "critical_asset_protection":
            section = await self._data_critical_asset_protection(ws, actor, twin_id)
        elif kind == "remediation_impact":
            section = await self._data_remediation_impact(ws, actor, twin_id)
        elif kind == "security_control_coverage":
            section = await self._data_security_control_coverage(ws, actor, twin_id)
        elif kind == "historical_comparison":
            section = await self._data_historical_comparison(ws, actor, twin_id, params)
        else:
            section = await self._data_predictive_risk(ws, actor, twin_id)

        data = {"title": title, "kind": kind, "workspace_id": ws, "twin_id": twin_id, "twin_name": twin["name"],
                "generated_at": self._now(), **section}
        body = self.js(data)
        rid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_reports (report_id,workspace_id,twin_id,kind,title,data,data_sha256,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, ws, twin_id, kind, title, body, hashlib.sha256(body.encode()).hexdigest(), actor.user_id, now))
        return await self.get(ws, rid)

    async def get(self, ws: str, report_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_reports WHERE workspace_id=? AND report_id=?", (ws, report_id))
        if not r:
            raise _err("report not found", 404)
        return {"report_id": r["report_id"], "twin_id": r["twin_id"], "kind": r["kind"], "title": r["title"],
                "data_sha256": r["data_sha256"], "created_by": r["created_by"], "created_at": r["created_at"],
                "integrity_ok": hashlib.sha256(r["data"].encode()).hexdigest() == r["data_sha256"], "data": self.jl(r["data"], {})}

    async def list(self, ws: str, twin_id: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if twin_id:
            where += " AND twin_id=?"
            p.append(twin_id)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM dt_reports WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(
            f"SELECT report_id, twin_id, kind, title, data_sha256, created_by, created_at FROM dt_reports WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def export(self, ws: str, report_id: str, fmt: str) -> tuple:
        r = await self.get(ws, report_id)
        if not r["integrity_ok"]:
            raise _err("the stored report does not match its recorded hash", 409)
        shaped = {"title": r["title"], "kind": r["kind"], "body_sha256": r["data_sha256"], "created_at": r["created_at"], "data": r["data"]}
        if fmt == "json":
            return json.dumps(r, indent=2, sort_keys=True, default=str).encode(), "application/json"
        if fmt == "csv":
            return render_csv(shaped).encode("utf-8"), "text/csv"
        if fmt == "pdf":
            return render_pdf(shaped), "application/pdf"
        raise _err("format must be json, csv or pdf", 422)
