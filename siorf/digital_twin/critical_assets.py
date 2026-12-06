"""Critical asset / crown-jewel designation (migration 056, `dt_critical_assets`).

Designation sources, and how each is verified before being accepted (the caller's label alone is
never trusted for anything other than `analyst_designated`):

  - analyst_designated: a human says so, with a rationale. Accepted on the caller's word. This is the
    one source the spec requires to stay VISIBLY DISTINCT from every auto-suggested source below --
    it is stored under its own, differently-named enum value and never merged with them anywhere in
    this file's output.
  - business_service_criticality (auto-suggested): caller passes `signal_id` = a real
    `dt_business_services.service_id` in this twin; accepted only if that row's own `criticality` is
    actually 'high' or 'critical' (re-read from the DB, never taken on the caller's word).
  - dependency_importance (auto-suggested): caller passes `signal_id` = a real
    `dt_dependencies.dependency_id`; accepted only if that row's `dependency_classification` is
    actually 'primary' AND its target matches this designation's target_kind/target_id.
  - data_sensitivity (auto-suggested): caller passes `signal_id` = a real `dt_business_services`
    row; accepted only if that row's `data_sensitivity` field is actually non-empty. There is no
    controlled sensitivity vocabulary/classifier anywhere in this repository, so this only verifies a
    human already recorded SOME sensitivity value for the service -- it does not grade how sensitive.
  - identity_privilege (auto-suggested): caller passes `signal_id` = a real `dt_exposures.exposure_id`
    in this twin; accepted only if that exposure's category is actually 'excessive_privilege' and its
    `affected_entity_id` matches this designation's target_id (see `siorf.digital_twin.exposure`,
    which wires this category to `siorf.identity.analysis.privilege_findings`).

`list_critical_assets` never fabricates a number: business context, exposure summary and control
coverage are all REAL joins against `dt_business_services`/`dt_dependencies`/`dt_exposures` and the
same `px_control_assets`/`px_controls` join Stage 1's `ModelQualityService._control_coverage` already
implements (reused here directly, not reinvented).
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import business_schema as bsch
from siorf.digital_twin.base import DigitalTwinBase

TARGET_KINDS = ("asset", "business_service")
DESIGNATION_SOURCES = ("analyst_designated", "business_service_criticality", "data_sensitivity", "dependency_importance", "identity_privilege")
AUTO_SOURCES = tuple(s for s in DESIGNATION_SOURCES if s != "analyst_designated")
RATIONALE_MAX = 2000


class CriticalAssetService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, business: Any, quality: Any, clock: Any = None):
        kw = {"clock": clock} if clock else {}
        super().__init__(db, **kw)
        self.registry = registry
        self.business = business
        self.quality = quality

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in bsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in r.items() if k != "workspace_id"}

    # ---------------------------------------------------------------- signal verification (auto sources only)
    async def _verify_signal(self, ws: str, twin_id: str, source: str, target_kind: str, target_id: str, signal_id: Optional[str]) -> Dict[str, Any]:
        signal_id = (signal_id or "").strip()
        if not signal_id:
            raise _err(f"source='{source}' requires signal_id (the real row this designation is computed from)", 422)
        if source == "business_service_criticality":
            svc = await self.db.fetchone("SELECT * FROM dt_business_services WHERE workspace_id=? AND twin_id=? AND service_id=?", (ws, twin_id, signal_id))
            if not svc:
                raise _err("signal_id does not reference a business service in this twin", 422)
            if svc["criticality"] not in ("high", "critical"):
                raise _err(f"business service '{signal_id}' has criticality='{svc['criticality']}', not high/critical -- cannot support this designation", 422)
            return {"signal": source, "service_id": signal_id, "service_name": svc["name"], "service_criticality": svc["criticality"]}
        if source == "data_sensitivity":
            svc = await self.db.fetchone("SELECT * FROM dt_business_services WHERE workspace_id=? AND twin_id=? AND service_id=?", (ws, twin_id, signal_id))
            if not svc:
                raise _err("signal_id does not reference a business service in this twin", 422)
            if not (svc["data_sensitivity"] or "").strip():
                raise _err(f"business service '{signal_id}' has no recorded data_sensitivity -- cannot support this designation", 422)
            return {"signal": source, "service_id": signal_id, "service_name": svc["name"], "data_sensitivity": svc["data_sensitivity"]}
        if source == "dependency_importance":
            dep = await self.db.fetchone("SELECT * FROM dt_dependencies WHERE workspace_id=? AND twin_id=? AND dependency_id=?", (ws, twin_id, signal_id))
            if not dep:
                raise _err("signal_id does not reference a dependency in this twin", 422)
            if dep["dependency_classification"] != "primary":
                raise _err(f"dependency '{signal_id}' is classified '{dep['dependency_classification']}', not 'primary' -- cannot support this designation", 422)
            if dep["target_kind"] != target_kind or dep["target_id"] != target_id:
                raise _err("signal_id's dependency target does not match this designation's target", 422)
            return {"signal": source, "dependency_id": signal_id, "service_id": dep["service_id"], "dependency_classification": dep["dependency_classification"]}
        if source == "identity_privilege":
            exp = await self.db.fetchone("SELECT * FROM dt_exposures WHERE workspace_id=? AND twin_id=? AND exposure_id=?", (ws, twin_id, signal_id))
            if not exp:
                raise _err("signal_id does not reference an exposure in this twin", 422)
            if exp["category"] != "excessive_privilege":
                raise _err(f"exposure '{signal_id}' has category='{exp['category']}', not 'excessive_privilege' -- cannot support this designation", 422)
            if exp["affected_entity_id"] != target_id:
                raise _err("signal_id's exposure does not affect this designation's target", 422)
            return {"signal": source, "exposure_id": signal_id, "severity": exp["severity"]}
        raise _err(f"unknown source '{source}'", 422)

    # ---------------------------------------------------------------- designation
    async def designate(self, ws: str, actor: Actor, twin_id: str, target_kind: str, target_id: str, source: str,
                         rationale: Optional[str] = None, signal_id: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        if target_kind not in TARGET_KINDS:
            raise _err(f"target_kind must be one of {list(TARGET_KINDS)}", 422)
        target_id = (target_id or "").strip()[:300]
        if not target_id:
            raise _err("target_id is required", 422)
        if source not in DESIGNATION_SOURCES:
            raise _err(f"source must be one of {list(DESIGNATION_SOURCES)}", 422)

        if target_kind == "asset":
            exists = await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, target_id))
            if not exists:
                raise _err(f"asset '{target_id}' does not exist in this workspace's asset inventory", 422)
        else:
            exists = await self.db.fetchone("SELECT 1 AS x FROM dt_business_services WHERE workspace_id=? AND twin_id=? AND service_id=?", (ws, twin_id, target_id))
            if not exists:
                raise _err(f"business service '{target_id}' does not exist in this twin", 422)

        rationale = (rationale or "").strip()[:RATIONALE_MAX] or None
        signal_basis = None
        if source in AUTO_SOURCES:
            signal_basis = await self._verify_signal(ws, twin_id, source, target_kind, target_id, signal_id)
            if not rationale:
                rationale = f"auto-suggested from {source}: {self.js(signal_basis)}"[:RATIONALE_MAX]
        elif not rationale:
            raise _err("source='analyst_designated' requires a rationale", 422)

        did, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_critical_assets (designation_id,workspace_id,twin_id,target_kind,target_id,designation_source,rationale,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (did, ws, twin_id, target_kind, target_id, source, rationale, actor.user_id, now))
        r = await self.db.fetchone("SELECT * FROM dt_critical_assets WHERE workspace_id=? AND designation_id=?", (ws, did))
        out = self._out(r)
        out["signal_basis"] = signal_basis
        return out

    # ---------------------------------------------------------------- listing with real computed context
    async def _business_context(self, ws: str, twin_id: str, target_kind: str, target_id: str) -> Dict[str, Any]:
        if target_kind == "business_service":
            svc = await self.db.fetchone("SELECT service_id, name, criticality, business_owner FROM dt_business_services WHERE workspace_id=? AND twin_id=? AND service_id=?", (ws, twin_id, target_id))
            return {"kind": "business_service", "service": svc}
        deps = await self.db.fetchall(
            "SELECT d.service_id, s.name AS service_name, s.criticality AS service_criticality, d.dependency_classification "
            "FROM dt_dependencies d JOIN dt_business_services s ON s.service_id=d.service_id "
            "WHERE d.workspace_id=? AND d.twin_id=? AND d.target_kind='asset' AND d.target_id=?", (ws, twin_id, target_id))
        return {"kind": "asset", "depended_on_by": list(deps)}

    async def _exposure_summary(self, ws: str, twin_id: str, target_id: str) -> Dict[str, Any]:
        rows = await self.db.fetchall(
            "SELECT severity, status, COUNT(*) AS n FROM dt_exposures WHERE workspace_id=? AND twin_id=? AND affected_entity_id=? GROUP BY severity, status",
            (ws, twin_id, target_id))
        return {"total": sum(r["n"] for r in rows), "by_severity_status": list(rows)}

    async def _control_coverage_for(self, ws: str, target_kind: str, target_id: str) -> Dict[str, Any]:
        if target_kind != "asset":
            return {"pct": None, "note": "control coverage is tracked per-asset; this designation targets a business service, not an asset"}
        pct, note = await self.quality._control_coverage(ws, [target_id])
        return {"pct": pct, "note": note}

    async def list_critical_assets(self, ws: str, twin_id: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        rows = await self.db.fetchall("SELECT * FROM dt_critical_assets WHERE workspace_id=? AND twin_id=? ORDER BY created_at DESC", (ws, twin_id))
        out = []
        for r in rows:
            item = self._out(r)
            item["business_context"] = await self._business_context(ws, twin_id, r["target_kind"], r["target_id"])
            item["exposure_summary"] = await self._exposure_summary(ws, twin_id, r["target_id"])
            item["control_coverage"] = await self._control_coverage_for(ws, r["target_kind"], r["target_id"])
            out.append(item)
        return out
