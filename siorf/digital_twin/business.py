"""Business service / dependency model (migration 056, `dt_business_services` / `dt_dependencies`).

This is the genuinely new piece Phase 7's readiness audit found missing entirely: no concept of a
"business service" existed anywhere in this schema before. It does not duplicate the asset graph --
a dependency's `target_id` points AT an existing `ic_assets` row (or identity/cloud/external/control
reference), validated against the real inventory, never copied into a second table.
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import business_schema as bsch
from siorf.digital_twin.base import DigitalTwinBase

CRITICALITY = ("low", "medium", "high", "critical")
DEP_TARGET_KINDS = ("asset", "identity", "cloud_resource", "external", "security_control")
DEP_CLASSIFICATIONS = ("primary", "redundant", "supporting")
DEP_SOURCES = ("manual", "imported", "evidence_backed", "inferred")
NAME_MAX, TEXT_MAX, OWNER_MAX, REF_MAX = 200, 2000, 200, 500


class BusinessServiceModel(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, clock: Any = None):
        kw = {"clock": clock} if clock else {}
        super().__init__(db, **kw)
        self.registry = registry

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in bsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    # ---------------------------------------------------------------- helpers
    def _out_service(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["regulatory_requirements"] = self.jl(r["regulatory_requirements"], [])
        return out

    def _out_dep(self, r: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in r.items() if k != "workspace_id"}

    async def _row(self, ws: str, service_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_business_services WHERE workspace_id=? AND service_id=?", (ws, service_id))
        if not r:
            raise _err("business service not found", 404)
        return r

    # ---------------------------------------------------------------- services
    async def create_service(self, ws: str, actor: Actor, twin_id: str, name: str, description: Optional[str] = None,
                              business_owner: Optional[str] = None, technical_owner: Optional[str] = None,
                              criticality: str = "medium", data_sensitivity: Optional[str] = None,
                              availability_requirement: Optional[str] = None, rto_minutes: Optional[int] = None,
                              rpo_minutes: Optional[int] = None, regulatory_requirements: Optional[List[str]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)   # 404s if the twin doesn't exist / isn't in this workspace
        name = (name or "").strip()[:NAME_MAX]
        if not name:
            raise _err("name is required", 422)
        if criticality not in CRITICALITY:
            raise _err(f"criticality must be one of {list(CRITICALITY)}", 422)
        for label, v in (("rto_minutes", rto_minutes), ("rpo_minutes", rpo_minutes)):
            if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                raise _err(f"{label} must be a non-negative integer", 422)
        regs = regulatory_requirements if regulatory_requirements is not None else []
        if not isinstance(regs, list) or len(regs) > 50:
            raise _err("regulatory_requirements must be a list of at most 50 entries", 422)
        regs = sorted({str(x).strip()[:120] for x in regs if str(x).strip()})

        sid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_business_services (service_id,workspace_id,twin_id,name,description,business_owner,technical_owner,criticality,"
            "data_sensitivity,availability_requirement,rto_minutes,rpo_minutes,regulatory_requirements,created_by,created_at,updated_by,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, ws, twin_id, name, (description or "").strip()[:TEXT_MAX] or None, (business_owner or "").strip()[:OWNER_MAX] or None,
             (technical_owner or "").strip()[:OWNER_MAX] or None, criticality, (data_sensitivity or "").strip()[:TEXT_MAX] or None,
             (availability_requirement or "").strip()[:TEXT_MAX] or None, rto_minutes, rpo_minutes, self.js(regs),
             actor.user_id, now, actor.user_id, now))
        return await self.get_service(ws, sid)

    async def get_service(self, ws: str, service_id: str) -> Dict[str, Any]:
        out = self._out_service(await self._row(ws, service_id))
        deps = await self.db.fetchall("SELECT * FROM dt_dependencies WHERE workspace_id=? AND service_id=? ORDER BY created_at", (ws, service_id))
        out["dependencies"] = [self._out_dep(d) for d in deps]
        return out

    async def list_services(self, ws: str, twin_id: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM dt_business_services WHERE workspace_id=? AND twin_id=?", (ws, twin_id)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM dt_business_services WHERE workspace_id=? AND twin_id=? ORDER BY name LIMIT {limit} OFFSET {offset}", (ws, twin_id))
        return {"items": [self._out_service(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    # ---------------------------------------------------------------- dependencies
    async def add_dependency(self, ws: str, actor: Actor, service_id: str, target_kind: str, target_id: str,
                              dependency_classification: str = "supporting", source: str = "manual",
                              evidence_ref: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        svc = await self._row(ws, service_id)
        if target_kind not in DEP_TARGET_KINDS:
            raise _err(f"target_kind must be one of {list(DEP_TARGET_KINDS)}", 422)
        target_id = (target_id or "").strip()[:300]
        if not target_id:
            raise _err("target_id is required", 422)
        if dependency_classification not in DEP_CLASSIFICATIONS:
            raise _err(f"dependency_classification must be one of {list(DEP_CLASSIFICATIONS)}", 422)
        if source not in DEP_SOURCES:
            raise _err(f"source must be one of {list(DEP_SOURCES)}", 422)
        evidence_ref = (evidence_ref or "").strip()[:REF_MAX] or None
        if source == "evidence_backed" and not evidence_ref:
            raise _err("source='evidence_backed' requires a real evidence_ref", 422)
        if target_kind == "asset":
            exists = await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, target_id))
            if not exists:
                raise _err(f"asset '{target_id}' does not exist in this workspace's asset inventory (ic_assets)", 422)

        did, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_dependencies (dependency_id,workspace_id,twin_id,service_id,target_kind,target_id,dependency_classification,source,evidence_ref,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (did, ws, svc["twin_id"], service_id, target_kind, target_id, dependency_classification, source, evidence_ref, actor.user_id, now))
        r = await self.db.fetchone("SELECT * FROM dt_dependencies WHERE workspace_id=? AND dependency_id=?", (ws, did))
        return self._out_dep(r)

    async def list_dependencies(self, ws: str, service_id: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self._row(ws, service_id)
        rows = await self.db.fetchall("SELECT * FROM dt_dependencies WHERE workspace_id=? AND service_id=? ORDER BY created_at", (ws, service_id))
        return [self._out_dep(r) for r in rows]
