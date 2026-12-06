"""ValidationService: composes registry + engine on top of the Phase 4A CampaignService (campaign governance, evidence store) and adds overview, audit and metrics."""
from __future__ import annotations

from typing import Any, Dict, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.service import CampaignService, service_for
from siorf.validation.base import EVENT_HASHED, VMETRICS
from siorf.validation.engine import EngineMixin
from siorf.validation.adapters import REGISTRY
from siorf.validation import manifest as mf

_cache: dict = {}


def validation_for(db: Any, cg: Optional[CampaignService] = None) -> "ValidationService":
    s = _cache.get(id(db))
    if s is None or s.db is not db:
        s = _cache[id(db)] = ValidationService(cg or service_for(db))
    return s


class ValidationService(EngineMixin):
    async def overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        vc = {r["status"]: r["n"] for r in await self.db.fetchall("SELECT status, COUNT(*) AS n FROM vm_versions WHERE workspace_id=? GROUP BY status", (ws,))}
        pc = {r["status"]: r["n"] for r in await self.db.fetchall(f"SELECT status, COUNT(*) AS n FROM vm_plans WHERE workspace_id=?{vsql} GROUP BY status", (ws, *vp))}
        rc = {r["status"]: r["n"] for r in await self.db.fetchall(f"SELECT status, COUNT(*) AS n FROM vm_results WHERE workspace_id=?{vsql} GROUP BY status", (ws, *vp))}
        modules = (await self.db.fetchone("SELECT COUNT(*) AS n FROM vm_modules WHERE workspace_id=?", (ws,)))["n"]
        recent = await self.db.fetchall("SELECT seq,event_type,actor,resource_kind,resource_id,result,occurred_at FROM vm_events WHERE workspace_id=? ORDER BY seq DESC LIMIT 12", (ws,)) if await self.visibility(ws, actor) is None else []
        return {"modules": {"registered": modules, "versions": sum(vc.values()), "by_status": vc, "approved_or_active": vc.get("approved", 0) + vc.get("active", 0), "revoked": vc.get("revoked", 0),
                            "pending_review": vc.get("registered", 0) + vc.get("reviewed", 0)},
                "plans": {"total": sum(pc.values()), "by_status": pc}, "results": {"total": sum(rc.values()), "by_status": rc, "completed": rc.get("VALIDATED", 0) + rc.get("NOT_REPRODUCED", 0),
                          "inconclusive": rc.get("INCONCLUSIVE", 0), "blocked_by_policy": rc.get("BLOCKED_BY_POLICY", 0)},
                "publishers": sum(1 for p in await self.list_publishers(ws) if p["status"] == "trusted"),"adapters": [a.describe() for a in REGISTRY.values()], "recent_events": recent,
                "sources": "COUNT queries over vm_* tables; adapters are the registered platform adapters"}

    async def audit(self, ws: str, actor: Actor, event_type: Optional[str] = None, resource_kind: Optional[str] = None, resource_id: Optional[str] = None, result: Optional[str] = None,
                    actor_filter: Optional[str] = None, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        if await self.visibility(ws, actor) is not None:
            raise _err("the module audit trail needs platform admin or audit rights", 403)
        where, params = "workspace_id=?", [ws]
        for col, val in (("resource_kind", resource_kind), ("resource_id", resource_id), ("result", result), ("actor", actor_filter)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        if event_type:
            where += " AND event_type LIKE ?"; params.append(event_type[:64].replace("%", "") + "%")
        if q:
            where += " AND (payload LIKE ? OR resource_id LIKE ? OR actor LIKE ?)"; params += [f"%{q[:100]}%"] * 3
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM vm_events WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM vm_events WHERE {where} ORDER BY seq DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [{**r, "payload": self.jl(r["payload"], {})} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def verify_audit(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        if await self.visibility(ws, actor) is not None:
            raise _err("verifying the audit chain needs platform admin or audit rights", 403)
        return chain.verify(await self.db.fetchall("SELECT * FROM vm_events WHERE workspace_id=? ORDER BY seq", (ws,)), "workspace_id", ws, EVENT_HASHED)

    async def refresh_metrics(self) -> None:
        await self.ensure_schema()
        for r in await self.db.fetchall("SELECT status, COUNT(*) AS n FROM vm_versions GROUP BY status"):
            VMETRICS.set("modules", r["n"], r["status"])

    # ---------------------------------------------------------------------------------------------------------------- worker steps
    async def propagate_revocations(self, ws: Optional[str] = None, corr: Optional[str] = None) -> int:
        """Plans (not yet completed) that reference a version that is no longer active are marked `invalid`; they cannot be submitted, approved or executed until revised."""
        await self.ensure_schema()
        n = 0
        sql = ("SELECT DISTINCT p.workspace_id, p.plan_id, p.status, p.row_version, p.campaign_id FROM vm_plans p JOIN vm_plan_items i ON i.plan_id=p.plan_id JOIN vm_versions v ON v.workspace_id=i.workspace_id AND "
               "v.module_id=i.module_id AND v.version=i.module_version WHERE p.status IN ('draft','validated','submitted','approved') AND v.status NOT IN ('active')" + (" AND p.workspace_id=?" if ws else ""))
        for p in await self.db.fetchall(sql, (ws,) if ws else ()):
            await self._set_plan(p["workspace_id"], p, "invalid")
            await self._event(p["workspace_id"], p["campaign_id"], "system:validation", "plan.invalidated", "plan", p["plan_id"], "success", {"reason": "a referenced module version is no longer active"}, corr)
            n += 1
        return n

    async def verify_all_active(self, ws: Optional[str] = None) -> Dict[str, int]:
        """Re-verify manifests/signatures of every non-terminal version. A failing ACTIVE/APPROVED version is deactivated immediately (fail closed)."""
        await self.ensure_schema()
        out = {"checked": 0, "failed": 0, "deactivated": 0}
        rows = await self.db.fetchall("SELECT workspace_id, module_id, version, status FROM vm_versions WHERE status IN ('registered','reviewed','approved','active','inactive')" + (" AND workspace_id=?" if ws else ""), (ws,) if ws else ())
        for v in rows:
            out["checked"] += 1
            r = await self.verify_version(v["workspace_id"], v["module_id"], v["version"], "system:validation")
            if not r["ok"]:
                out["failed"] += 1
                if v["status"] in ("active", "approved"):
                    await self._set_status(v["workspace_id"], "system:validation", v["module_id"], v["version"], "inactive" if v["status"] == "active" else "deprecated", "integrity check failed: " + "; ".join(r["problems"])[:200], None, "deactivate")
                    out["deactivated"] += 1
        return out
