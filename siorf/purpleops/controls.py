"""Security control registry. A registered control says what is installed and what it can report; it never implies effective protection. `integration_status` and `health_status` only change from
recorded observations (a connector check, received telemetry) or an explicitly labelled manual attestation."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase

CATEGORIES = ("siem", "edr", "xdr", "ndr", "ids", "ips", "firewall", "waf", "identity", "cloud", "email", "endpoint", "dlp", "os", "container", "kubernetes")
DEPLOYMENTS = ("on_prem", "cloud", "saas", "hybrid", "agent", "unknown")
HEALTH = ("healthy", "degraded", "unreachable", "unknown")
FIELDS = ("name", "category", "vendor", "product", "product_version", "deployment_type")
LISTS = ("telemetry_capabilities", "detection_types", "prevention_types")


class ControlService(PXBase):
    def _clean(self, data: Dict[str, Any], partial: bool = False) -> Dict[str, Any]:
        unknown = set(data) - set(FIELDS) - set(LISTS)
        if unknown:
            raise _err(f"unknown fields: {sorted(unknown)}", 422)
        out: Dict[str, Any] = {}
        for k in FIELDS:
            if k in data and data[k] is not None:
                out[k] = str(data[k]).strip()[:200]
        for k in LISTS:
            if k in data and data[k] is not None:
                if not isinstance(data[k], list) or len(data[k]) > 50:
                    raise _err(f"{k} must be a list of at most 50 entries", 422)
                out[k] = sorted({str(v).strip().lower()[:80] for v in data[k] if str(v).strip()})
        for k in ("name", "category", "vendor", "product"):
            if (not partial or k in out) and not out.get(k):
                raise _err(f"{k} is required", 422)
        if "category" in out and out["category"] not in CATEGORIES:
            raise _err(f"category must be one of {list(CATEGORIES)}", 422)
        if out.get("deployment_type") and out["deployment_type"] not in DEPLOYMENTS:
            raise _err(f"deployment_type must be one of {list(DEPLOYMENTS)}", 422)
        return out

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        for k in LISTS:
            out[k] = self.jl(r[k], [])
        out["active"] = bool(r["active"])
        out["note"] = "registration does not demonstrate that the control protects anything; see validation results"
        return out

    async def create(self, ws: str, actor: Actor, data: Dict[str, Any]) -> Dict[str, Any]:
        await self.ensure_schema()
        d = self._clean(data)
        cid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute("INSERT INTO px_controls (control_id,workspace_id,name,category,vendor,product,product_version,deployment_type,integration_status,telemetry_capabilities,detection_types,prevention_types,"
                                  "health_status,active,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (cid, ws, d["name"], d["category"], d["vendor"], d["product"], d.get("product_version"), d.get("deployment_type", "unknown"), "not_integrated",
                                   *(self.js(d.get(k, [])) for k in LISTS), "unknown", 1, actor.user_id, now, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a control with this name already exists", 409)
            raise
        return await self.get(ws, cid)

    async def row(self, ws: str, control_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_controls WHERE workspace_id=? AND control_id=?", (ws, control_id))
        if not r:
            raise _err("security control not found", 404)
        return r

    async def get(self, ws: str, control_id: str) -> Dict[str, Any]:
        out = self._out(await self.row(ws, control_id))
        out["assets"] = await self.db.fetchall("SELECT a.asset_id, i.asset_type, i.display_name, a.added_by, a.added_at FROM px_control_assets a JOIN ic_assets i ON i.asset_id=a.asset_id "
                                               "WHERE a.workspace_id=? AND a.control_id=? ORDER BY i.display_name LIMIT 1000", (ws, control_id))
        out["health_history"] = await self.db.fetchall("SELECT status, detail, source, observed_at FROM px_control_health WHERE workspace_id=? AND control_id=? ORDER BY observed_at DESC LIMIT 50", (ws, control_id))
        return out

    async def list(self, ws: str, category: Optional[str] = None, include_inactive: bool = False, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if category:
            where += " AND category=?"
            p.append(category)
        if not include_inactive:
            where += " AND active=1"
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_controls WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_controls WHERE {where} ORDER BY name LIMIT {limit} OFFSET {offset}", tuple(p))
        counts = {r["control_id"]: r["n"] for r in await self.db.fetchall("SELECT control_id, COUNT(*) AS n FROM px_control_assets WHERE workspace_id=? GROUP BY control_id", (ws,))}
        return {"items": [{**self._out(r), "asset_count": counts.get(r["control_id"], 0)} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def update(self, ws: str, actor: Actor, control_id: str, data: Dict[str, Any], row_version: int, active: Optional[bool] = None) -> Dict[str, Any]:
        await self.row(ws, control_id)
        d = self._clean(data, partial=True)
        sets, p = [], []
        for k, v in d.items():
            sets.append(f"{k}=?")
            p.append(self.js(v) if k in LISTS else v)
        if active is not None:
            sets.append("active=?")
            p.append(1 if active else 0)
        if not sets:
            raise _err("nothing to update", 422)
        try:
            res = await self.db.execute(f"UPDATE px_controls SET {', '.join(sets)}, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND control_id=? AND row_version=?", (*p, self._now(), ws, control_id, row_version))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a control with this name already exists", 409)
            raise
        if res.rowcount == 0:
            raise _err("the control was changed by someone else; reload it", 409)
        return await self.get(ws, control_id)

    async def set_assets(self, ws: str, actor: Actor, control_id: str, add: List[str], remove: List[str]) -> Dict[str, Any]:
        await self.row(ws, control_id)
        if len(add) + len(remove) > 500:
            raise _err("at most 500 asset changes per call", 422)
        for a in add:
            if not await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, a)):
                raise _err(f"asset {a} does not exist in this workspace", 404)
        for a in dict.fromkeys(add):
            await self.db.execute("INSERT INTO px_control_assets (workspace_id,control_id,asset_id,added_by,added_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (ws, control_id, a, actor.user_id, self._now()))
        for a in remove:
            await self.db.execute("DELETE FROM px_control_assets WHERE workspace_id=? AND control_id=? AND asset_id=?", (ws, control_id, a))
        return await self.get(ws, control_id)

    async def record_health(self, ws: str, control_id: str, status: str, detail: str, source: str) -> None:
        if status not in HEALTH:
            raise _err(f"status must be one of {list(HEALTH)}", 422)
        await self.row(ws, control_id)
        now = self._now()
        await self.db.execute("INSERT INTO px_control_health (obs_id,workspace_id,control_id,status,detail,source,observed_at) VALUES (?,?,?,?,?,?,?)", (str(uuid.uuid4()), ws, control_id, status, (detail or "")[:1000], source[:120], now))
        await self.db.execute("UPDATE px_controls SET health_status=?, health_detail=?, health_checked_at=? WHERE workspace_id=? AND control_id=?", (status, f"{source}: {detail}"[:1000], now, ws, control_id))
