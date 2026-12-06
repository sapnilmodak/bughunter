"""Twin registry: the `dt_models` CRUD surface. A twin is never more than a named, typed scope
description over the EXISTING asset graph (`ic_assets`) -- creating one does not copy or snapshot
anything; that happens in `snapshot.py`."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin.base import DigitalTwinBase

TWIN_TYPES = ("enterprise", "business_unit", "data_center", "cloud_environment", "application_environment",
              "identity_environment", "kubernetes_environment", "assessment_scope")

# asset_scope is a filter description, not a query language: an explicit `asset_ids` list means
# "exactly these assets" (other keys are ignored when it is present); otherwise every present key is
# AND-ed together, and an empty scope (`{}`) means "every asset currently in the workspace".
SCOPE_KEYS = ("asset_ids", "asset_types", "criticality", "tags")
SCOPE_LIST_CAPS = {"asset_ids": 5000, "asset_types": 50, "criticality": 10, "tags": 50}
NAME_MAX, DESC_MAX = 200, 2000


def validate_asset_scope(scope: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if scope is None:
        scope = {}
    if not isinstance(scope, dict):
        raise _err("asset_scope must be an object", 422)
    unknown = set(scope) - set(SCOPE_KEYS)
    if unknown:
        raise _err(f"asset_scope has unknown keys: {sorted(unknown)}; allowed: {list(SCOPE_KEYS)}", 422)
    out: Dict[str, Any] = {}
    for k in SCOPE_KEYS:
        if k not in scope or scope[k] is None:
            continue
        v = scope[k]
        if not isinstance(v, list):
            raise _err(f"asset_scope.{k} must be a list", 422)
        if len(v) > SCOPE_LIST_CAPS[k]:
            raise _err(f"asset_scope.{k} must contain at most {SCOPE_LIST_CAPS[k]} entries", 422)
        out[k] = sorted({str(x).strip()[:300] for x in v if str(x).strip()})
    if out.get("criticality"):
        bad = set(out["criticality"]) - {"critical", "high", "medium", "low", "info"}
        if bad:
            raise _err(f"asset_scope.criticality has invalid values: {sorted(bad)}", 422)
    return out


def validate_data_sources(data_sources: Optional[List[str]]) -> List[str]:
    if data_sources is None:
        return []
    if not isinstance(data_sources, list) or len(data_sources) > 50:
        raise _err("data_sources must be a list of at most 50 entries", 422)
    return sorted({str(s).strip()[:120] for s in data_sources if str(s).strip()})


class TwinRegistry(DigitalTwinBase):
    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["asset_scope"] = self.jl(r["asset_scope"], {})
        out["data_sources"] = self.jl(r["data_sources"], [])
        out["archived"] = r["archived_at"] is not None
        return out

    async def create_twin(self, ws: str, actor: Actor, name: str, description: Optional[str], twin_type: str,
                          asset_scope: Optional[Dict[str, Any]] = None, data_sources: Optional[List[str]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()[:NAME_MAX]
        if not name:
            raise _err("name is required", 422)
        if twin_type not in TWIN_TYPES:
            raise _err(f"twin_type must be one of {list(TWIN_TYPES)}", 422)
        scope = validate_asset_scope(asset_scope)
        sources = validate_data_sources(data_sources)
        tid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute(
                "INSERT INTO dt_models (twin_id,workspace_id,name,description,twin_type,asset_scope,data_sources,model_version,created_by,created_at,updated_by,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (tid, ws, name, (description or "").strip()[:DESC_MAX] or None, twin_type, self.js(scope), self.js(sources), 1, actor.user_id, now, actor.user_id, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a digital twin with this name already exists in this workspace", 409)
            raise
        return await self.get_twin(ws, tid)

    async def row(self, ws: str, twin_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_models WHERE workspace_id=? AND twin_id=?", (ws, twin_id))
        if not r:
            raise _err("digital twin not found", 404)
        return r

    async def get_twin(self, ws: str, twin_id: str) -> Dict[str, Any]:
        return self._out(await self.row(ws, twin_id))

    async def list_twins(self, ws: str, twin_type: Optional[str] = None, include_archived: bool = False, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        if twin_type:
            where += " AND twin_type=?"
            p.append(twin_type)
        if not include_archived:
            where += " AND archived_at IS NULL"
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM dt_models WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM dt_models WHERE {where} ORDER BY name LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def update_twin(self, ws: str, actor: Actor, twin_id: str, name: Optional[str] = None, description: Optional[str] = None,
                          asset_scope: Optional[Dict[str, Any]] = None, data_sources: Optional[List[str]] = None) -> Dict[str, Any]:
        await self.row(ws, twin_id)
        sets, p = [], []
        if name is not None:
            name = name.strip()[:NAME_MAX]
            if not name:
                raise _err("name cannot be blank", 422)
            sets.append("name=?"); p.append(name)
        if description is not None:
            sets.append("description=?"); p.append(description.strip()[:DESC_MAX] or None)
        if asset_scope is not None:
            sets.append("asset_scope=?"); p.append(self.js(validate_asset_scope(asset_scope)))
        if data_sources is not None:
            sets.append("data_sources=?"); p.append(self.js(validate_data_sources(data_sources)))
        if not sets:
            raise _err("nothing to update", 422)
        sets.append("model_version=model_version+1")
        sets += ["updated_by=?", "updated_at=?"]
        p += [actor.user_id, self._now()]
        try:
            await self.db.execute(f"UPDATE dt_models SET {', '.join(sets)} WHERE workspace_id=? AND twin_id=?", (*p, ws, twin_id))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a digital twin with this name already exists in this workspace", 409)
            raise
        return await self.get_twin(ws, twin_id)

    async def archive_twin(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        await self.row(ws, twin_id)
        await self.db.execute("UPDATE dt_models SET archived_at=?, updated_by=?, updated_at=? WHERE workspace_id=? AND twin_id=?", (self._now(), actor.user_id, self._now(), ws, twin_id))
        return await self.get_twin(ws, twin_id)
