"""Tenant-scoped technique mappings. A mapping says "this object relates to this technique, for this reason, according to this source". It NEVER says the technique was executed or detected.

AI-suggested, imported and rule-metadata mappings start as `suggested`; `verified` needs evidence, a methodology and a reviewer who is not the author. After a dataset update, mappings to techniques
that became revoked or deprecated become `stale` and must be reviewed again."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.base import PXBase

SUBJECT_KINDS = ("finding", "vulnerability", "asset", "identity", "graph_element", "validation_module", "detection_rule", "security_control", "telemetry_source", "scenario", "observation")
SOURCES = ("manual", "ai_suggestion", "imported", "rule_metadata")
CONFIDENCE = ("low", "medium", "high")
STATUSES = ("suggested", "verified", "rejected", "stale")
# subjects that live in a table of this platform are checked to exist IN THIS WORKSPACE; the others are references this increment cannot check yet, and the mapping says so
CHECKED = {"finding": ("ic_findings", "finding_id"), "asset": ("ic_assets", "asset_id")}


class MappingService(PXBase):
    def __init__(self, db: Any, attack: AttackIntelligenceService, **kw: Any):
        super().__init__(db, **kw)
        self.attack = attack

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: r[k] for k in ("mapping_id", "subject_kind", "subject_id", "domain", "technique_id", "dataset_version", "source", "methodology", "confidence", "status", "status_reason",
                                 "created_by", "created_at", "reviewed_by", "reviewed_at", "last_verified_at", "row_version")}
        out["evidence"] = self.jl(r["evidence"], [])
        out["subject_verified_to_exist"] = r["subject_kind"] in CHECKED
        out["note"] = "a mapping does not establish that the technique was executed or detected"
        return out

    async def _evidence(self, ws: str, evidence: Any) -> List[Dict[str, str]]:
        if evidence in (None, []):
            return []
        if not isinstance(evidence, list) or len(evidence) > 20:
            raise _err("evidence must be a list of at most 20 items", 422)
        out = []
        for e in evidence:
            if not isinstance(e, dict) or set(e) - {"artifact_id", "reference", "note"} or not (e.get("artifact_id") or e.get("reference") or e.get("note")):
                raise _err("each evidence item needs artifact_id, reference or note", 422)
            item = {k: str(v)[:1000] for k, v in e.items() if v}
            if item.get("artifact_id"):
                if not await self.db.fetchone("SELECT 1 AS x FROM cg_artifacts WHERE workspace_id=? AND artifact_id=?", (ws, item["artifact_id"])):
                    raise _err(f"evidence artifact {item['artifact_id']} does not exist in this workspace", 422)
            out.append(item)
        return out

    async def create(self, ws: str, actor: Actor, subject_kind: str, subject_id: str, technique_id: str, domain: str = "enterprise-attack", source: str = "manual", methodology: Optional[str] = None,
                     confidence: str = "low", evidence: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if subject_kind not in SUBJECT_KINDS:
            raise _err(f"subject_kind must be one of {list(SUBJECT_KINDS)}", 422)
        if source not in SOURCES or confidence not in CONFIDENCE:
            raise _err(f"source must be one of {list(SOURCES)} and confidence one of {list(CONFIDENCE)}", 422)
        subject_id = (subject_id or "").strip()
        if not subject_id or len(subject_id) > 200:
            raise _err("subject_id is required (max 200 characters)", 422)
        if subject_kind in CHECKED:
            table, col = CHECKED[subject_kind]
            if not await self.db.fetchone(f"SELECT 1 AS x FROM {table} WHERE workspace_id=? AND {col}=?", (ws, subject_id)):
                raise _err(f"{subject_kind} {subject_id} does not exist in this workspace", 404)
        st = await self.attack.technique_status(domain, technique_id)
        if st["status"] != "active":
            hint = f"; replaced by {', '.join(st['revoked_by'])}" if st.get("revoked_by") else ""
            raise _err(f"technique {technique_id} is {st['status']} in {domain} {st['version']}{hint}", 422)
        ev = await self._evidence(ws, evidence)
        mid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute("INSERT INTO px_technique_mappings (mapping_id,workspace_id,subject_kind,subject_id,domain,technique_id,dataset_version,source,methodology,confidence,evidence,status,created_by,created_at) "
                                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (mid, ws, subject_kind, subject_id, domain, technique_id, st["version"], source, (methodology or "")[:2000] or None, confidence, self.js(ev), "suggested", actor.user_id, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("this subject is already mapped to this technique", 409)
            raise
        return await self.get(ws, mid)

    async def get(self, ws: str, mapping_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_technique_mappings WHERE workspace_id=? AND mapping_id=?", (ws, mapping_id))
        if not r:
            raise _err("mapping not found", 404)
        return self._out(r)

    async def list(self, ws: str, subject_kind: Optional[str] = None, subject_id: Optional[str] = None, technique_id: Optional[str] = None, status: Optional[str] = None, source: Optional[str] = None,
                   limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, val in (("subject_kind", subject_kind), ("subject_id", subject_id), ("technique_id", technique_id), ("status", status), ("source", source)):
            if val:
                where += f" AND {col}=?"
                p.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_technique_mappings WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_technique_mappings WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def review(self, ws: str, actor: Actor, mapping_id: str, decision: str, reason: Optional[str] = None, methodology: Optional[str] = None, evidence: Optional[List[Dict[str, str]]] = None,
                     confidence: Optional[str] = None) -> Dict[str, Any]:
        cur = await self.get(ws, mapping_id)
        if decision not in ("verify", "reject"):
            raise _err("decision must be verify or reject", 422)
        if actor.user_id == cur["created_by"]:
            raise _err("a mapping must be reviewed by someone other than its author", 403)
        now = self._now()
        if decision == "reject":
            if not (reason or "").strip():
                raise _err("a reason is required to reject a mapping", 422)
            await self.db.execute("UPDATE px_technique_mappings SET status='rejected', status_reason=?, reviewed_by=?, reviewed_at=?, row_version=row_version+1 WHERE workspace_id=? AND mapping_id=?", (reason[:500], actor.user_id, now, ws, mapping_id))
            return await self.get(ws, mapping_id)
        ev = await self._evidence(ws, evidence) if evidence is not None else cur["evidence"]
        meth = (methodology or cur["methodology"] or "").strip()
        if not ev or not meth:
            raise _err("verification needs supporting evidence and a documented methodology", 422)
        conf = confidence or cur["confidence"]
        if conf not in CONFIDENCE:
            raise _err(f"confidence must be one of {list(CONFIDENCE)}", 422)
        st = await self.attack.technique_status(cur["domain"], cur["technique_id"])
        if st["status"] != "active":
            raise _err(f"technique is now {st['status']}; it cannot be verified", 409)
        await self.db.execute("UPDATE px_technique_mappings SET status='verified', status_reason=?, methodology=?, evidence=?, confidence=?, dataset_version=?, reviewed_by=?, reviewed_at=?, last_verified_at=?, row_version=row_version+1 "
                              "WHERE workspace_id=? AND mapping_id=?", ((reason or "")[:500] or None, meth[:2000], self.js(ev), conf, st["version"], actor.user_id, now, now, ws, mapping_id))
        return await self.get(ws, mapping_id)

    async def revalidate(self, domain: str) -> Dict[str, int]:
        """Run after a dataset change (all workspaces): mappings to techniques that are no longer active become stale. Nothing is silently re-pointed to a replacement technique."""
        await self.ensure_schema()
        stale = 0
        ids = [r["technique_id"] for r in await self.db.fetchall("SELECT DISTINCT technique_id FROM px_technique_mappings WHERE domain=? AND status IN ('suggested','verified')", (domain,))]
        for tid in ids:
            st = await self.attack.technique_status(domain, tid)
            if st["status"] == "active":
                continue
            reason = f"technique is {st['status']} in {domain} {st['version']}" + (f"; replaced by {', '.join(st['revoked_by'])}" if st.get("revoked_by") else "")
            n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_technique_mappings WHERE domain=? AND technique_id=? AND status IN ('suggested','verified')", (domain, tid)))["n"]
            await self.db.execute("UPDATE px_technique_mappings SET status='stale', status_reason=?, row_version=row_version+1 WHERE domain=? AND technique_id=? AND status IN ('suggested','verified')", (reason[:500], domain, tid))
            stale += n
        return {"checked_techniques": len(ids), "mappings_marked_stale": stale}
