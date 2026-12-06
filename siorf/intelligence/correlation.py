"""Deterministic, explainable correlation.

Every group records WHICH rule produced it, its version, the matching attributes, the member entities, a confidence
(documented per rule, not a model score), detected conflicts, and a human review state. Nothing here uses similarity
scoring or an LLM as proof. Reviewed state is never overwritten by a re-run.

Rules (version 1)
  shared-cve                        0.95  the same CVE id is attached to findings on >= 2 distinct assets (exact identifier match)
  cross-engine-same-weakness        0.60  >= 2 different engines report the same CWE on the same asset (class match, may be distinct issues)
  repository-affected-via-package   0.90  a repository DEPENDS_ON a package asset that has an active finding (graph-derived; creates an
                                          INFERRED AFFECTED_BY edge that a reviewer can confirm -> verified, or reject)
  same-project-new-version          0.70  repositories whose upload file name is equal but whose content hash differs (name equality is weak)
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.intelligence import schema as sc
from siorf.intelligence import schema_v2 as v2
from siorf.intelligence.errors import IntelligenceError

RULES: Dict[str, Dict[str, Any]] = {
    "shared-cve": {"version": 1, "confidence": 0.95, "entities": "finding+asset", "description": "The same CVE id is attached to findings on two or more distinct assets."},
    "cross-engine-same-weakness": {"version": 1, "confidence": 0.60, "entities": "finding", "description": "Two or more engines report the same CWE on the same asset."},
    "repository-affected-via-package": {"version": 1, "confidence": 0.90, "entities": "finding+asset", "description": "A repository depends on a package that has an active finding."},
    "same-project-new-version": {"version": 1, "confidence": 0.70, "entities": "asset", "description": "Repositories with the same upload file name but different content hashes."},
}
INACTIVE = ("closed", "false_positive", "accepted_risk", "remediated")
MAX_GROUPS_PER_RULE = 2000


class CorrelationMixin:
    async def correlation_rules(self) -> List[Dict[str, Any]]:
        return [{"rule_id": k, **v} for k, v in RULES.items()]

    async def _system_source(self, ws: str, rule_id: str, batch_id: Optional[str] = None) -> str:
        """Provenance row for derived (non-engine) facts: engine='intelligence', table='correlation', id=<rule>."""
        row = await self.db.fetchone("SELECT source_record_id FROM ic_source_records WHERE workspace_id=? AND source_engine='intelligence' AND source_table='correlation' AND source_id=?", (ws, rule_id))
        now = time.time()
        if row:
            await self.db.execute("UPDATE ic_source_records SET last_ingested_at=? WHERE source_record_id=?", (now, row["source_record_id"]))
            return row["source_record_id"]
        sid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ic_source_records VALUES (?,?,?,?,?,?,?,?,?)", (sid, ws, "intelligence", "correlation", rule_id, f"rule:{rule_id}:v{RULES[rule_id]['version']}", now, now, batch_id))
        return sid

    async def run_correlation(self, ws: str, actor: str = "system") -> Dict[str, Any]:
        await self.ensure_schema()
        if not await self.workspace_exists(ws):
            raise IntelligenceError(f"Workspace '{ws}' does not exist", 404)
        t0 = time.perf_counter()
        out = {"created": 0, "updated": 0, "rules": {}}
        for rule_id, fn in (("shared-cve", self._rule_shared_cve), ("cross-engine-same-weakness", self._rule_cross_engine), ("repository-affected-via-package", self._rule_repo_via_package),
                            ("same-project-new-version", self._rule_same_project)):
            groups = (await fn(ws))[:MAX_GROUPS_PER_RULE]
            c = u = 0
            for g in groups:
                created = await self._upsert_group(ws, rule_id, g)
                c += int(created)
                u += int(not created)
            out["rules"][rule_id] = {"groups": len(groups), "created": c, "updated": u}
            out["created"] += c
            out["updated"] += u
        out["duration_ms"] = int((time.perf_counter() - t0) * 1000)
        await self._audit_log(actor, "intelligence.correlation.run", {"workspace_id": ws, "created": out["created"], "updated": out["updated"]})
        return out

    # ---------------------------------------------------------------- rules (each returns candidate groups)
    async def _rule_shared_cve(self, ws: str) -> List[Dict[str, Any]]:
        cves = await self.db.fetchall(
            "SELECT r.ref_value AS v FROM ic_finding_refs r JOIN ic_findings f ON f.finding_id=r.finding_id WHERE r.workspace_id=? AND r.ref_type='CVE' "
            "GROUP BY r.ref_value HAVING COUNT(DISTINCT f.asset_id) >= 2 ORDER BY r.ref_value LIMIT ?", (ws, MAX_GROUPS_PER_RULE))
        out = []
        for c in cves:
            fs = await self.db.fetchall("SELECT f.finding_id, f.asset_id, f.severity, f.verification_status, f.title FROM ic_findings f JOIN ic_finding_refs r ON r.finding_id=f.finding_id "
                                        "WHERE f.workspace_id=? AND r.ref_type='CVE' AND r.ref_value=? ORDER BY f.finding_id", (ws, c["v"]))
            members = [("finding", f["finding_id"], "finding") for f in fs] + [("asset", a, "affected_asset") for a in sorted({f["asset_id"] for f in fs})]
            out.append({"key": f"cve:{c['v']}", "title": f"{c['v']} affects {len({f['asset_id'] for f in fs})} assets", "members": members,
                        "explanation": {"matching_attribute": "CVE", "value": c["v"], "match": "exact identifier", "finding_count": len(fs), "asset_count": len({f['asset_id'] for f in fs})},
                        "findings": fs})
        return out

    async def _rule_cross_engine(self, ws: str) -> List[Dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT f.asset_id AS a, r.ref_value AS w FROM ic_findings f JOIN ic_finding_refs r ON r.finding_id=f.finding_id WHERE f.workspace_id=? AND r.ref_type='CWE' "
            "GROUP BY f.asset_id, r.ref_value HAVING COUNT(DISTINCT f.source_engine) >= 2 LIMIT ?", (ws, MAX_GROUPS_PER_RULE))
        out = []
        for r in rows:
            fs = await self.db.fetchall("SELECT f.finding_id, f.asset_id, f.severity, f.verification_status, f.source_engine, f.title FROM ic_findings f JOIN ic_finding_refs x ON x.finding_id=f.finding_id "
                                        "WHERE f.workspace_id=? AND f.asset_id=? AND x.ref_type='CWE' AND x.ref_value=? ORDER BY f.finding_id", (ws, r["a"], r["w"]))
            out.append({"key": f"asset:{r['a']}:{r['w']}", "title": f"{r['w']} reported by {len({f['source_engine'] for f in fs})} engines on one asset",
                        "members": [("finding", f["finding_id"], "finding") for f in fs] + [("asset", r["a"], "asset")],
                        "explanation": {"matching_attribute": "CWE + asset", "value": r["w"], "asset_id": r["a"], "engines": sorted({f["source_engine"] for f in fs}),
                                        "caveat": "Same weakness class on the same asset; the findings may still be distinct instances."}, "findings": fs})
        return out

    async def _rule_repo_via_package(self, ws: str) -> List[Dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT f.finding_id, f.severity, f.verification_status, f.title, p.asset_id AS pkg, rel.source_id AS repo FROM ic_findings f "
            "JOIN ic_assets p ON p.asset_id=f.asset_id AND p.asset_type='software_package' "
            "JOIN ic_relationships rel ON rel.workspace_id=f.workspace_id AND rel.target_id=p.asset_id AND rel.rel_type='DEPENDS_ON' AND rel.status<>'rejected' "
            "JOIN ic_assets r ON r.asset_id=rel.source_id AND r.asset_type='repository' "
            f"WHERE f.workspace_id=? AND f.lifecycle_status NOT IN ({','.join('?' * len(INACTIVE))}) ORDER BY f.finding_id, rel.source_id LIMIT 20000", (ws, *INACTIVE))
        by_f: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            g = by_f.setdefault(r["finding_id"], {"f": r, "repos": []})
            g["repos"].append(r["repo"])
        out = []
        for fid, g in by_f.items():
            f = g["f"]
            out.append({"key": f"via-package:{fid}", "title": f"{f['title']} reaches {len(g['repos'])} repositories through a dependency",
                        "members": [("finding", fid, "finding"), ("asset", f["pkg"], "package")] + [("asset", rp, "repository") for rp in g["repos"]],
                        "explanation": {"matching_attribute": "graph path", "path": "repository -DEPENDS_ON-> package <-AFFECTED_BY- finding", "package_asset": f["pkg"], "repositories": g["repos"],
                                        "effect": "creates INFERRED AFFECTED_BY edges repository -> finding; confirm to mark them verified, reject to mark them rejected"},
                        "findings": [f], "derive": [(rp, fid) for rp in g["repos"]]})
        return out

    async def _rule_same_project(self, ws: str) -> List[Dict[str, Any]]:
        rows = await self.db.fetchall("SELECT asset_id, canonical_key, attributes, last_seen FROM ic_assets WHERE workspace_id=? AND asset_type='repository' LIMIT 5000", (ws,))
        by: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            fp = (json.loads(r["attributes"] or "{}") or {}).get("file_path")
            if fp:
                by.setdefault(str(fp), []).append(r)
        out = []
        for fp, rs in by.items():
            if len({r["canonical_key"] for r in rs}) >= 2:
                rs.sort(key=lambda r: r["last_seen"])
                out.append({"key": f"project:{fp}", "title": f"'{fp}' uploaded {len(rs)} times with different content", "members": [("asset", r["asset_id"], "version") for r in rs],
                            "explanation": {"matching_attribute": "upload file name", "value": fp, "versions": [r["canonical_key"] for r in rs],
                                            "caveat": "File-name equality is weak evidence of 'same project'; review before relying on it."}, "findings": []})
        return out

    # ---------------------------------------------------------------- persistence / conflicts
    @staticmethod
    def _conflicts(findings: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if len(findings) < 2:
            return None
        d: Dict[str, Any] = {}
        sev = sorted({f["severity"] for f in findings})
        ver = sorted({f["verification_status"] for f in findings})
        if len(sev) > 1:
            d["severity"] = sev
        if "confirmed" in ver and "failed_verification" in ver:
            d["verification"] = ver
        return d or None

    async def _upsert_group(self, ws: str, rule_id: str, g: Dict[str, Any]) -> bool:
        rule = RULES[rule_id]
        now = time.time()
        conflict = self._conflicts(g.get("findings", []))
        row = await self.db.fetchone("SELECT group_id, status FROM ic_correlation_groups WHERE workspace_id=? AND rule_id=? AND group_key=?", (ws, rule_id, g["key"]))
        expl = json.dumps({"rule": rule_id, "rule_version": rule["version"], **g["explanation"]}, sort_keys=True)
        if row is None:
            gid = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_correlation_groups (group_id,workspace_id,rule_id,rule_version,group_key,title,confidence,explanation,status,conflict,conflict_detail,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (gid, ws, rule_id, rule["version"], g["key"], g["title"][:300], rule["confidence"], expl, "suggested", int(bool(conflict)), json.dumps(conflict) if conflict else None, now, now))
            await self._emit(ws, "correlation.created", "correlation", gid, "intelligence", gid, f"correlation.created:{gid}", {"rule": rule_id})
            created = True
        else:
            gid, created = row["group_id"], False
            await self.db.execute("UPDATE ic_correlation_groups SET title=?, explanation=?, conflict=?, conflict_detail=?, updated_at=? WHERE group_id=?",
                                  (g["title"][:300], expl, int(bool(conflict)), json.dumps(conflict) if conflict else None, now, gid))
        for kind, eid, role in g["members"]:
            if not await self.db.fetchone("SELECT 1 AS x FROM ic_correlation_members WHERE group_id=? AND entity_kind=? AND entity_id=?", (gid, kind, eid)):
                await self.db.execute("INSERT INTO ic_correlation_members VALUES (?,?,?,?,?,?)", (str(uuid.uuid4()), gid, ws, kind, eid, role))
        if g.get("derive") and (row is None or row["status"] != "rejected"):
            src = await self._system_source(ws, rule_id)
            for repo, fid in g["derive"]:
                await self._derived_edge(ws, repo, fid, src, "verified" if (row and row["status"] == "confirmed") else "inferred")
        return created

    async def _derived_edge(self, ws: str, repo: str, finding_id: str, src_id: str, status: str) -> None:
        """AFFECTED_BY repository -> finding, derived from the dependency path; status only strengthens, rejection is final."""
        now = time.time()
        row = await self.db.fetchone("SELECT rel_id, status FROM ic_relationships WHERE workspace_id=? AND rel_type='AFFECTED_BY' AND source_id=? AND target_id=?", (ws, repo, finding_id))
        if row is None:
            rid = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ic_relationships VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (rid, ws, "AFFECTED_BY", "asset", repo, "finding", finding_id, status, sc.CONFIDENCE_BY_STATUS[status], None, None, now, now, now))
            await self._emit(ws, "relationship.created", "relationship", rid, "intelligence", rid, f"relationship.created:{rid}")
        else:
            rid = row["rel_id"]
            order = {"rejected": 99, "verified": 5, "observed": 4, "inferred": 3}
            if row["status"] != "rejected" and order.get(status, 0) > order.get(row["status"], 0):
                await self.db.execute("UPDATE ic_relationships SET status=?, confidence=?, last_observed=? WHERE rel_id=?", (status, sc.CONFIDENCE_BY_STATUS[status], now, rid))
            else:
                await self.db.execute("UPDATE ic_relationships SET last_observed=? WHERE rel_id=?", (now, rid))
        if not await self.db.fetchone("SELECT 1 AS x FROM ic_relationship_observations WHERE rel_id=? AND source_record_id=?", (rid, src_id)):
            await self.db.execute("INSERT INTO ic_relationship_observations VALUES (?,?,?,?,?,?)", (str(uuid.uuid4()), rid, ws, src_id, None, now))

    # ---------------------------------------------------------------- review / queries
    async def review_correlation(self, ws: str, group_id: str, decision: str, actor: str, comment: Optional[str]) -> Dict[str, Any]:
        if decision not in ("confirm", "reject", "reopen"):
            raise IntelligenceError("decision must be confirm, reject or reopen", 422)
        g = await self.db.fetchone("SELECT * FROM ic_correlation_groups WHERE workspace_id=? AND group_id=?", (ws, group_id))
        if not g:
            raise IntelligenceError("Correlation group not found", 404)
        if decision in ("reject", "reopen") and not (comment or "").strip():
            raise IntelligenceError("A comment is required to reject or reopen a group", 422)
        if decision == "confirm" and g["conflict"] and not (comment or "").strip():
            raise IntelligenceError("This group has conflicts; a comment explaining the resolution is required to confirm it", 422)
        new = {"confirm": "confirmed", "reject": "rejected", "reopen": "suggested"}[decision]
        if g["status"] == new:
            raise IntelligenceError(f"Group is already '{new}'", 409)
        await self.db.execute("UPDATE ic_correlation_groups SET status=?, reviewed_by=?, reviewed_at=?, review_comment=?, updated_at=? WHERE group_id=?", (new, actor, time.time(), (comment or "")[:2000] or None, time.time(), group_id))
        if g["rule_id"] == "repository-affected-via-package":      # propagate the human decision to the derived edges
            fid = next((m["entity_id"] for m in await self.db.fetchall("SELECT entity_id FROM ic_correlation_members WHERE group_id=? AND entity_kind='finding'", (group_id,))), None)
            repos = [m["entity_id"] for m in await self.db.fetchall("SELECT entity_id FROM ic_correlation_members WHERE group_id=? AND role='repository'", (group_id,))]
            target = {"confirmed": "verified", "rejected": "rejected", "suggested": "inferred"}[new]
            for repo in repos:
                await self.db.execute("UPDATE ic_relationships SET status=?, confidence=? WHERE workspace_id=? AND rel_type='AFFECTED_BY' AND source_id=? AND target_id=?", (target, sc.CONFIDENCE_BY_STATUS[target], ws, repo, fid))
        await self._emit(ws, "correlation.reviewed", "correlation", group_id, "analyst", str(uuid.uuid4()), f"correlation.reviewed:{group_id}:{new}:{time.time()}", {"decision": new})
        await self._audit_log(actor, f"intelligence.correlation.{decision}", {"workspace_id": ws, "group_id": group_id, "rule": g["rule_id"]})
        return await self.get_correlation(ws, group_id)

    async def list_correlations(self, ws: str, rule_id: Optional[str] = None, status: Optional[str] = None, conflict: Optional[bool] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self._clamp(limit, offset)
        where, p = "workspace_id=?", [ws]
        for col, v in (("rule_id", rule_id), ("status", status)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if conflict is not None:
            where += " AND conflict=?"; p.append(int(conflict))
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ic_correlation_groups WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT g.*, (SELECT COUNT(*) FROM ic_correlation_members m WHERE m.group_id=g.group_id) AS member_count FROM ic_correlation_groups g WHERE {where} ORDER BY conflict DESC, confidence DESC, updated_at DESC, group_id LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        return {"items": [{**r, "explanation": json.loads(r["explanation"]), "conflict_detail": json.loads(r["conflict_detail"]) if r["conflict_detail"] else None} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_correlation(self, ws: str, group_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        g = await self.db.fetchone("SELECT * FROM ic_correlation_groups WHERE workspace_id=? AND group_id=?", (ws, group_id))
        if not g:
            raise IntelligenceError("Correlation group not found", 404)
        members = []
        for m in await self.db.fetchall("SELECT entity_kind, entity_id, role FROM ic_correlation_members WHERE workspace_id=? AND group_id=? ORDER BY role, entity_id", (ws, group_id)):
            if m["entity_kind"] == "finding":
                e = await self.db.fetchone("SELECT title AS label, severity, lifecycle_status AS status, source_engine FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, m["entity_id"]))
            else:
                e = await self.db.fetchone("SELECT display_name AS label, asset_type AS type, lifecycle_status AS status FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, m["entity_id"]))
            members.append({**m, **(e or {"label": "(missing)", "status": "missing"})})
        history = await self.db.fetchall("SELECT event_type, occurred_at, payload FROM ic_events WHERE workspace_id=? AND entity_kind='correlation' AND entity_id=? ORDER BY occurred_at", (ws, group_id))
        return {**g, "explanation": json.loads(g["explanation"]), "conflict_detail": json.loads(g["conflict_detail"]) if g["conflict_detail"] else None, "members": members,
                "history": [{**h, "payload": json.loads(h["payload"] or "{}")} for h in history]}

    async def entity_correlations(self, ws: str, kind: str, entity_id: str) -> List[Dict[str, Any]]:
        return await self.db.fetchall("SELECT g.group_id, g.rule_id, g.title, g.confidence, g.status, g.conflict FROM ic_correlation_groups g JOIN ic_correlation_members m ON m.group_id=g.group_id "
                                      "WHERE g.workspace_id=? AND m.entity_kind=? AND m.entity_id=? ORDER BY g.confidence DESC", (ws, kind, entity_id))
