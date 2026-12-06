"""Retention policies, storage/database reconciliation, and the overview/summary read models for the Phase 4E console."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.evidence_intel.base import EBase

RETENTION_SLACK_S = 2.0


class OpsMixin(EBase):
    # ------------------------------------------------------------------ retention policies
    async def create_policy(self, ws: str, actor: Actor, name: str, retain_days: int, description: str = "") -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > 100:
            raise _err("name must be 1-100 characters", 422)
        if not 1 <= int(retain_days) <= 36500:
            raise _err("retain_days must be between 1 and 36500", 422)
        pid = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO ei_retention_policies (policy_id,workspace_id,name,retain_days,description,created_by,created_at) VALUES (?,?,?,?,?,?,?)",
                                  (pid, ws, name, int(retain_days), (description or "")[:500], actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a retention policy with this name already exists", 409)
            raise
        return await self.db.fetchone("SELECT * FROM ei_retention_policies WHERE policy_id=?", (pid,))

    async def list_policies(self, ws: str) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT * FROM ei_retention_policies WHERE workspace_id=? ORDER BY name", (ws,))

    async def apply_policy(self, ws: str, actor: Actor, aid: str, policy_id: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """Extend an artifact's retention to now + policy days. A policy can only EXTEND retention (the underlying call refuses anything shorter) and the storage provider is told first."""
        await self.ensure_schema()
        p = await self.db.fetchone("SELECT * FROM ei_retention_policies WHERE workspace_id=? AND policy_id=?", (ws, policy_id))
        if not p:
            raise _err("retention policy not found", 404)
        return await self.cg.set_retention(ws, actor, aid, self._now() + p["retain_days"] * 86400, f"policy '{p['name']}' ({p['retain_days']} days)", corr)

    async def retention_report(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        now = self._now()
        rows = await self.db.fetchall("SELECT a.artifact_id, a.name, s.status, s.retain_until FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=?", (ws,))
        holds = await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,))
        out = {"active": 0, "deleted": 0, "retained": 0, "past_retention": 0, "on_hold": 0, "expiring_30d": 0, "no_retention": 0}
        held_camp = {h["campaign_id"] for h in holds if h["campaign_id"]}
        held_art = {h["artifact_id"] for h in holds if h["artifact_id"]}
        camp_of = {r["artifact_id"]: r["campaign_id"] for r in await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_artifacts WHERE workspace_id=?", (ws,))}
        for r in rows:
            if r["status"] == "deleted":
                out["deleted"] += 1
                continue
            out["active"] += 1
            if r["artifact_id"] in held_art or camp_of.get(r["artifact_id"]) in held_camp:
                out["on_hold"] += 1
            if not r["retain_until"]:
                out["no_retention"] += 1
            elif r["retain_until"] > now:
                out["retained"] += 1
                if r["retain_until"] - now < 30 * 86400:
                    out["expiring_30d"] += 1
            else:
                out["past_retention"] += 1
        return {**out, "open_holds": len(holds), "storage": self.cg.store.verify_bucket()}

    # ------------------------------------------------------------------ reconciliation: the database and the object store are two systems, never one transaction
    async def reconcile(self, ws: str, actor: Actor, corr: Optional[str] = None, limit: int = 1000) -> Dict[str, Any]:
        """Compare what the database says with what the STORAGE says and repair only in the safe direction: extend (never shorten) retention, apply missing legal holds. Missing or
        altered blobs are reported, never 'fixed'. Every finding is written to the append-only reconcile log."""
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        store = self.cg.store
        res = {"checked": 0, "retention_repaired": 0, "holds_repaired": 0, "blobs_missing": 0, "storage_unreachable": 0, "errors": 0}
        if not getattr(store, "immutability_enforced", False):
            return {**res, "skipped": f"storage backend '{store.kind}' has no storage-level retention to reconcile"}
        holds = await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,))
        camps = {h["campaign_id"] for h in holds if h["campaign_id"]}
        arts = {h["artifact_id"] for h in holds if h["artifact_id"]}
        rows = await self.db.fetchall("SELECT v.artifact_id, v.version, v.storage_key, s.retain_until, a.campaign_id FROM cg_artifact_versions v JOIN cg_artifact_state s ON s.artifact_id=v.artifact_id "
                                      "JOIN cg_artifacts a ON a.artifact_id=v.artifact_id WHERE v.workspace_id=? AND s.status='active' LIMIT ?", (ws, limit))
        for v in rows:
            res["checked"] += 1
            rs = store.retention_state(v["storage_key"])
            if not rs or not rs.get("present"):
                res["blobs_missing" if (rs or {}).get("error") in ("ClientError", "NoSuchKey", "KeyError") or rs is not None else "storage_unreachable"] += 1
                await self._log(ws, "blob_missing", v["artifact_id"], "reported", {"version": v["version"], "error": (rs or {}).get("error")}, corr)
                continue
            if v["retain_until"] and (rs.get("retain_until") or 0) < v["retain_until"] - RETENTION_SLACK_S:
                try:
                    store.extend_retention(v["storage_key"], v["retain_until"])
                    res["retention_repaired"] += 1
                    await self._log(ws, "retention", v["artifact_id"], "extended", {"to": v["retain_until"], "was": rs.get("retain_until")}, corr)
                except Exception as exc:
                    res["errors"] += 1
                    await self._log(ws, "retention", v["artifact_id"], "failed", {"error": str(exc)[:200]}, corr)
            held = v["artifact_id"] in arts or (v["campaign_id"] and v["campaign_id"] in camps)
            if held and rs.get("legal_hold") != "ON":
                try:
                    store.set_legal_hold(v["storage_key"], True)
                    res["holds_repaired"] += 1
                    await self._log(ws, "legal_hold", v["artifact_id"], "applied", {}, corr)
                except Exception as exc:
                    res["errors"] += 1
                    await self._log(ws, "legal_hold", v["artifact_id"], "failed", {"error": str(exc)[:200]}, corr)
        return res

    async def _log(self, ws: str, kind: str, aid: Optional[str], outcome: str, detail: Dict[str, Any], corr: str) -> None:
        await self.db.execute("INSERT INTO ei_reconcile_log (log_id,workspace_id,kind,artifact_id,outcome,detail,correlation_id,created_at) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, kind, aid, outcome, self.js(detail), corr, self._now()))

    async def reconcile_log(self, ws: str, limit: int = 100) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return [{**r, "detail": self.jl(r["detail"], {})} for r in await self.db.fetchall("SELECT * FROM ei_reconcile_log WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?", (ws, max(1, min(limit, 500))))]

    # ------------------------------------------------------------------ read models
    async def overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = "", ()
        vis = await self.visibility(ws, actor)
        if vis is not None:
            if not vis:
                vsql = " AND (a.campaign_id IS NULL)"
            else:
                vsql, vp = f" AND (a.campaign_id IS NULL OR a.campaign_id IN ({','.join('?' for _ in vis)}))", tuple(sorted(vis))
        arts = await self.db.fetchone(f"SELECT COUNT(*) AS n FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active'{vsql}", (ws, *vp))
        deleted = await self.db.fetchone(f"SELECT COUNT(*) AS n FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='deleted'{vsql}", (ws, *vp))
        size = await self.db.fetchone(f"SELECT COALESCE(SUM(v.size_bytes),0) AS b FROM cg_artifact_versions v JOIN cg_artifacts a ON a.artifact_id=v.artifact_id JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active'{vsql}", (ws, *vp))
        kinds = await self.db.fetchall(f"SELECT a.kind AS kind, COUNT(*) AS n FROM cg_artifacts a JOIN cg_artifact_state s ON s.artifact_id=a.artifact_id WHERE a.workspace_id=? AND s.status='active'{vsql} GROUP BY a.kind", (ws, *vp))
        integ = await self.integrity_summary(ws)
        holds = (await self.db.fetchone("SELECT COUNT(*) AS n FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,)))["n"]
        linked = await self.db.fetchone(f"SELECT COUNT(DISTINCT l.artifact_id) AS n FROM cg_artifact_links l JOIN cg_artifacts a ON a.artifact_id=l.artifact_id WHERE a.workspace_id=? AND l.entity_kind='finding'{vsql}", (ws, *vp))
        findings = await self.db.fetchone("SELECT COUNT(*) AS n FROM ic_findings WHERE workspace_id=?", (ws,))
        with_ev = await self.db.fetchone("SELECT COUNT(DISTINCT l.entity_id) AS n FROM cg_artifact_links l WHERE l.workspace_id=? AND l.entity_kind='finding'", (ws,))
        camps = await self.db.fetchall("SELECT campaign_id FROM cg_campaigns WHERE workspace_id=?", (ws,))
        with_events = 0
        for c in camps:
            if vis is not None and c["campaign_id"] not in vis:
                continue
            if await self.db.fetchone("SELECT 1 AS x FROM cg_events WHERE campaign_id=? LIMIT 1", (c["campaign_id"],)):
                with_events += 1
        exp = {r["status"]: r["n"] for r in await self.db.fetchall("SELECT status, COUNT(*) AS n FROM ei_exports WHERE workspace_id=? GROUP BY status", (ws,))}
        cps = await self.db.fetchone("SELECT COUNT(*) AS n, MAX(created_at) AS last FROM ei_checkpoints WHERE workspace_id=?", (ws,))
        return {"artifacts": {"active": arts["n"], "deleted": deleted["n"], "bytes": size["b"], "by_kind": {k["kind"]: k["n"] for k in kinds}},
                "integrity": integ, "verified": integ["latest_by_status"].get("VERIFIED", 0), "failed_integrity": integ["failed"], "pending_verification": integ["never_verified"],
                "legal_holds_active": holds, "evidence_coverage": {"findings": findings["n"], "findings_with_evidence": with_ev["n"], "artifacts_linked_to_findings": linked["n"]},
                "replay": {"campaigns": len(camps), "campaigns_with_events": with_events}, "exports": exp, "checkpoints": {"count": cps["n"], "last_at": cps["last"], "anchor": self.anchor.describe()},
                "storage": self.cg.store.verify_bucket(), "sources": "COUNT/SUM queries over cg_* and ei_* tables for this workspace"}

    async def search_artifacts(self, ws: str, actor: Actor, q: Optional[str] = None, kind: Optional[str] = None, campaign_id: Optional[str] = None, finding_id: Optional[str] = None,
                               asset_id: Optional[str] = None, integrity: Optional[str] = None, retention: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        """Evidence Explorer: filters over artifact type, campaign, asset, finding, last verification status and retention state. Always limited to what the actor may see."""
        await self.ensure_schema()
        now = self._now()
        base = await self.cg.list_artifacts(ws, campaign_id, finding_id, 5000, actor)
        holds = await self.db.fetchall("SELECT artifact_id, campaign_id FROM cg_legal_holds WHERE workspace_id=? AND released_at IS NULL", (ws,))
        held_art = {h["artifact_id"] for h in holds if h["artifact_id"]}
        held_camp = {h["campaign_id"] for h in holds if h["campaign_id"]}
        last = {}
        for r in await self.db.fetchall("SELECT v.artifact_id, v.status FROM ei_verifications v JOIN (SELECT artifact_id, MAX(created_at) AS m FROM ei_verifications WHERE workspace_id=? GROUP BY artifact_id) x "
                                        "ON x.artifact_id=v.artifact_id AND x.m=v.created_at WHERE v.workspace_id=?", (ws, ws)):
            last[r["artifact_id"]] = r["status"]
        asset_arts = None
        if asset_id:
            asset_arts = {r["artifact_id"] for r in await self.db.fetchall("SELECT l.artifact_id FROM cg_artifact_links l JOIN ic_findings f ON f.finding_id=l.entity_id AND f.workspace_id=l.workspace_id "
                                                                          "WHERE l.workspace_id=? AND l.entity_kind='finding' AND f.asset_id=?", (ws, asset_id))}
            try:
                asset_arts |= {r["evidence_artifact_id"] for r in await self.db.fetchall("SELECT evidence_artifact_id FROM vm_results WHERE workspace_id=? AND asset_id=? AND evidence_artifact_id IS NOT NULL", (ws, asset_id))}
            except Exception:
                pass
        items = []
        for a in base:
            if kind and a["kind"] != kind:
                continue
            if q and q.lower() not in (a["name"] or "").lower():
                continue
            if asset_arts is not None and a["artifact_id"] not in asset_arts:
                continue
            status = last.get(a["artifact_id"])
            if integrity == "never_verified" and status is not None:
                continue
            if integrity and integrity != "never_verified" and status != integrity:
                continue
            on_hold = a["artifact_id"] in held_art or (a["campaign_id"] in held_camp if a["campaign_id"] else False)
            ru = a["retain_until"]
            rstate = "deleted" if a["status"] == "deleted" else "on_hold" if on_hold else "none" if not ru else "retained" if ru > now else "expired"
            if retention and retention != rstate:
                continue
            ver = await self.db.fetchone("SELECT version, sha256, size_bytes, media_type FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version DESC LIMIT 1", (a["artifact_id"],))
            items.append({**a, "latest_version": ver["version"] if ver else None, "sha256": ver["sha256"] if ver else None, "size_bytes": ver["size_bytes"] if ver else None, "media_type": ver["media_type"] if ver else None,
                          "integrity_status": status or "NEVER_VERIFIED", "retention_state": rstate, "legal_hold": on_hold})
        limit, offset = self.page(limit, offset)
        return {"items": items[offset:offset + limit], "total": len(items), "limit": limit, "offset": offset}

    async def artifact_detail(self, ws: str, actor: Actor, aid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        art = await self.cg.get_artifact(ws, aid, actor)
        last = await self.db.fetchone("SELECT verification_id, status, created_at FROM ei_verifications WHERE workspace_id=? AND artifact_id=? ORDER BY created_at DESC LIMIT 1", (ws, aid))
        man = await self.db.fetchall("SELECT version, at_ingestion, key_id, created_at FROM ei_manifests WHERE workspace_id=? AND artifact_id=? ORDER BY version", (ws, aid))
        res, graph = [], []
        try:
            res = await self.db.fetchall("SELECT result_id, module_id, module_version, status, verification_level, confidence, finding_id, asset_id, ended_at FROM vm_results WHERE workspace_id=? AND evidence_artifact_id=?", (ws, aid))
            graph = await self.db.fetchall("SELECT analysis_id, path_id, element_kind, element_id, state FROM ei_graph_links WHERE workspace_id=? AND artifact_id=?", (ws, aid))
        except Exception:
            pass
        storage = None
        if art["versions"] and hasattr(self.cg.store, "retention_state"):
            row = await self.db.fetchone("SELECT storage_key FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version DESC LIMIT 1", (aid,))
            storage = self.cg.store.retention_state(row["storage_key"]) if row else None
        derived = [l["entity_id"] for l in art["links"] if l["entity_kind"] == "derived_from"]
        return {**art, "last_verification": last, "manifests": man, "validation_results": res, "graph_links": graph, "derived_from": derived,
                "storage": {"backend": self.cg.store.kind, "immutability_enforced": bool(getattr(self.cg.store, "immutability_enforced", False)), "object": storage}}

    async def custody_summary(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        t = await self.cg.custody_trail(ws, None, 20, actor)
        rows = await self.db.fetchall("SELECT action, COUNT(*) AS n FROM cg_custody WHERE workspace_id=? GROUP BY action", (ws,))
        return {"chain": t["integrity"], "by_action": {r["action"]: r["n"] for r in rows}, "recent": t["events"][-20:][::-1], "checkpoints": (await self.verify_checkpoints(ws))["status"]}
