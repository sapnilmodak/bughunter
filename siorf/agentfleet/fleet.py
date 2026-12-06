"""Fleet read models and revocation: a facade over the Phase 4B tables (agents, certificates, sessions, enrollments, revocations, audit) plus the Phase 5 fleet state. No duplicate identity data."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.agentfleet.base import FBase, FMET
from siorf.campaigns.governance import Actor, _err
from siorf.redteam_ops.base import clean

CERT_WARN_DAYS = 14


class FleetMixin(FBase):
    async def _states(self, ws: str, ids: List[str]) -> Dict[str, Dict[str, Any]]:
        if not ids:
            return {}
        rows = await self.db.fetchall(f"SELECT * FROM af_agent_state WHERE workspace_id=? AND agent_id IN ({','.join('?' for _ in ids)})", (ws, *ids))
        return {r["agent_id"]: r for r in rows}

    def _fleet_fields(self, s: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        s = s or {}
        return {"policy_id": s.get("policy_id"), "policy_version": s.get("policy_version"), "policy_valid_until": s.get("policy_valid_until"), "release_version": s.get("release_version"),
                "platform": s.get("platform"), "last_sync_at": s.get("last_sync_at"), "update_status": s.get("update_status"), "update_detail": s.get("update_detail"), "inventory_at": s.get("inventory_at")}

    async def list_fleet(self, ws: str, actor: Actor, **filters: Any) -> Dict[str, Any]:
        out = await self.ops.list_agents(ws, actor, **filters)
        st = await self._states(ws, [x["agent_id"] for x in out["items"]])
        now = self._now()
        for x in out["items"]:
            f = self._fleet_fields(st.get(x["agent_id"]))
            f["policy_state"] = ("expired" if f["policy_valid_until"] and f["policy_valid_until"] <= now else "applied") if f["policy_id"] else "none"
            x["fleet"] = f
        return out

    async def agent_detail(self, ws: str, actor: Actor, aid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        d = await self.ops.get_agent(ws, actor, aid)
        s = (await self._states(ws, [aid])).get(aid)
        asg = await self.effective_assignment(ws, d["campaign_id"], aid)
        pol = None
        if asg:
            p = await self.db.fetchone("SELECT policy_id,name,status,current_version FROM af_policies WHERE policy_id=?", (asg["policy_id"],))
            pol = {**(p or {}), "assigned_version": asg["version"], "assignment": "agent" if asg["agent_id"] else "campaign"}
        tasks = await self.db.fetchall("SELECT task_id,capability_id,capability_version,status,created_at,ended_at,error FROM af_tasks WHERE workspace_id=? AND agent_id=? ORDER BY created_at DESC LIMIT 10", (ws, aid))
        dep = await self.db.fetchall("SELECT t.deployment_id,t.status,t.detail,t.updated_at,r.version FROM af_deployment_targets t JOIN af_deployments d ON d.deployment_id=t.deployment_id "
                                     "JOIN af_releases r ON r.release_id=d.release_id WHERE t.workspace_id=? AND t.agent_id=? ORDER BY t.updated_at DESC LIMIT 5", (ws, aid))
        return {**d, "fleet": self._fleet_fields(s), "policy": pol, "recent_tasks": tasks, "updates": dep}

    async def agent_inventory(self, ws: str, actor: Actor, aid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.ops.get_agent(ws, actor, aid)                       # visibility + existence
        out: Dict[str, Any] = {"agent_id": aid, "snapshots": {}}
        for kind in ("os", "software"):
            r = await self.db.fetchone("SELECT * FROM af_inventory WHERE workspace_id=? AND agent_id=? AND kind=? ORDER BY collected_at DESC LIMIT 1", (ws, aid, kind))
            out["snapshots"][kind] = {"collected_at": r["collected_at"], "received_at": r["received_at"], "sha256": r["data_sha256"], "data": self.jl(r["data"], {})} if r else None
        a = await self.db.fetchone("SELECT last_report FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, aid))
        out["last_report"] = self.jl(a["last_report"], {}) if a else {}
        out["note"] = "inventory is only what the agent reported; an empty snapshot means none has been collected yet"
        return out

    async def overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor), "a.campaign_id")
        rows = await self.db.fetchall(f"SELECT a.*, g.version AS agent_version FROM ro_agents a JOIN cg_agents g ON g.agent_id=a.agent_id WHERE a.workspace_id=?{vsql}", (ws, *vp))
        now = self._now()
        health: Dict[str, int] = {}
        for a in rows:
            h = self.ops._health_of(a)["state"]
            health[h] = health.get(h, 0) + 1
        enrolled = [a for a in rows if a["enrollment_status"] == "enrolled"]
        certs = await self.db.fetchall(f"SELECT c.agent_id, c.not_after FROM cg_agent_certs c JOIN ro_agents a ON a.agent_id=c.agent_id WHERE c.workspace_id=? AND c.status='active'{vsql}", (ws, *vp))
        warn = sum(1 for c in certs if c["not_after"] - now < CERT_WARN_DAYS * 86400)
        sts = await self._states(ws, [a["agent_id"] for a in enrolled])
        applied = sum(1 for a in enrolled if sts.get(a["agent_id"]) and sts[a["agent_id"]]["policy_id"] and (sts[a["agent_id"]]["policy_valid_until"] or 0) > now)
        tasks = {r["status"]: r["n"] for r in await self.db.fetchall(f"SELECT status, COUNT(*) AS n FROM af_tasks a WHERE a.workspace_id=?{vsql} GROUP BY status", (ws, *vp))}
        upd_fail = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM af_deployment_targets t JOIN af_deployments a ON a.deployment_id=t.deployment_id WHERE t.workspace_id=? AND t.status='failed'{vsql}", (ws, *vp)))["n"]
        deps = {r["status"]: r["n"] for r in await self.db.fetchall(f"SELECT status, COUNT(*) AS n FROM af_deployments a WHERE a.workspace_id=?{vsql} GROUP BY status", (ws, *vp))}
        pend = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_enrollments a WHERE a.workspace_id=? AND a.status='pending' AND a.expires_at>?{vsql}", (ws, now, *vp)))["n"]
        for k, v in health.items():
            FMET.set("agents", v, k)
        return {"agents": {"total": len(rows), "enrolled": len(enrolled), "online": health.get("online", 0), "offline": health.get("offline", 0) + health.get("stale", 0), "degraded": health.get("degraded", 0),
                           "revoked": health.get("revoked", 0), "never_seen": health.get("never_seen", 0), "by_health": health},
                "enrollments_pending": pend, "certificate_warnings": warn, "certificate_warning_days": CERT_WARN_DAYS, "update_failures": upd_fail, "deployments": deps,
                "policy_compliance": {"enrolled": len(enrolled), "with_valid_policy": applied, "percent": round(100 * applied / len(enrolled), 1) if enrolled else None},
                "diagnostics": tasks, "sources": "COUNT queries over ro_agents, cg_agent_certs, af_* tables; health is derived from observed heartbeats, never from registration"}

    async def health_summary(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor), "a.campaign_id")
        rows = await self.db.fetchall(f"SELECT a.*, g.version AS agent_version FROM ro_agents a JOIN cg_agents g ON g.agent_id=a.agent_id WHERE a.workspace_id=? AND a.enrollment_status='enrolled'{vsql}", (ws, *vp))
        now = self._now()
        versions: Dict[str, int] = {}
        stale, res = [], {"cpu_pct": [], "mem_pct": [], "disk_pct": []}
        for a in rows:
            versions[a.get("agent_version") or "unknown"] = versions.get(a.get("agent_version") or "unknown", 0) + 1
            h = self.ops._health_of(a)["state"]
            if h in ("stale", "offline", "never_seen"):
                stale.append({"agent_id": a["agent_id"], "state": h, "last_seen_at": a["last_seen_at"]})
            rs = (self.jl(a["last_report"], {}) or {}).get("resource_summary") or {}
            if h in ("online", "degraded"):                       # both are heartbeating: leaving degraded agents out would hide exactly the pressure they report
                for k in res:
                    if isinstance(rs.get(k), (int, float)):
                        res[k].append(float(rs[k]))
        cw = await self.db.fetchall(f"SELECT c.agent_id, c.not_after FROM cg_agent_certs c JOIN ro_agents a ON a.agent_id=c.agent_id WHERE c.workspace_id=? AND c.status='active'{vsql} ORDER BY c.not_after LIMIT 50", (ws, *vp))
        return {"agents_enrolled": len(rows), "stale_or_offline": stale[:100], "versions": versions,
                "resources": {k: ({"avg": round(sum(v) / len(v), 1), "max": round(max(v), 1), "samples": len(v)} if v else None) for k, v in res.items()},
                "certificate_warnings": [{"agent_id": c["agent_id"], "days_remaining": round((c["not_after"] - now) / 86400, 1)} for c in cw if c["not_after"] - now < CERT_WARN_DAYS * 86400],
                "note": "resource figures are what online agents reported in their last heartbeat; nothing is estimated"}

    async def fleet_audit(self, ws: str, actor: Actor, event_type: Optional[str] = None, agent_id: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where = "workspace_id=?" + vsql + " AND (event_type LIKE 'fleet.%' OR event_type LIKE 'agent.%' OR event_type LIKE 'enrollment.%' OR event_type LIKE 'session.%' OR event_type LIKE 'revocation.%' OR event_type LIKE 'heartbeat.%')"
        params: List[Any] = [ws, *vp]
        if event_type:
            where += " AND event_type LIKE ?"; params.append(event_type[:64].replace("%", "") + "%")
        if agent_id:
            where += " AND (resource_id=? OR actor=? OR payload LIKE ?)"; params += [agent_id, f"agent:{agent_id}", f"%{agent_id}%"]
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_events WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT seq,event_id,campaign_id,event_type,actor,resource_kind,resource_id,result,occurred_at,correlation_id,entry_hash,payload FROM ro_events WHERE {where} ORDER BY seq DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [{**r, "payload": clean(self.jl(r["payload"], {}))} for r in rows], "total": total, "limit": limit, "offset": offset}

    # ------------------------------------------------------------------ revocation (requested vs enforced is 4B's state machine; we add the fleet consequences)
    async def revoke_agent(self, ws: str, actor: Actor, aid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.ops.get_agent(ws, actor, aid)
        res = await self.ops.revoke(ws, actor, "agent", aid, reason, corr)
        now = self._now()
        n = 0
        for t in await self.db.fetchall("SELECT task_id FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status IN ('queued','delivered','cancel_requested')", (ws, aid)):
            await self.db.execute("UPDATE af_tasks SET status='cancelled', ended_at=?, error='agent revoked', row_version=row_version+1 WHERE task_id=?", (now, t["task_id"]))
            n += 1
        await self.db.execute("UPDATE af_policy_assignments SET status='revoked', revoked_at=? WHERE workspace_id=? AND agent_id=? AND status='active'", (now, ws, aid))
        await self.db.execute("UPDATE af_deployment_targets SET status='skipped', detail='agent revoked', updated_at=? WHERE workspace_id=? AND agent_id=? AND status IN ('pending','offered','rollback_pending')", (now, ws, aid))
        await self._audit(ws, a["campaign_id"], actor.user_id, "agent.revocation_consequences", "agent", aid, "success", {"open_tasks_cancelled": n}, corr)
        return {**res, "open_tasks_cancelled": n}
