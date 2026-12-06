"""OpsService: composes the Phase 4B services (controller registry/lifecycle + endpoints + health, agent enrollment/inventory/sessions/heartbeat, certificates, revocation) on top of
the Phase 4A CampaignService (campaign governance, RBAC, scope, the agent CA and identity primitives). Adds the operations overview, the audit trail and metrics refresh."""
from __future__ import annotations

import csv
import io
import time
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.service import CampaignService, service_for
from siorf.redteam_ops.agents import AgentOpsMixin
from siorf.redteam_ops.base import EVENT_HASHED, METRICS
from siorf.redteam_ops.certs import CertMixin
from siorf.redteam_ops.registry import RegistryMixin
from siorf.redteam_ops.revocation import RevocationMixin
from siorf.redteam_ops.tasks import TaskOpsMixin

_cache: dict = {}


def ops_for(db: Any, cg: Optional[CampaignService] = None, prober: Any = None) -> "OpsService":
    s = _cache.get(id(db))
    if s is None or s.db is not db:
        s = _cache[id(db)] = OpsService(cg or service_for(db), prober)
    return s


class OpsService(RegistryMixin, CertMixin, AgentOpsMixin, RevocationMixin, TaskOpsMixin):
    # ------------------------------------------------------------------ overview (every number is a COUNT over real rows)
    async def overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vis = await self.visibility(ws, actor)
        vsql, vp = self.vis_sql(vis)

        async def count(table: str, cond: str = "", params: tuple = ()) -> int:
            return (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM {table} WHERE workspace_id=?{vsql}{' AND ' + cond if cond else ''}", (ws, *vp, *params)))["n"]

        now = self._now()
        ctl_by = {r["status"]: r["n"] for r in await self.db.fetchall(f"SELECT status, COUNT(*) AS n FROM ro_controllers WHERE workspace_id=?{vsql} GROUP BY status", (ws, *vp))}
        ses_by = {r["connection_status"]: r["n"] for r in await self.db.fetchall(f"SELECT connection_status, COUNT(*) AS n FROM ro_sessions WHERE workspace_id=?{vsql} GROUP BY connection_status", (ws, *vp))}
        certs = await self.certificate_overview(ws, actor)
        recent = await self.db.fetchall(f"SELECT seq,event_type,actor,resource_kind,resource_id,result,occurred_at,campaign_id FROM ro_events WHERE workspace_id=?{vsql} ORDER BY seq DESC LIMIT 12", (ws, *vp))
        out = {
            "controllers": {"registered": sum(ctl_by.values()), "by_status": ctl_by, "healthy": await count("ro_controllers", "health_status='healthy'"),
                            "degraded": await count("ro_controllers", "health_status='degraded'"), "unhealthy": await count("ro_controllers", "health_status='unhealthy'")},
            "endpoints": {"total": await count("ro_endpoints"), "active": await count("ro_endpoints", "status='active'"), "unhealthy": await count("ro_endpoints", "health_status='unhealthy'")},
            "agents": {"registered": await count("ro_agents"), "enrolled": await count("ro_agents", "enrollment_status='enrolled'"), "revoked": await count("ro_agents", "enrollment_status='revoked'"),
                       "pending": await count("ro_agents", "enrollment_status='pending'")},
            "sessions": {"by_state": ses_by, "connected": ses_by.get("CONNECTED", 0) + ses_by.get("IDLE", 0), "expired": ses_by.get("EXPIRED", 0), "revoked": ses_by.get("REVOKED", 0)},
            "enrollments": {"pending": await count("ro_enrollments", "status='pending' AND expires_at>?", (now,)), "enrolled": await count("ro_enrollments", "status='enrolled'")},
            "revocations": {r["state"]: r["n"] for r in await self.db.fetchall(f"SELECT state, COUNT(*) AS n FROM ro_revocations WHERE workspace_id=?{vsql} GROUP BY state", (ws, *vp))},
            "certificates": {"summary": certs["summary"], "alerts": certs["warnings"][:10], "agent_ca_provisioned": certs["agent_ca_provisioned"]},
            "recent_events": recent,
            "sources": "controllers/endpoints/agents/sessions/enrollments/revocations are COUNT queries over ro_* tables; certificates over ro_certificates; events from ro_events",
            "scope": "all campaigns in the workspace" if vis is None else f"{len(vis)} campaign(s) you belong to",
        }
        return out

    # ------------------------------------------------------------------ audit
    async def audit(self, ws: str, actor: Actor, campaign_id: Optional[str] = None, actor_filter: Optional[str] = None, event_type: Optional[str] = None, resource_kind: Optional[str] = None,
                    resource_id: Optional[str] = None, result: Optional[str] = None, since: Optional[float] = None, until: Optional[float] = None, q: Optional[str] = None,
                    limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("campaign_id", campaign_id), ("actor", actor_filter), ("resource_kind", resource_kind), ("resource_id", resource_id), ("result", result)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        if event_type:
            where += " AND event_type LIKE ?"; params.append(event_type[:64].replace("%", "") + "%")
        if since is not None:
            where += " AND occurred_at>=?"; params.append(float(since))
        if until is not None:
            where += " AND occurred_at<=?"; params.append(float(until))
        if q:
            where += " AND (payload LIKE ? OR resource_id LIKE ? OR actor LIKE ? OR correlation_id LIKE ?)"; params += [f"%{q[:100]}%"] * 4
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_events WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_events WHERE {where} ORDER BY seq DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [{**r, "payload": self.jl(r["payload"], {})} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def verify_audit(self, ws: str, actor: Actor) -> Dict[str, Any]:
        """Walk the entire hash chain of the workspace's operations events. Detects altered, removed or reordered events (tamper-EVIDENT; see docs/phase4)."""
        await self.ensure_schema()
        if await self.visibility(ws, actor) is not None:
            raise _err("verifying the workspace audit chain needs platform admin or audit rights", 403)
        rows = await self.db.fetchall("SELECT * FROM ro_events WHERE workspace_id=? ORDER BY seq", (ws,))
        return chain.verify(rows, "workspace_id", ws, EVENT_HASHED)

    async def export_audit(self, ws: str, actor: Actor, fmt: str = "json", **filters: Any) -> Dict[str, Any]:
        res = await self.audit(ws, actor, limit=500, **filters)
        items = res["items"]
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["seq", "occurred_at", "event_type", "actor", "campaign_id", "resource_kind", "resource_id", "result", "correlation_id", "entry_hash"])
            for r in items:
                w.writerow([self._csv(x) for x in (r["seq"], r["occurred_at"], r["event_type"], r["actor"], r["campaign_id"], r["resource_kind"], r["resource_id"], r["result"], r["correlation_id"], r["entry_hash"])])
            return {"format": "csv", "content": buf.getvalue(), "count": len(items)}
        return {"format": "json", "content": items, "count": len(items), "exported_at": self._now()}

    @staticmethod
    def _csv(v: Any) -> Any:
        s = "" if v is None else str(v)
        return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s         # CSV/formula injection guard

    # ------------------------------------------------------------------ health timeline + metrics
    async def health_overview(self, ws: str, actor: Actor) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        now = self._now()
        ctl = await self.db.fetchall(f"SELECT controller_id, controller_name, status, observed_state, health_status, last_health_check FROM ro_controllers WHERE workspace_id=?{vsql} ORDER BY controller_name", (ws, *vp))
        ep = await self.db.fetchall(f"SELECT endpoint_id, endpoint_name, status, health_status, last_health_check FROM ro_endpoints WHERE workspace_id=?{vsql} ORDER BY endpoint_name", (ws, *vp))
        timeline = await self.db.fetchall(f"SELECT h.controller_id, h.checked_at, h.overall, h.observed_state FROM ro_controller_health h JOIN ro_controllers c ON c.controller_id=h.controller_id "
                                          f"WHERE h.workspace_id=?{vsql.replace('campaign_id', 'c.campaign_id')} ORDER BY h.checked_at DESC LIMIT 200", (ws, *vp))
        fails = await self.db.fetchall(f"SELECT event_type, COUNT(*) AS n FROM ro_events WHERE workspace_id=?{vsql} AND result IN ('denied','failure') AND occurred_at>? GROUP BY event_type ORDER BY n DESC LIMIT 20", (ws, *vp, now - 86400))
        recent_err = await self.db.fetchall(f"SELECT seq,event_type,occurred_at,resource_kind,resource_id,payload FROM ro_events WHERE workspace_id=?{vsql} AND result IN ('denied','failure') ORDER BY seq DESC LIMIT 20", (ws, *vp))
        ses = {r["connection_status"]: r["n"] for r in await self.db.fetchall(f"SELECT connection_status, COUNT(*) AS n FROM ro_sessions WHERE workspace_id=?{vsql} GROUP BY connection_status", (ws, *vp))}
        return {"controllers": ctl, "endpoints": ep, "controller_timeline": timeline, "failures_24h": fails, "sessions": ses, "recent_errors": [{**r, "payload": self.jl(r["payload"], {})} for r in recent_err],
                "authentication_failures_24h": sum(r["n"] for r in fails if r["event_type"] in ("heartbeat.rejected", "enrollment.refused"))}

    async def refresh_metrics(self) -> None:
        """Set the gauges from real rows (called by the worker and before a scrape). Counters/histograms are updated at the event, not here."""
        await self.ensure_schema()
        for r in await self.db.fetchall("SELECT status, COUNT(*) AS n FROM ro_controllers GROUP BY status"):
            METRICS.set("controllers", r["n"], r["status"])
        for r in await self.db.fetchall("SELECT health_status, COUNT(*) AS n FROM ro_endpoints GROUP BY health_status"):
            METRICS.set("endpoints", r["n"], r["health_status"])
        for r in await self.db.fetchall("SELECT connection_status, COUNT(*) AS n FROM ro_sessions GROUP BY connection_status"):
            METRICS.set("sessions", r["n"], r["connection_status"])
        n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_certificates WHERE status='active' AND not_after>? AND not_after<?", (self._now(), self._now() + 14 * 86400)))["n"]
        METRICS.set("cert_expiring", n)
