"""Enrollment, agent inventory, authenticated session lifecycle and heartbeat processing.

What an agent can do: (1) enroll once with a one-time token + CSR, (2) send signed heartbeats (identity proof = signature with the key of its current client certificate;
timestamps fresh and strictly increasing; bounded frequency). A heartbeat proves "this identity is alive", nothing about any assessment, by itself.

Task dispatch (tasks.py, TaskOpsMixin): a later, deliberate addition. A successfully authenticated heartbeat MAY also carry due tasks in its response (queued by an
operator through queue_task, scope- and campaign-state-checked, permission-gated). This is the only place anything resembling "work" is returned to an agent, it only
ever happens after the heartbeat's own signature check has passed, and every dispatch/result is a hash-chained ro_events entry like everything else here."""
from __future__ import annotations

import hashlib
import math
import os
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.agents import heartbeat_message, verify_agent_signature
from siorf.campaigns.governance import Actor, _err, in_testing_window
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import states as st
from siorf.redteam_ops.base import METRICS, OpsBase, clean, valid_name

HB_SKEW = 120
HB_MIN_INTERVAL = float(os.getenv("REDTEAM_HEARTBEAT_MIN_SECONDS", "5"))
SESSION_TTL = float(os.getenv("REDTEAM_SESSION_TTL_SECONDS", "3600"))
SESSION_MAX = float(os.getenv("REDTEAM_SESSION_MAX_SECONDS", str(24 * 3600)))
IDLE_AFTER, DISCONNECT_AFTER = 120.0, 600.0
_LIVE_SQL = "('REGISTERED','CONNECTING','CONNECTED','IDLE')"


class AgentOpsMixin(OpsBase):
    async def _agent_row(self, ws: str, aid: str, vis=None) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT a.*, g.name AS agent_name, g.hostname, g.platform, g.version AS agent_version, g.status AS identity_status FROM ro_agents a "
                                   "JOIN cg_agents g ON g.agent_id=a.agent_id WHERE a.workspace_id=? AND a.agent_id=?", (ws, aid))
        if not a:
            raise _err("agent not found", 404)
        self.need_visible(vis, a["campaign_id"], "agent")
        return a

    def _health_of(self, a: Dict[str, Any]) -> Dict[str, Any]:
        """Derived from observations only: registration alone never implies health. `degraded` = heartbeating (otherwise online) but its last authenticated report said degraded or unhealthy;
        `reported` keeps which of the two. An agent that stopped heartbeating is stale/offline whatever it last reported."""
        now = self._now()
        if a["enrollment_status"] == "revoked":
            state = "revoked"
        elif a["enrollment_status"] == "pending":
            state = "awaiting_enrollment"
        elif not a["last_seen_at"]:
            state = "never_seen"
        else:
            age = now - a["last_seen_at"]
            state = "online" if age <= IDLE_AFTER else "stale" if age <= DISCONNECT_AFTER else "offline"
            if state == "online" and a["last_health_status"] in ("degraded", "unhealthy"):
                state = "degraded"
        return {"state": state, "reported": a["last_health_status"], "last_seen_at": a["last_seen_at"]}

    def _agent_out(self, a: Dict[str, Any], cert: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        out = {k: a[k] for k in ("agent_id", "workspace_id", "campaign_id", "asset_id", "controller_id", "endpoint_id", "agent_name", "operating_system", "architecture", "enrollment_status",
                                 "registered_at", "last_seen_at", "last_health_status", "revoked_at", "expiration_time")}
        out["agent_version"] = a.get("agent_version")
        out["hostname"] = a.get("hostname")
        out["health"] = self._health_of(a)
        if cert is not None:
            days = (cert["not_after"] - self._now()) / 86400
            out["certificate"] = {"serial": cert["serial"], "fingerprint": cert["fingerprint"], "not_after": cert["not_after"], "days_remaining": round(days, 1),
                                  "state": "expired" if days <= 0 else "expiring" if days < 14 else "valid"}
        return out

    # ------------------------------------------------------------------ sessions: internal helpers
    async def _end_sessions(self, ws: str, col: str, val: str, to: str, reason: str, actor: str, corr: Optional[str] = None) -> int:
        assert col in ("agent_id", "controller_id", "endpoint_id", "campaign_id", "cert_serial", "session_id")
        n = 0
        for s in await self.db.fetchall(f"SELECT * FROM ro_sessions WHERE workspace_id=? AND {col}=? AND connection_status IN {_LIVE_SQL}", (ws, val)):
            n += int(await self._set_session(ws, s, to, reason, actor, corr))
        return n

    async def _set_session(self, ws: str, s: Dict[str, Any], to: str, reason: str, actor: str, corr: Optional[str] = None) -> bool:
        try:
            st.check(st.SESSION_TRANSITIONS, "session", s["connection_status"], to)
        except IntelligenceError:
            return False
        now = self._now()
        await self.db.execute("UPDATE ro_sessions SET connection_status=?, disconnected_at=?, termination_reason=?, row_version=row_version+1 WHERE workspace_id=? AND session_id=? AND connection_status=?",
                              (to, now, reason[:300], ws, s["session_id"], s["connection_status"]))
        await self._event(ws, s["campaign_id"], actor, f"session.{to.lower()}", "session", s["session_id"], "success", {"from": s["connection_status"], "reason": reason, "agent_id": s["agent_id"]}, corr)
        return True

    # ------------------------------------------------------------------ enrollment (operator side)
    async def create_enrollment(self, ws: str, actor: Actor, campaign_id: str, controller_id: str, asset_id: str, agent_name: str, endpoint_id: Optional[str] = None,
                                ttl_seconds: int = 3600, corr: Optional[str] = None) -> Dict[str, Any]:
        """Steps 1-4 of the enrollment workflow: validate campaign authorization, controller/endpoint admission, asset ownership + scope, then issue a short-lived one-time
        enrollment authorization. The token is returned ONCE and stored only as a hash."""
        await self.ensure_schema()
        await self._campaign(ws, campaign_id, actor, "write", operational=True)
        name = valid_name(agent_name, "agent_name")
        ctl = await self._ctl(ws, controller_id)
        if ctl["campaign_id"] != campaign_id:
            raise _err("controller does not belong to this campaign", 409)
        if ctl["status"] not in st.CONTROLLER_SERVING:
            raise _err(f"controller is {ctl['status']}; agents can only be enrolled through a READY or DEGRADED controller", 409)
        ep, pol = None, {"max_token_ttl_seconds": 3600, "allowed_platforms": []}
        if endpoint_id:
            ep = await self._ep(ws, endpoint_id)
            if ep["controller_id"] != controller_id or ep["campaign_id"] != campaign_id:
                raise _err("endpoint does not belong to this controller/campaign", 409)
            if ep["status"] != "active" or (ep["expires_at"] and ep["expires_at"] <= self._now()):
                raise _err(f"endpoint is {ep['status'] if ep['status'] != 'active' else 'expired'}; it must be active", 409)
            pol = self.jl(ep["enrollment_policy"], pol)
        if not 60 <= int(ttl_seconds) <= int(pol["max_token_ttl_seconds"]):
            raise _err(f"ttl_seconds must be between 60 and {pol['max_token_ttl_seconds']} (endpoint policy)", 422)
        try:
            scope = await self._asset_in_scope(ws, campaign_id, asset_id)
        except IntelligenceError as exc:
            await self._event(ws, campaign_id, actor.user_id, "enrollment.refused", "asset", asset_id, "denied", {"reason": str(exc)}, corr)
            raise
        if await self.db.fetchone("SELECT 1 AS x FROM ro_agents WHERE workspace_id=? AND campaign_id=? AND asset_id=? AND enrollment_status IN ('pending','enrolled')", (ws, campaign_id, asset_id)):
            raise _err("this asset already has a pending or enrolled agent in this campaign", 409)
        created = await self.cg.create_agent(ws, actor, name, int(ttl_seconds))
        aid, now = created["agent_id"], self._now()
        eid = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO ro_enrollments (enrollment_id,workspace_id,campaign_id,controller_id,endpoint_id,asset_id,agent_id,agent_name,status,expires_at,requested_by,created_at,scope_decision) "
                                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (eid, ws, campaign_id, controller_id, endpoint_id, asset_id, aid, name, "pending", created["token_expires_at"], actor.user_id, now, self.js(scope["decision"])))
            await self.db.execute("INSERT INTO ro_agents (agent_id,workspace_id,campaign_id,asset_id,controller_id,endpoint_id,enrollment_id,enrollment_status,registered_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (aid, ws, campaign_id, asset_id, controller_id, endpoint_id, eid, "pending", now))
        except Exception:
            try:
                await self.cg.revoke_agent(ws, actor, aid, "enrollment bookkeeping failed")
            except Exception:
                pass
            raise
        await self._event(ws, campaign_id, actor.user_id, "enrollment.created", "enrollment", eid, "success", {"agent_id": aid, "asset_id": asset_id, "controller_id": controller_id,
                          "endpoint_id": endpoint_id, "expires_at": created["token_expires_at"], "scope": scope["decision"]["reason"]}, corr)
        METRICS.inc("enroll", "requested")
        return {"enrollment_id": eid, "agent_id": aid, "status": "pending", "expires_at": created["token_expires_at"], "enrollment_token": created["enrollment_token"],
                "note": "shown once; only its hash is stored. The agent presents it with a CSR to the gateway enroll call."}

    async def _require_admin_and_roe(self, actor: Actor, campaign_id: str, what: str) -> None:
        """Hard gate for anything that issues a durable, credentialed artifact (an enrollment payload, a certificate renewal token): the platform
        agents:admin permission (not just agents:operate + a campaign role) AND an approved, currently-in-window rules of engagement document. Unlike
        the advisory ROE checks on an already-dispatched diagnostic task (see tasks.py in this package and in agentfleet), this stays hard by product
        decision: a credentialed artifact outlives the request that created it and is much harder to walk back than one bounded diagnostic."""
        if not actor.admin and "agents:admin" not in actor.perms:
            raise _err(f"{what} requires the agents:admin permission", 403)
        roe = await self.db.fetchone("SELECT rules FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (campaign_id,))
        if not roe:
            raise _err(f"no approved rules of engagement for this campaign; {what} needs one", 403)
        rules = self.jl(roe["rules"], {})
        if rules.get("testing_windows") and not in_testing_window(rules["testing_windows"], self._now()):
            raise _err("outside the approved testing window", 403)

    async def generate_agent_payload(self, ws: str, actor: Actor, campaign_id: str, controller_id: str, asset_id: str, agent_name: str, endpoint_id: Optional[str] = None,
                                     ttl_seconds: int = 3600, corr: Optional[str] = None) -> Dict[str, Any]:
        """A ready-to-use enrollment payload (controller endpoint + CA + one-time token), gated stricter than a plain enrollment request (see
        _require_admin_and_roe)."""
        await self._require_admin_and_roe(actor, campaign_id, "generating an agent payload")
        enr = await self.create_enrollment(ws, actor, campaign_id, controller_id, asset_id, agent_name, endpoint_id, ttl_seconds, corr)
        ep = await self.db.fetchone("SELECT hostname, port, protocol FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, endpoint_id)) if endpoint_id else None
        ctl = await self.db.fetchone("SELECT endpoint_reference FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, controller_id))
        controller_endpoint = (f"{ep['protocol']}://{ep['hostname']}:{ep['port']}") if ep else ((ctl or {}).get("endpoint_reference"))
        payload = {"format": "anaveshak-agent-enrollment/1", "agent_id": enr["agent_id"], "enrollment_id": enr["enrollment_id"], "controller_endpoint": controller_endpoint,
                  "ca_pem": self.cg.ca.pem, "enrollment_token": enr["enrollment_token"], "token_expires_at": enr["expires_at"],
                  "note": "shown once; feed this to the agent installer/config. Only the token's hash is stored on the platform."}
        await self._event(ws, campaign_id, actor.user_id, "payload.generated", "enrollment", enr["enrollment_id"], "success", {"agent_id": enr["agent_id"], "controller_id": controller_id}, corr)
        return payload

    async def list_enrollments(self, ws: str, actor: Actor, status: Optional[str] = None, campaign_id: Optional[str] = None, q: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("campaign_id", campaign_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        if q:
            where += " AND (agent_name LIKE ? OR asset_id LIKE ?)"; params += [f"%{q[:100]}%"] * 2
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_enrollments WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_enrollments WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._enr_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    def _enr_out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: r[k] for k in ("enrollment_id", "workspace_id", "campaign_id", "controller_id", "endpoint_id", "asset_id", "agent_id", "agent_name", "status", "expires_at", "requested_by", "created_at",
                                 "enrolled_at", "revoked_at", "revoke_reason", "remote_addr")}
        out["scope_decision"] = self.jl(r.get("scope_decision"), {})
        return out

    async def get_enrollment(self, ws: str, actor: Actor, eid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM ro_enrollments WHERE workspace_id=? AND enrollment_id=?", (ws, eid))
        if not r:
            raise _err("enrollment not found", 404)
        self.need_visible(await self.visibility(ws, actor), r["campaign_id"], "enrollment")
        out = self._enr_out(r)
        out["certificates"] = await self.agent_certificates(ws, actor, r["agent_id"])
        out["history"] = [dict(e, payload=self.jl(e["payload"], {})) for e in await self.db.fetchall(
            "SELECT seq,event_type,actor,result,occurred_at,payload FROM ro_events WHERE workspace_id=? AND resource_id IN (?,?) ORDER BY seq DESC LIMIT 100", (ws, eid, r["agent_id"]))]
        return out

    # ------------------------------------------------------------------ enrollment (agent side, token gated)
    async def enroll_agent(self, token: str, csr_pem: str, hostname: Optional[str], platform: Optional[str], version: Optional[str], arch: Optional[str], remote_addr: Optional[str]) -> Dict[str, Any]:
        await self.ensure_schema()
        bad = _err("enrollment rejected", 401)
        t = await self.db.fetchone("SELECT * FROM cg_agent_tokens WHERE token_hash=?", (hashlib.sha256((token or "").encode()).hexdigest(),))
        if not t or t["used_at"] is not None or t["expires_at"] < self._now():
            METRICS.inc("auth_fail", "enroll_token")
            raise bad
        ws, aid = t["workspace_id"], t["agent_id"]
        enr = await self.db.fetchone("SELECT * FROM ro_enrollments WHERE workspace_id=? AND agent_id=? AND status IN ('pending','enrolled')", (ws, aid))
        if not enr:
            METRICS.inc("auth_fail", "enroll_unbound")
            raise bad
        renewal = enr["status"] == "enrolled"

        async def refuse(reason: str) -> None:
            METRICS.inc("auth_fail", "enroll_policy"); METRICS.inc("enroll", "refused")
            if not self._throttled(f"enr:{aid}:{reason}"):
                await self._event(ws, enr["campaign_id"], f"agent:{aid}", "enrollment.refused", "enrollment", enr["enrollment_id"], "denied", {"reason": reason, "remote_addr": remote_addr})
            raise bad

        if not renewal and enr["expires_at"] < self._now():
            await self.db.execute("UPDATE ro_enrollments SET status='expired' WHERE enrollment_id=? AND status='pending'", (enr["enrollment_id"],))
            await self._cancel_pending_agent(ws, aid, "enrollment expired", "system:ops")
            await refuse("enrollment expired")
        try:
            camp = await self.cg._load(ws, enr["campaign_id"])
        except IntelligenceError:
            await refuse("campaign not found")
        if camp["status"] != "active":
            await refuse(f"campaign is {camp['status']}")
        ctl = await self.db.fetchone("SELECT * FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, enr["controller_id"]))
        if not ctl or ctl["status"] not in st.CONTROLLER_SERVING:
            await refuse(f"controller is {ctl['status'] if ctl else 'missing'}")
        ep = await self.db.fetchone("SELECT * FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, enr["endpoint_id"])) if enr["endpoint_id"] else None
        why = await self.endpoint_admission(ws, ep, remote_addr)
        if why:
            await refuse(why)
        try:
            await self._asset_in_scope(ws, enr["campaign_id"], enr["asset_id"])
        except IntelligenceError as exc:
            await refuse(f"asset: {exc}")
        allowed = self.jl(ep["enrollment_policy"], {}).get("allowed_platforms") if ep else []
        if allowed and (platform or "").lower() not in allowed:
            await refuse("platform not allowed by the endpoint enrollment policy")
        days = max(1, min(int(os.getenv("AGENT_CERT_DAYS", "30")), math.ceil(((camp["expires_at"] or (self._now() + 30 * 86400)) - self._now()) / 86400)))   # a certificate never outlives its campaign by more than a day
        res = await self.cg.enroll(token, csr_pem, hostname, platform, version, remote_addr, cert_days=days, via_ops=True)          # one-time token burn + CA signature (CSR errors pass through)
        now = self._now()
        await self.db.execute("UPDATE ro_enrollments SET status='enrolled', enrolled_at=COALESCE(enrolled_at,?), remote_addr=? WHERE enrollment_id=?", (now, remote_addr, enr["enrollment_id"]))
        await self.db.execute("UPDATE ro_agents SET enrollment_status='enrolled', operating_system=?, architecture=?, expiration_time=?, row_version=row_version+1 WHERE agent_id=?",
                              ((platform or "")[:100] or None, (arch or "")[:50] or None, res["not_after"], aid))
        await self.mirror_agent_certificate(ws, aid, res["certificate_pem"], res["serial"], f"agent:{aid}")
        rotated = 0
        if renewal:
            rotated = await self._end_sessions(ws, "agent_id", aid, "DISCONNECTED", "certificate rotated; identity re-bound", f"agent:{aid}")
        await self._event(ws, enr["campaign_id"], f"agent:{aid}", "agent.certificate_rotated" if renewal else "agent.enrolled", "agent", aid, "success",
                          {"serial": res["serial"], "not_after": res["not_after"], "remote_addr": remote_addr, "sessions_ended": rotated, "asset_id": enr["asset_id"]})
        METRICS.inc("enroll", "rotated" if renewal else "success")
        return {"agent_id": aid, "workspace_id": ws, "certificate_pem": res["certificate_pem"], "ca_pem": res["ca_pem"], "serial": res["serial"], "not_after": res["not_after"],
                "heartbeat": {"signed_with": "the private key of this certificate", "message": "anaveshak-heartbeat|<agent_id>|<ts repr>|<sha256 of canonical report json>", "min_interval_seconds": HB_MIN_INTERVAL}}

    async def rotate_agent_certificate(self, ws: str, actor: Actor, agent_id: str, ttl_seconds: int = 3600, corr: Optional[str] = None) -> Dict[str, Any]:
        """Issue a one-time renewal token. The agent generates a NEW key, enrolls again with a CSR, and the old certificate is superseded (sessions are re-bound)."""
        a = await self._agent_row(ws, agent_id)
        await self._campaign(ws, a["campaign_id"], actor, "write", operational=True)
        if a["enrollment_status"] != "enrolled":
            raise _err(f"agent is {a['enrollment_status']}; only enrolled agents can rotate", 409)
        tok = await self.cg.issue_renewal_token(ws, actor, agent_id, int(ttl_seconds))
        await self._event(ws, a["campaign_id"], actor.user_id, "agent.rotation_requested", "agent", agent_id, "success", {"token_expires_at": tok["token_expires_at"]}, corr)
        return {"agent_id": agent_id, "enrollment_token": tok["enrollment_token"], "token_expires_at": tok["token_expires_at"], "note": "shown once"}

    # ------------------------------------------------------------------ heartbeat (agent side, signature gated)
    async def heartbeat(self, agent_id: str, ts: float, report: Dict[str, Any], signature_b64: str, remote_addr: Optional[str]) -> Dict[str, Any]:
        await self.ensure_schema()
        now = self._now()
        a = await self.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (agent_id,))
        if not a:
            METRICS.inc("auth_fail", "unknown_agent")
            raise _err("heartbeat rejected", 401)
        ws, cid = a["workspace_id"], a["campaign_id"]

        async def refuse(reason: str, klass: str, code: int = 401) -> None:
            METRICS.inc("auth_fail", klass)
            if not self._throttled(f"hb:{agent_id}:{reason}"):
                await self._event(ws, cid, f"agent:{agent_id}", "heartbeat.rejected", "agent", agent_id, "denied", {"reason": reason, "remote_addr": remote_addr})
            raise _err("heartbeat rejected", code)

        if a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            await refuse(f"agent is {a['enrollment_status']}", "revoked")
        cert = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE workspace_id=? AND agent_id=? AND status='active'", (ws, agent_id))
        if not cert:
            await refuse("no active certificate", "cert")
        if cert["not_after"] <= now:
            await refuse("certificate expired", "cert")
        if cert["not_before"] > now + 60:
            await refuse("certificate not yet valid", "cert")
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            await refuse("bad timestamp", "format")
        if abs(now - ts) > HB_SKEW:
            await refuse("timestamp outside the allowed skew", "replay")
        digest = hashlib.sha256(self.js(report).encode()).hexdigest()
        if not verify_agent_signature(cert["pem"], heartbeat_message(agent_id, ts, digest), signature_b64):
            await refuse("signature invalid", "signature")
        if a["last_heartbeat_ts"] is not None and ts <= a["last_heartbeat_ts"]:
            await refuse("replayed or reordered heartbeat", "replay")
        if a["last_heartbeat_ts"] is not None and ts - a["last_heartbeat_ts"] < HB_MIN_INTERVAL:
            raise _err("heartbeats are limited to one per %s seconds" % HB_MIN_INTERVAL, 429)
        # ---- authorization (every heartbeat re-checks the governance state: suspension/expiry/scope change takes effect immediately)
        try:
            camp = await self.cg._load(ws, cid)
        except IntelligenceError:
            await refuse("campaign missing", "policy")
        if camp["status"] != "active":
            await self._end_sessions(ws, "agent_id", agent_id, "REVOKED", f"campaign is {camp['status']}", "system:ops")
            await refuse(f"campaign is {camp['status']}", "policy")
        ctl = await self.db.fetchone("SELECT * FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, a["controller_id"]))
        if not ctl or ctl["status"] not in st.CONTROLLER_SERVING:
            await refuse(f"controller is {ctl['status'] if ctl else 'missing'}", "policy")
        ep = await self.db.fetchone("SELECT * FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, a["endpoint_id"])) if a["endpoint_id"] else None
        why = await self.endpoint_admission(ws, ep, remote_addr)
        if why:
            await refuse(why, "policy")
        try:
            await self._asset_in_scope(ws, cid, a["asset_id"])
        except IntelligenceError as exc:
            await self._end_sessions(ws, "agent_id", agent_id, "REVOKED", "asset left the campaign scope", "system:ops")
            await refuse(f"asset: {exc}", "policy")
        # ---- report validation (authenticated now, so a precise 422 is fine)
        hs = report.get("health_status", "healthy")
        if hs not in st.AGENT_HEALTH:
            raise _err(f"health_status must be one of {list(st.AGENT_HEALTH)}", 422)
        res = report.get("resource_summary") or {}
        if not isinstance(res, dict) or len(res) > 20 or any(not isinstance(v, (int, float, str)) or (isinstance(v, str) and len(v) > 60) for v in res.values()):
            raise _err("resource_summary must be a flat object of at most 20 numbers/short strings", 422)
        ver = str(report.get("agent_version") or report.get("version") or "")[:50] or None
        conn = str(report.get("connection_status") or "ok")[:30]
        # ---- session lifecycle
        cert_end = cert["not_after"]
        hard_end = min(cert_end, camp["expires_at"] or cert_end)
        live = await self.db.fetchone(f"SELECT * FROM ro_sessions WHERE workspace_id=? AND agent_id=? AND connection_status IN {_LIVE_SQL} ORDER BY created_at DESC LIMIT 1", (ws, agent_id))
        if live and (live["cert_serial"] != cert["serial"] or live["expiration_time"] <= now):
            await self._set_session(ws, live, "EXPIRED" if live["expiration_time"] <= now else "DISCONNECTED", "session expired" if live["expiration_time"] <= now else "identity changed (certificate rotated)", "system:ops")
            live = None
        if not live:
            if ep is not None:
                n = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_sessions WHERE workspace_id=? AND endpoint_id=? AND connection_status IN {_LIVE_SQL}", (ws, ep["endpoint_id"])))["n"]
                if n >= ep["connection_limit"]:
                    await refuse("endpoint connection limit reached", "policy", 429)
            sid = str(uuid.uuid4())
            for a_, b_ in (("REGISTERED", "CONNECTING"), ("CONNECTING", "CONNECTED")):
                st.check(st.SESSION_TRANSITIONS, "session", a_, b_)
            await self.db.execute("INSERT INTO ro_sessions (session_id,workspace_id,agent_id,controller_id,endpoint_id,campaign_id,authenticated_identity,cert_serial,connection_status,connected_at,last_seen_at,"
                                  "expiration_time,max_expiration_time,remote_addr,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (sid, ws, agent_id, a["controller_id"], a["endpoint_id"], cid, f"CN={agent_id}", cert["serial"], "CONNECTED", now, now, min(now + SESSION_TTL, hard_end),
                                   min(now + SESSION_MAX, hard_end), remote_addr, now))
            await self._event(ws, cid, f"agent:{agent_id}", "session.connected", "session", sid, "success", {"agent_id": agent_id, "transitions": ["REGISTERED", "CONNECTING", "CONNECTED"],
                              "cert_serial": cert["serial"], "remote_addr": remote_addr})
        else:
            sid, renew_to = live["session_id"], live["expiration_time"]
            if live["expiration_time"] - now < SESSION_TTL * 0.25:                                             # renewal window: bounded by max lifetime, cert and campaign
                renew_to = min(now + SESSION_TTL, live["max_expiration_time"], hard_end)
            await self.db.execute("UPDATE ro_sessions SET connection_status='CONNECTED', last_seen_at=?, remote_addr=?, expiration_time=?, row_version=row_version+1 WHERE session_id=?", (now, remote_addr, renew_to, sid))
            if live["connection_status"] == "IDLE":
                await self._event(ws, cid, f"agent:{agent_id}", "session.connected", "session", sid, "success", {"from": "IDLE", "agent_id": agent_id})
            if renew_to != live["expiration_time"]:
                await self._event(ws, cid, f"agent:{agent_id}", "session.renewed", "session", sid, "success", {"expiration_time": renew_to})
        exp = (await self.db.fetchone("SELECT expiration_time FROM ro_sessions WHERE session_id=?", (sid,)))["expiration_time"]
        await self.db.execute("INSERT INTO ro_agent_health (obs_id,workspace_id,agent_id,session_id,observed_at,status,agent_version,connection_status,resources) VALUES (?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, agent_id, sid, now, hs, ver, conn, self.js(res)))
        await self.db.execute("UPDATE ro_agents SET last_seen_at=?, last_health_status=?, last_report=?, last_heartbeat_ts=?, row_version=row_version+1 WHERE agent_id=?", (now, hs, self.js(clean(report)), ts, agent_id))
        await self.db.execute("UPDATE cg_agents SET last_seen=?, health=?, version=COALESCE(?,version) WHERE agent_id=?", (now, self.js({"last_agent_ts": ts, "report": clean(report)}), ver, agent_id))
        tasks = await self._dispatch_due_tasks(ws, agent_id)
        return {"ok": True, "server_time": now, "session_id": sid, "session_expires_at": exp, "min_interval_seconds": HB_MIN_INTERVAL, "tasks": tasks}

    # ------------------------------------------------------------------ inventory
    async def list_agents(self, ws: str, actor: Actor, q: Optional[str] = None, campaign_id: Optional[str] = None, asset_id: Optional[str] = None, controller_id: Optional[str] = None,
                          status: Optional[str] = None, health: Optional[str] = None, operating_system: Optional[str] = None, version: Optional[str] = None,
                          sort: str = "registered_at", order: str = "desc", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor), "a.campaign_id")
        where, params = "a.workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("a.campaign_id", campaign_id), ("a.asset_id", asset_id), ("a.controller_id", controller_id), ("a.enrollment_status", status), ("a.operating_system", operating_system), ("g.version", version)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        if q:
            where += " AND (g.name LIKE ? OR COALESCE(g.hostname,'') LIKE ? OR a.asset_id LIKE ?)"; params += [f"%{q[:100]}%"] * 3
        sort_col = {"registered_at": "a.registered_at", "last_seen_at": "a.last_seen_at", "agent_name": "g.name", "enrollment_status": "a.enrollment_status", "expiration_time": "a.expiration_time"}.get(sort, "a.registered_at")
        direction = "ASC" if str(order).lower() == "asc" else "DESC"
        limit, offset = self.page(limit, offset)
        base = f"FROM ro_agents a JOIN cg_agents g ON g.agent_id=a.agent_id WHERE {where}"
        rows = await self.db.fetchall(f"SELECT a.*, g.name AS agent_name, g.hostname, g.platform, g.version AS agent_version, g.status AS identity_status {base} ORDER BY {sort_col} {direction} LIMIT 5000", tuple(params))
        items = []
        for r in rows:
            cert = await self.db.fetchone("SELECT serial,fingerprint,not_after FROM cg_agent_certs WHERE agent_id=? AND status='active'", (r["agent_id"],))
            items.append(self._agent_out(r, cert))
        if health:                                                       # health is derived, so it is filtered after the fact
            items = [i for i in items if i["health"]["state"] == health]
        total = len(items)
        return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset}

    async def get_agent(self, ws: str, actor: Actor, aid: str) -> Dict[str, Any]:
        a = await self._agent_row(ws, aid, await self.visibility(ws, actor))
        cert = await self.db.fetchone("SELECT serial,fingerprint,not_after FROM cg_agent_certs WHERE agent_id=? AND status='active'", (aid,))
        out = self._agent_out(a, cert)
        out["last_report"] = clean(self.jl(a["last_report"], {}))
        enr = await self.db.fetchall("SELECT * FROM ro_enrollments WHERE workspace_id=? AND agent_id=? ORDER BY created_at DESC", (ws, aid))
        out["enrollment_history"] = [self._enr_out(e) for e in enr]
        out["certificates"] = await self.agent_certificates(ws, actor, aid)
        out["recent_sessions"] = [self._ses_out(s) for s in await self.db.fetchall("SELECT * FROM ro_sessions WHERE workspace_id=? AND agent_id=? ORDER BY created_at DESC LIMIT 20", (ws, aid))]
        out["revocations"] = [dict(r, enforcement=self.jl(r["enforcement"], {})) for r in await self.db.fetchall(
            "SELECT revocation_id,resource_kind,resource_id,state,reason,requested_by,requested_at,enforced_at,enforcement FROM ro_revocations WHERE workspace_id=? AND ((resource_kind='agent' AND resource_id=?) OR "
            "(resource_kind='enrollment' AND resource_id IN (SELECT enrollment_id FROM ro_enrollments WHERE agent_id=?))) ORDER BY requested_at DESC", (ws, aid, aid))]
        return out

    async def agent_health(self, ws: str, actor: Actor, aid: str, limit: int = 100) -> Dict[str, Any]:
        a = await self._agent_row(ws, aid, await self.visibility(ws, actor))
        rows = await self.db.fetchall("SELECT obs_id,session_id,observed_at,status,agent_version,connection_status,resources FROM ro_agent_health WHERE workspace_id=? AND agent_id=? ORDER BY observed_at DESC LIMIT ?",
                                      (ws, aid, max(1, min(int(limit), 500))))
        return {"agent_id": aid, "health": self._health_of(a), "history": [{**r, "resources": self.jl(r["resources"], {})} for r in rows],
                "note": "observations come from authenticated heartbeats only; a heartbeat says the identity is alive, not that any assessment ran"}

    # ------------------------------------------------------------------ sessions: read side
    def _ses_out(self, s: Dict[str, Any]) -> Dict[str, Any]:
        keys = ("session_id", "workspace_id", "agent_id", "controller_id", "endpoint_id", "campaign_id", "authenticated_identity", "cert_serial", "connection_status", "connected_at", "last_seen_at",
                "disconnected_at", "expiration_time", "max_expiration_time", "termination_reason", "remote_addr", "created_at")
        return {k: s.get(k) for k in keys}

    async def list_sessions(self, ws: str, actor: Actor, agent_id: Optional[str] = None, state: Optional[str] = None, campaign_id: Optional[str] = None, controller_id: Optional[str] = None,
                            limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("agent_id", agent_id), ("connection_status", state), ("campaign_id", campaign_id), ("controller_id", controller_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_sessions WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_sessions WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._ses_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_session(self, ws: str, actor: Actor, sid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        s = await self.db.fetchone("SELECT * FROM ro_sessions WHERE workspace_id=? AND session_id=?", (ws, sid))
        if not s:
            raise _err("session not found", 404)
        self.need_visible(await self.visibility(ws, actor), s["campaign_id"], "session")
        out = self._ses_out(s)
        out["history"] = [dict(e, payload=self.jl(e["payload"], {})) for e in await self.db.fetchall("SELECT seq,event_type,actor,result,occurred_at,payload FROM ro_events WHERE workspace_id=? AND resource_id=? ORDER BY seq", (ws, sid))]
        return out
