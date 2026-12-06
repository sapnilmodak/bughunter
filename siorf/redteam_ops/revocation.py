"""Revocation of enrollments, agents, certificates, sessions, endpoints and controllers.

Three facts are kept apart and never conflated:
  REQUESTED  - an authorized administrator asked for it (persisted first, so a crash cannot lose the decision);
  ENFORCED   - the PLATFORM verified (by reading the state back) that future authentication/admission is refused and applicable live sessions are ended;
  remote confirmation - whether the remote process actually stopped. The platform cannot observe that, so every ENFORCED record says `remote_confirmed: false` explicitly.
A failure leaves REVOCATION_FAILED (or PENDING when only part of it could be verified) and the reconciliation worker retries with backoff; nothing is reported as enforced
that was not verified."""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import states as st
from siorf.redteam_ops.base import METRICS, OpsBase

MAX_ATTEMPTS = 6
NOTE = "enforced on the platform: future authentication is refused and applicable live sessions were ended. The remote process was not observed to stop."


class RevocationMixin(OpsBase):
    async def _target_campaign(self, ws: str, kind: str, rid: str) -> Optional[str]:
        tbl = {"agent": ("ro_agents", "agent_id"), "session": ("ro_sessions", "session_id"), "controller": ("ro_controllers", "controller_id"), "endpoint": ("ro_endpoints", "endpoint_id"),
               "enrollment": ("ro_enrollments", "enrollment_id")}.get(kind)
        if kind == "certificate":
            c = await self.db.fetchone("SELECT agent_id FROM cg_agent_certs WHERE workspace_id=? AND serial=?", (ws, rid))
            if not c:
                return None
            r = await self.db.fetchone("SELECT campaign_id FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, c["agent_id"]))
            return r["campaign_id"] if r else None
        r = await self.db.fetchone(f"SELECT campaign_id FROM {tbl[0]} WHERE workspace_id=? AND {tbl[1]}=?", (ws, rid))
        return r["campaign_id"] if r else None

    async def revoke(self, ws: str, actor: Actor, kind: str, rid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if kind not in st.REVOCABLE:
            raise _err(f"kind must be one of {list(st.REVOCABLE)}", 422)
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        cid = await self._target_campaign(ws, kind, rid)
        if cid is None:
            raise _err(f"{kind} not found", 404)
        await self._campaign(ws, cid, actor, "manage")                    # campaign lead (or platform admin); revocation is allowed in ANY campaign state, even suspended/expired
        existing = await self.db.fetchone("SELECT * FROM ro_revocations WHERE workspace_id=? AND resource_kind=? AND resource_id=?", (ws, kind, rid))
        if existing and existing["state"] == "REVOCATION_ENFORCED":
            raise _err(f"{kind} is already revoked (enforced)", 409)
        now = self._now()
        if existing:
            rev_id = existing["revocation_id"]
            await self.db.execute("UPDATE ro_revocations SET reason=?, requested_by=?, requested_at=? WHERE revocation_id=?", (reason[:500], actor.user_id, now, rev_id))
        else:
            rev_id = str(uuid.uuid4())
            await self.db.execute("INSERT INTO ro_revocations (revocation_id,workspace_id,campaign_id,resource_kind,resource_id,state,reason,requested_by,requested_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (rev_id, ws, cid, kind, rid, "REVOCATION_REQUESTED", reason[:500], actor.user_id, now))
        await self._event(ws, cid, actor.user_id, "revocation.requested", kind, rid, "success", {"revocation_id": rev_id, "reason": reason[:500]}, corr)
        return await self._enforce(ws, rev_id, actor, corr)

    async def _enforce(self, ws: str, rev_id: str, actor: Actor, corr: Optional[str] = None) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM ro_revocations WHERE workspace_id=? AND revocation_id=?", (ws, rev_id))
        kind, rid, reason = r["resource_kind"], r["resource_id"], r["reason"]
        t0 = time.perf_counter()
        try:
            detail = await getattr(self, f"_enforce_{kind}")(ws, rid, reason, actor, corr)
            ok = detail.pop("verified")
            new = "REVOCATION_ENFORCED" if ok else "REVOCATION_PENDING"
            err = None if ok else "post-condition verification failed; will be retried by reconciliation"
        except IntelligenceError as exc:
            detail, new, err = {}, "REVOCATION_FAILED", str(exc)[:300]
        except Exception as exc:                                         # unexpected: never claim success
            detail, new, err = {}, "REVOCATION_FAILED", f"{type(exc).__name__}: {str(exc)[:200]}"
        st.check(st.REVOCATION_TRANSITIONS, "revocation", r["state"], new)
        now = self._now()
        await self.db.execute("UPDATE ro_revocations SET state=?, attempts=attempts+1, enforcement=?, last_error=?, enforced_at=? WHERE revocation_id=?",
                              (new, self.js({**detail, "remote_confirmed": False, "note": NOTE}), err, now if new == "REVOCATION_ENFORCED" else None, rev_id))
        METRICS.inc("revocations", kind, new)
        if new == "REVOCATION_ENFORCED":
            METRICS.observe("revoke_latency", max(0.0, now - r["requested_at"]))
        await self._event(ws, r["campaign_id"], actor.user_id, "revocation." + new.split("_")[1].lower(), kind, rid, "success" if new == "REVOCATION_ENFORCED" else "failure",
                          {"revocation_id": rev_id, "error": err, "detail": detail, "enforcement_ms": round((time.perf_counter() - t0) * 1000, 1)}, corr)
        return await self.get_revocation_row(ws, rev_id)

    async def _cancel_pending_agent(self, ws: str, aid: str, reason: str, by: str) -> None:
        """An enrollment that ended without enrolling (expired, revoked, invalidated) takes its never-enrolled agent with it: otherwise the pending row blocks the asset
        from being enrolled again. Enrolled agents are untouched (their renewal tokens too)."""
        if not await self.db.fetchone("SELECT 1 AS x FROM ro_agents WHERE workspace_id=? AND agent_id=? AND enrollment_status='pending'", (ws, aid)):
            return
        now = self._now()
        await self.db.execute("DELETE FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (aid,))
        await self.db.execute("UPDATE cg_agents SET status='revoked', revoked_at=COALESCE(revoked_at,?), revoked_by=?, revoke_reason=? WHERE workspace_id=? AND agent_id=? AND status='pending'", (now, by, reason[:500], ws, aid))
        await self.db.execute("UPDATE ro_agents SET enrollment_status='revoked', revoked_at=COALESCE(revoked_at,?), row_version=row_version+1 WHERE workspace_id=? AND agent_id=? AND enrollment_status='pending'", (now, ws, aid))

    async def _revoke_pending_enrollments(self, ws: str, col: str, val: str, reason: str, by: str) -> List[Dict[str, Any]]:
        assert col in ("endpoint_id", "controller_id", "campaign_id")
        rows = await self.db.fetchall(f"SELECT * FROM ro_enrollments WHERE workspace_id=? AND {col}=? AND status='pending'", (ws, val))
        for e in rows:
            await self.db.execute("UPDATE ro_enrollments SET status='revoked', revoked_at=?, revoke_reason=? WHERE enrollment_id=? AND status='pending'", (self._now(), reason[:500], e["enrollment_id"]))
            await self._cancel_pending_agent(ws, e["agent_id"], reason, by)
        return rows

    # --- enforcers: apply the revocation, then read state back; `verified` is the truth that decides ENFORCED vs PENDING
    async def _enforce_agent(self, ws: str, aid: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        g = await self.db.fetchone("SELECT status FROM cg_agents WHERE workspace_id=? AND agent_id=?", (ws, aid))
        if g and g["status"] != "revoked":
            await self.cg.revoke_agent(ws, actor, aid, reason)                # identity: certificates revoked, tokens deleted, 4A sessions ended
        now = self._now()
        await self.db.execute("UPDATE ro_agents SET enrollment_status='revoked', revoked_at=COALESCE(revoked_at,?), row_version=row_version+1 WHERE workspace_id=? AND agent_id=?", (now, ws, aid))
        await self.db.execute("UPDATE ro_enrollments SET status='revoked', revoked_at=COALESCE(revoked_at,?), revoke_reason=? WHERE workspace_id=? AND agent_id=? AND status IN ('pending','enrolled')", (now, reason[:500], ws, aid))
        await self.db.execute("UPDATE ro_certificates SET status='revoked', revoked_at=?, revoke_reason=? WHERE workspace_id=? AND bound_to_kind='agent' AND bound_to_id=? AND status IN ('active','superseded')", (now, reason[:500], ws, aid))
        ended = await self._end_sessions(ws, "agent_id", aid, "REVOKED", "agent revoked", actor.user_id, corr)
        ident = await self.db.fetchone("SELECT status FROM cg_agents WHERE workspace_id=? AND agent_id=?", (ws, aid))
        active = await self.db.fetchone("SELECT 1 AS x FROM cg_agent_certs WHERE workspace_id=? AND agent_id=? AND status='active'", (ws, aid))
        live = await self.db.fetchone(f"SELECT 1 AS x FROM ro_sessions WHERE workspace_id=? AND agent_id=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, aid))
        tok = await self.db.fetchone("SELECT 1 AS x FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (aid,))
        return {"verified": bool(ident and ident["status"] == "revoked" and not active and not live and not tok), "sessions_ended": ended, "identity_status": ident["status"] if ident else None}

    async def _enforce_certificate(self, ws: str, serial: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        c = await self.db.fetchone("SELECT agent_id,status FROM cg_agent_certs WHERE workspace_id=? AND serial=?", (ws, serial))
        if c and c["status"] != "revoked":
            await self.cg.revoke_certificate(ws, actor, serial, reason)
        await self.db.execute("UPDATE ro_certificates SET status='revoked', revoked_at=?, revoke_reason=? WHERE workspace_id=? AND serial=? AND status!='revoked'", (self._now(), reason[:500], ws, serial))
        ended = await self._end_sessions(ws, "cert_serial", serial, "REVOKED", "certificate revoked", actor.user_id, corr)
        now = await self.db.fetchone("SELECT status FROM cg_agent_certs WHERE workspace_id=? AND serial=?", (ws, serial))
        live = await self.db.fetchone(f"SELECT 1 AS x FROM ro_sessions WHERE workspace_id=? AND cert_serial=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, serial))
        return {"verified": bool(now and now["status"] == "revoked" and not live), "sessions_ended": ended}

    async def _enforce_session(self, ws: str, sid: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        s = await self.db.fetchone("SELECT * FROM ro_sessions WHERE workspace_id=? AND session_id=?", (ws, sid))
        if s["connection_status"] in st.SESSION_LIVE or s["connection_status"] == "DISCONNECTED":
            await self._set_session(ws, s, "REVOKED", reason, actor.user_id, corr)
        s = await self.db.fetchone("SELECT connection_status FROM ro_sessions WHERE workspace_id=? AND session_id=?", (ws, sid))
        return {"verified": s["connection_status"] in ("REVOKED", "EXPIRED", "FAILED"), "session_state": s["connection_status"],
                "agent_may_reconnect": "yes, with a new session, unless the agent, its certificate, its endpoint/controller or the campaign is also revoked/suspended"}

    async def _enforce_endpoint(self, ws: str, eid: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        e = await self.db.fetchone("SELECT status FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, eid))
        if e["status"] != "revoked":
            st.check(st.ENDPOINT_TRANSITIONS, "endpoint", e["status"], "revoked")
            await self.db.execute("UPDATE ro_endpoints SET status='revoked', deactivated_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND endpoint_id=?", (self._now(), self._now(), ws, eid))
        ended = await self._end_sessions(ws, "endpoint_id", eid, "REVOKED", "endpoint revoked", actor.user_id, corr)
        await self._revoke_pending_enrollments(ws, "endpoint_id", eid, "endpoint revoked", actor.user_id)
        e = await self.db.fetchone("SELECT status FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, eid))
        live = await self.db.fetchone("SELECT 1 AS x FROM ro_sessions WHERE workspace_id=? AND endpoint_id=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, eid))
        return {"verified": e["status"] == "revoked" and not live, "sessions_ended": ended}

    async def _enforce_controller(self, ws: str, cid: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        c = await self._ctl(ws, cid)
        if c["status"] != "REVOKED":
            await self._set_ctl_status(ws, c, "REVOKED", actor.user_id, reason[:500], corr)
            await self.db.execute("UPDATE ro_controllers SET revoked_at=?, revoke_reason=? WHERE workspace_id=? AND controller_id=?", (self._now(), reason[:500], ws, cid))
        ended = await self._end_sessions(ws, "controller_id", cid, "REVOKED", "controller revoked", actor.user_id, corr)
        await self.db.execute("UPDATE ro_endpoints SET status='revoked', deactivated_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND controller_id=? AND status!='revoked'", (self._now(), self._now(), ws, cid))
        await self._revoke_pending_enrollments(ws, "controller_id", cid, "controller revoked", actor.user_id)
        c = await self._ctl(ws, cid)
        live = await self.db.fetchone("SELECT 1 AS x FROM ro_sessions WHERE workspace_id=? AND controller_id=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, cid))
        open_ep = await self.db.fetchone("SELECT 1 AS x FROM ro_endpoints WHERE workspace_id=? AND controller_id=? AND status!='revoked'", (ws, cid))
        return {"verified": c["status"] == "REVOKED" and not live and not open_ep, "sessions_ended": ended}

    async def _enforce_enrollment(self, ws: str, eid: str, reason: str, actor: Actor, corr: Optional[str]) -> Dict[str, Any]:
        e = await self.db.fetchone("SELECT * FROM ro_enrollments WHERE workspace_id=? AND enrollment_id=?", (ws, eid))
        if e["status"] == "enrolled":                                    # an enrolled enrollment IS the agent: revoke the identity too
            return await self._enforce_agent(ws, e["agent_id"], reason, actor, corr)
        await self.db.execute("UPDATE ro_enrollments SET status='revoked', revoked_at=?, revoke_reason=? WHERE workspace_id=? AND enrollment_id=? AND status IN ('pending','expired')", (self._now(), reason[:500], ws, eid))
        await self.db.execute("DELETE FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (e["agent_id"],))
        await self._cancel_pending_agent(ws, e["agent_id"], reason, actor.user_id)
        e = await self.db.fetchone("SELECT status FROM ro_enrollments WHERE workspace_id=? AND enrollment_id=?", (ws, eid))
        tok = await self.db.fetchone("SELECT 1 AS x FROM cg_agent_tokens WHERE agent_id=? AND used_at IS NULL", (await self._enr_agent(ws, eid),))
        return {"verified": e["status"] == "revoked" and not tok}

    async def _enr_agent(self, ws: str, eid: str) -> str:
        return (await self.db.fetchone("SELECT agent_id FROM ro_enrollments WHERE workspace_id=? AND enrollment_id=?", (ws, eid)))["agent_id"]

    # ------------------------------------------------------------------ read + reconcile
    async def get_revocation_row(self, ws: str, rev_id: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM ro_revocations WHERE workspace_id=? AND revocation_id=?", (ws, rev_id))
        return {**r, "enforcement": self.jl(r["enforcement"], {})}

    async def list_revocations(self, ws: str, actor: Actor, state: Optional[str] = None, kind: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("state", state), ("resource_kind", kind)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_revocations WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_revocations WHERE {where} ORDER BY requested_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [{**r, "enforcement": self.jl(r["enforcement"], {})} for r in rows], "total": total, "limit": limit, "offset": offset}

    async def reconcile_revocations(self, ws: Optional[str] = None) -> Dict[str, int]:
        """Retry REQUESTED/PENDING/FAILED revocations (bounded attempts, exponential backoff). Idempotent: ENFORCED rows are never touched, enforcers re-read state."""
        await self.ensure_schema()
        from siorf.campaigns.governance import SYSTEM
        now = self._now()
        rows = await self.db.fetchall("SELECT * FROM ro_revocations WHERE state IN ('REVOCATION_REQUESTED','REVOCATION_PENDING','REVOCATION_FAILED')" + (" AND workspace_id=?" if ws else ""), (ws,) if ws else ())
        out = {"retried": 0, "enforced": 0, "gave_up": 0}
        for r in rows:
            if r["attempts"] >= MAX_ATTEMPTS:
                out["gave_up"] += 1
                continue
            if r["attempts"] and now - r["requested_at"] < min(3600.0, 30.0 * (2 ** r["attempts"])):
                continue                                                  # backoff
            out["retried"] += 1
            res = await self._enforce(r["workspace_id"], r["revocation_id"], SYSTEM)
            out["enforced"] += int(res["state"] == "REVOCATION_ENFORCED")
        return out
