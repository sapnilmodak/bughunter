"""Centrally managed agent policies: versioned (immutable versions), validity-bounded, assignable (campaign-wide or one agent), revocable, delivered as an envelope SIGNED by the control plane
and BOUND to one agent. The agent enforces its own copy: an unsigned, expired, mis-bound or older-version policy is never applied, and when a policy expires or is revoked the agent stops
accepting work."""
from __future__ import annotations

import re
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.agentfleet.base import FBase, FMET
from siorf.agentfleet.signing import canonical, sha256_hex, sign_envelope
from siorf.campaigns.governance import Actor, _err

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
CHANNELS = ("stable", "canary")
ALLOW_RE = re.compile(r"^(\*\.)?[A-Za-z0-9._-]{1,253}(:\d{1,5})?$|^[0-9a-fA-F:.]+(/\d{1,3})?(:\d{1,5})?$")


def _int(v: Any, lo: int, hi: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise _err(f"{name} must be an integer between {lo} and {hi}", 422)
    return v


class PolicyMixin(FBase):
    async def validate_policy_body(self, ws: str, body: Any) -> Dict[str, Any]:
        """Schema + semantic validation; capability digests are pinned from the registry (the caller cannot choose them)."""
        if not isinstance(body, dict):
            raise _err("policy body must be an object", 422)
        extra = set(body) - {"allowed_capabilities", "limits", "intervals", "network_allowlist", "config", "release_keys"}
        if extra:
            raise _err(f"unknown policy fields: {sorted(extra)}", 422)
        caps = body.get("allowed_capabilities")
        if not isinstance(caps, list) or len(caps) > 64:
            raise _err("allowed_capabilities must be a list of at most 64 {capability_id, version}", 422)
        pinned, seen = [], set()
        for c in caps:
            if not isinstance(c, dict) or set(c) - {"capability_id", "version"} or not c.get("capability_id") or not c.get("version"):
                raise _err("each allowed capability is {capability_id, version}", 422)
            key = (c["capability_id"], c["version"])
            if key in seen:
                raise _err(f"capability {key} is listed twice", 422)
            seen.add(key)
            row = await self.active_capability(ws, *key)
            if not row:
                FMET.inc("refusals", "policy_capability")
                raise _err(f"capability {c['capability_id']}@{c['version']} is unknown, revoked, unsigned or its publisher is not trusted", 422)
            pinned.append({"capability_id": key[0], "version": key[1], "manifest_sha256": row["manifest_sha256"]})
        lim = body.get("limits") or {}
        if not isinstance(lim, dict) or set(lim) - {"max_concurrent", "max_timeout_seconds", "max_output_bytes"}:
            raise _err("limits accepts max_concurrent, max_timeout_seconds, max_output_bytes", 422)
        limits = {"max_concurrent": _int(lim.get("max_concurrent", 2), 1, 5, "limits.max_concurrent"), "max_timeout_seconds": _int(lim.get("max_timeout_seconds", 60), 1, 120, "limits.max_timeout_seconds"),
                  "max_output_bytes": _int(lim.get("max_output_bytes", 262144), 1024, 1048576, "limits.max_output_bytes")}
        iv = body.get("intervals") or {}
        if not isinstance(iv, dict) or set(iv) - {"heartbeat_seconds", "sync_seconds", "inventory_seconds"}:
            raise _err("intervals accepts heartbeat_seconds, sync_seconds, inventory_seconds", 422)
        intervals = {"heartbeat_seconds": _int(iv.get("heartbeat_seconds", 60), 15, 3600, "intervals.heartbeat_seconds"), "sync_seconds": _int(iv.get("sync_seconds", 60), 15, 3600, "intervals.sync_seconds"),
                     "inventory_seconds": _int(iv.get("inventory_seconds", 86400), 300, 604800, "intervals.inventory_seconds")}
        nets = body.get("network_allowlist") or []
        if not isinstance(nets, list) or len(nets) > 50 or any(not isinstance(n, str) or not ALLOW_RE.match(n) for n in nets):
            raise _err("network_allowlist must be at most 50 entries: host, *.domain, IP or CIDR, each optionally :port", 422)
        cfg = body.get("config") or {}                 # log_level and offline_grace_seconds are validated, signed and delivered, but the shipped agent does not act on them
        if not isinstance(cfg, dict) or set(cfg) - {"log_level", "update_channel", "allow_downgrade", "offline_grace_seconds"}:
            raise _err("config accepts log_level, update_channel, allow_downgrade, offline_grace_seconds", 422)
        if cfg.get("log_level", "INFO") not in LOG_LEVELS or cfg.get("update_channel", "stable") not in CHANNELS or not isinstance(cfg.get("allow_downgrade", False), bool):
            raise _err(f"config.log_level in {LOG_LEVELS}, update_channel in {CHANNELS}, allow_downgrade boolean", 422)
        config = {"log_level": cfg.get("log_level", "INFO"), "update_channel": cfg.get("update_channel", "stable"), "allow_downgrade": bool(cfg.get("allow_downgrade", False)),
                  "offline_grace_seconds": _int(cfg.get("offline_grace_seconds", 0), 0, 3600, "config.offline_grace_seconds")}
        keys = body.get("release_keys") or []
        if not isinstance(keys, list) or len(keys) > 3 or any(not isinstance(k, str) or "BEGIN PUBLIC KEY" not in k or len(k) > 600 for k in keys):
            raise _err("release_keys must be at most 3 Ed25519 public keys (PEM)", 422)
        return {"allowed_capabilities": pinned, "limits": limits, "intervals": intervals, "network_allowlist": nets, "config": config, "release_keys": keys}

    async def _policy_row(self, ws: str, pid: str, vis: Any = None) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM af_policies WHERE workspace_id=? AND policy_id=?", (ws, pid))
        if not r:
            raise _err("policy not found", 404)
        if r["campaign_id"]:
            self.need_visible(vis, r["campaign_id"], "policy")
        return r

    async def create_policy(self, ws: str, actor: Actor, campaign_id: str, name: str, body: Dict[str, Any], valid_days: int = 30, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.ops._campaign(ws, campaign_id, actor, "write", operational=True)
        name = (name or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,100}", name):
            raise _err("name must be 1-100 characters (letters, digits, space . _ -)", 422)
        days = _int(valid_days, 1, 90, "valid_days")
        clean = await self.validate_policy_body(ws, body)
        pid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute("INSERT INTO af_policies (policy_id,workspace_id,campaign_id,name,status,current_version,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)", (pid, ws, campaign_id, name, "active", 1, actor.user_id, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a policy with this name already exists", 409)
            raise
        await self._insert_version(ws, pid, 1, clean, now, now + days * 86400, actor.user_id)
        await self._audit(ws, campaign_id, actor.user_id, "policy.created", "policy", pid, "success", {"name": name, "version": 1, "capabilities": [c["capability_id"] for c in clean["allowed_capabilities"]], "valid_days": days}, corr)
        FMET.inc("policy", "created")
        return await self.get_policy(ws, actor, pid)

    async def _insert_version(self, ws: str, pid: str, version: int, body: Dict[str, Any], vfrom: float, vuntil: float, who: str) -> None:
        raw = canonical(body)
        await self.db.execute("INSERT INTO af_policy_versions (policy_id,version,workspace_id,body,body_sha256,valid_from,valid_until,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (pid, version, ws, raw.decode(), sha256_hex(raw), vfrom, vuntil, who, self._now()))

    async def new_policy_version(self, ws: str, actor: Actor, pid: str, body: Dict[str, Any], valid_days: int = 30, corr: Optional[str] = None) -> Dict[str, Any]:
        """Published versions are immutable; a change is a new, higher version."""
        await self.ensure_schema()
        p = await self._policy_row(ws, pid, await self.visibility(ws, actor))
        await self.ops._campaign(ws, p["campaign_id"], actor, "write", operational=True)
        if p["status"] != "active":
            raise _err(f"policy is {p['status']}", 409)
        clean = await self.validate_policy_body(ws, body)
        v = p["current_version"] + 1
        now = self._now()
        await self._insert_version(ws, pid, v, clean, now, now + _int(valid_days, 1, 90, "valid_days") * 86400, actor.user_id)
        await self.db.execute("UPDATE af_policies SET current_version=?, row_version=row_version+1 WHERE policy_id=?", (v, pid))
        await self._audit(ws, p["campaign_id"], actor.user_id, "policy.versioned", "policy", pid, "success", {"version": v}, corr)
        return await self.get_policy(ws, actor, pid)

    def _pol_out(self, p: Dict[str, Any], versions: Optional[List[Dict[str, Any]]] = None, assignments: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        out = {k: p[k] for k in ("policy_id", "workspace_id", "campaign_id", "name", "status", "current_version", "created_by", "created_at", "revoked_at", "revoke_reason")}
        if versions is not None:
            out["versions"] = [{"version": v["version"], "valid_from": v["valid_from"], "valid_until": v["valid_until"], "created_by": v["created_by"], "created_at": v["created_at"], "body_sha256": v["body_sha256"],
                                "body": self.jl(v["body"], {}), "expired": v["valid_until"] <= self._now()} for v in versions]
        if assignments is not None:
            out["assignments"] = assignments
        return out

    async def get_policy(self, ws: str, actor: Actor, pid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        p = await self._policy_row(ws, pid, await self.visibility(ws, actor))
        vs = await self.db.fetchall("SELECT * FROM af_policy_versions WHERE policy_id=? ORDER BY version DESC", (pid,))
        asg = await self.db.fetchall("SELECT assignment_id,version,campaign_id,agent_id,status,assigned_by,assigned_at,revoked_at FROM af_policy_assignments WHERE policy_id=? ORDER BY assigned_at DESC", (pid,))
        return self._pol_out(p, vs, asg)

    async def list_policies(self, ws: str, actor: Actor, status: Optional[str] = None, campaign_id: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("campaign_id", campaign_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM af_policies WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM af_policies WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        items = []
        for p in rows:
            o = self._pol_out(p)
            o["active_assignments"] = (await self.db.fetchone("SELECT COUNT(*) AS n FROM af_policy_assignments WHERE policy_id=? AND status='active'", (p["policy_id"],)))["n"]
            items.append(o)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    async def assign_policy(self, ws: str, actor: Actor, pid: str, version: Optional[int] = None, agent_id: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        p = await self._policy_row(ws, pid, await self.visibility(ws, actor))
        await self.ops._campaign(ws, p["campaign_id"], actor, "write", operational=True)
        if p["status"] != "active":
            raise _err(f"policy is {p['status']} and cannot be assigned", 409)
        v = int(version or p["current_version"])
        ver = await self.db.fetchone("SELECT * FROM af_policy_versions WHERE policy_id=? AND version=?", (pid, v))
        if not ver:
            raise _err("policy version not found", 404)
        if ver["valid_until"] <= self._now():
            raise _err("this policy version has expired", 409)
        if agent_id:
            a = await self.db.fetchone("SELECT campaign_id, enrollment_status FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, agent_id))
            if not a or a["campaign_id"] != p["campaign_id"]:
                raise _err("agent not found in this policy's campaign", 404)
            if a["enrollment_status"] != "enrolled":
                raise _err(f"agent is {a['enrollment_status']}", 409)
        await self.db.execute("UPDATE af_policy_assignments SET status='superseded' WHERE workspace_id=? AND campaign_id=? AND status='active' AND " + ("agent_id=?" if agent_id else "agent_id IS NULL"),
                              (ws, p["campaign_id"], *([agent_id] if agent_id else [])))
        aid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO af_policy_assignments (assignment_id,workspace_id,policy_id,version,campaign_id,agent_id,status,assigned_by,assigned_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (aid, ws, pid, v, p["campaign_id"], agent_id, "active", actor.user_id, self._now()))
        await self._audit(ws, p["campaign_id"], actor.user_id, "policy.assigned", "policy", pid, "success", {"version": v, "agent_id": agent_id, "scope": "agent" if agent_id else "campaign"}, corr)
        FMET.inc("policy", "assigned")
        return {"assignment_id": aid, "policy_id": pid, "version": v, "agent_id": agent_id, "campaign_id": p["campaign_id"]}

    async def revoke_policy(self, ws: str, actor: Actor, pid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        p = await self._policy_row(ws, pid, await self.visibility(ws, actor))
        await self.ops._campaign(ws, p["campaign_id"], actor, "write")
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        if p["status"] == "revoked":
            raise _err("policy is already revoked", 409)
        now = self._now()
        await self.db.execute("UPDATE af_policies SET status='revoked', revoked_at=?, revoke_reason=?, row_version=row_version+1 WHERE policy_id=?", (now, reason[:500], pid))
        await self.db.execute("UPDATE af_policy_assignments SET status='revoked', revoked_at=? WHERE policy_id=? AND status='active'", (now, pid))
        await self._audit(ws, p["campaign_id"], actor.user_id, "policy.revoked", "policy", pid, "success", {"reason": reason[:300]}, corr)
        FMET.inc("policy", "revoked")
        return await self.get_policy(ws, actor, pid)

    # ------------------------------------------------------------------ what an agent should run under
    async def effective_assignment(self, ws: str, campaign_id: str, agent_id: str) -> Optional[Dict[str, Any]]:
        for q, args in (("agent_id=?", (agent_id,)), ("agent_id IS NULL", ())):
            r = await self.db.fetchone(f"SELECT * FROM af_policy_assignments WHERE workspace_id=? AND campaign_id=? AND status='active' AND {q} ORDER BY assigned_at DESC LIMIT 1", (ws, campaign_id, *args))
            if r:
                return r
        return None

    async def build_policy_envelope(self, ws: str, agent: Dict[str, Any], assignment: Dict[str, Any], cert: Dict[str, Any], camp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        pol = await self.db.fetchone("SELECT * FROM af_policies WHERE policy_id=?", (assignment["policy_id"],))
        ver = await self.db.fetchone("SELECT * FROM af_policy_versions WHERE policy_id=? AND version=?", (assignment["policy_id"], assignment["version"]))
        now = self._now()
        if not pol or pol["status"] != "active" or not ver or ver["valid_until"] <= now:
            return None
        body = self.jl(ver["body"], {})
        caps = []
        for c in body["allowed_capabilities"]:
            row = await self.active_capability(ws, c["capability_id"], c["version"])        # a capability revoked after the policy was written drops out of the delivered policy
            if row and row["manifest_sha256"] == c["manifest_sha256"]:
                m = self.jl(row["manifest"], {})
                caps.append({**c, "limits": m.get("limits"), "platforms": m.get("platforms")})
        until = min(ver["valid_until"], cert["not_after"], camp["expires_at"] or ver["valid_until"])
        payload = {"agent_id": agent["agent_id"], "workspace_id": ws, "campaign_id": agent["campaign_id"], "policy_id": pol["policy_id"], "policy_version": ver["version"], "allowed_capabilities": caps,
                   "limits": body["limits"], "intervals": body["intervals"], "network_allowlist": body["network_allowlist"], "config": body["config"], "release_keys": body["release_keys"],
                   "valid_from": ver["valid_from"], "valid_until": until}
        payload["digest"] = sha256_hex(canonical(payload))
        payload["issued_at"] = now
        return sign_envelope(self.signer, "policy", payload)

    def revocation_notice(self, agent_id: str, policy_id: str, reason: str) -> Dict[str, Any]:
        return sign_envelope(self.signer, "policy_revocation", {"agent_id": agent_id, "policy_id": policy_id, "reason": reason[:200], "issued_at": self._now()})
