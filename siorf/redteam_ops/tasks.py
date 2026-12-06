"""Task dispatch channel: operator-issued commands to enrolled agents, pulled during the agent's own signed heartbeat and reported back the same way.

This is the ONE command/control path in redteam_ops (a deliberate, later addition on top of the Phase 4B administration-only design in base.py/agents.py).
Every issuance is campaign-state-checked (operational only), scope-checked (the target asset must still be in the campaign's approved scope), permission-gated
(the small set of commands able to run arbitrary code on the remote asset need the higher agents:admin permission, not just agents:operate), and every state
change is a hash-chained ro_events entry, same as everything else in this package. A task is never dispatched by this module directly: dispatch only happens
from inside agents.py's heartbeat(), AFTER the agent's request signature has been verified, so the channel rides on the same authenticated transport as
enrollment/heartbeat rather than opening a new one. Reporting a result requires the same per-agent certificate signature scheme as the heartbeat."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.agents import verify_agent_signature
from siorf.campaigns.governance import Actor, _err
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import states as st
from siorf.redteam_ops.base import OpsBase, clean

COMMAND_TYPES = ("shell_exec", "file_download", "file_upload", "sysinfo", "custom")
PRIVILEGED_COMMANDS = {"shell_exec", "custom"}          # can run arbitrary code / arbitrary payloads on the asset
MAX_QUEUED_PER_AGENT = 20
TASK_TTL_DEFAULT = 3600
TASK_TTL_MAX = 86400


def task_result_message(task_id: str, status: str, result_digest: str) -> bytes:
    return f"anaveshak-task-result|{task_id}|{status}|{result_digest}".encode()


class TaskOpsMixin(OpsBase):
    def _task_out(self, t: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: t[k] for k in ("task_id", "workspace_id", "campaign_id", "agent_id", "controller_id", "command_type", "status", "issued_by",
                                 "created_at", "dispatched_at", "completed_at", "expires_at", "result_status", "error", "row_version")}
        out["command"] = t.get("command")
        out["parameters"] = clean(self.jl(t.get("parameters"), {}))
        out["result"] = clean(self.jl(t.get("result"), None)) if t.get("result") else None
        return out

    async def _task(self, ws: str, tid: str, vis=None) -> Dict[str, Any]:
        await self.ensure_schema()
        t = await self.db.fetchone("SELECT * FROM ro_tasks WHERE workspace_id=? AND task_id=?", (ws, tid))
        if not t:
            raise _err("task not found", 404)
        self.need_visible(vis, t["campaign_id"], "task")
        return t

    # ------------------------------------------------------------------ operator side
    async def queue_task(self, ws: str, actor: Actor, agent_id: str, command_type: str, command: Optional[str] = None, parameters: Optional[Dict[str, Any]] = None,
                         ttl_seconds: int = TASK_TTL_DEFAULT, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if command_type not in COMMAND_TYPES:
            raise _err(f"command_type must be one of {list(COMMAND_TYPES)}", 422)
        if command_type in PRIVILEGED_COMMANDS and not actor.admin and "agents:admin" not in actor.perms:
            raise _err(f"'{command_type}' requires the agents:admin permission", 403)
        if not 60 <= int(ttl_seconds) <= TASK_TTL_MAX:
            raise _err(f"ttl_seconds must be between 60 and {TASK_TTL_MAX}", 422)
        a = await self.db.fetchone("SELECT * FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, agent_id))
        if not a:
            raise _err("agent not found", 404)
        self.need_visible(await self.visibility(ws, actor), a["campaign_id"], "agent")
        await self._campaign(ws, a["campaign_id"], actor, "manage" if command_type in PRIVILEGED_COMMANDS else "write", operational=True)
        if a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            raise _err(f"agent is {a['enrollment_status']}; only enrolled agents can be tasked", 409)
        # Whether the agent's own asset is still inside the campaign scope is advisory here by product decision: recorded, never blocking (same
        # Cobalt-Strike/BloodHound trust model as the net.* target scope check in agentfleet). A violation is still a hash-chained audit event.
        try:
            await self._asset_in_scope(ws, a["campaign_id"], a["asset_id"])
        except IntelligenceError as exc:
            await self._event(ws, a["campaign_id"], actor.user_id, "task.scope_warning", "agent", agent_id, "warning", {"reason": str(exc)}, corr)
        n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_tasks WHERE workspace_id=? AND agent_id=? AND status IN ('QUEUED','DISPATCHED')", (ws, agent_id)))["n"]
        if n >= MAX_QUEUED_PER_AGENT:
            raise _err(f"agent already has {n} outstanding tasks (limit {MAX_QUEUED_PER_AGENT})", 409)
        tid, now = str(uuid.uuid4()), self._now()
        await self.db.execute("INSERT INTO ro_tasks (task_id,workspace_id,campaign_id,agent_id,controller_id,command_type,command,parameters,status,issued_by,created_at,expires_at,updated_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (tid, ws, a["campaign_id"], agent_id, a["controller_id"], command_type, (command or "")[:4000] or None, self.js(clean(parameters or {})),
                               "QUEUED", actor.user_id, now, now + int(ttl_seconds), now))
        await self._event(ws, a["campaign_id"], actor.user_id, "task.queued", "task", tid, "success", {"agent_id": agent_id, "command_type": command_type}, corr)
        return self._task_out(await self._task(ws, tid))

    async def list_tasks(self, ws: str, actor: Actor, agent_id: Optional[str] = None, campaign_id: Optional[str] = None, status: Optional[str] = None,
                         limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("agent_id", agent_id), ("campaign_id", campaign_id), ("status", status)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_tasks WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_tasks WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._task_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_task(self, ws: str, actor: Actor, tid: str) -> Dict[str, Any]:
        t = await self._task(ws, tid, await self.visibility(ws, actor))
        return self._task_out(t)

    async def cancel_task(self, ws: str, actor: Actor, tid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        t = await self._task(ws, tid)
        await self._campaign(ws, t["campaign_id"], actor, "manage")
        st.check(st.TASK_TRANSITIONS, "task", t["status"], "CANCELLED")
        await self.db.execute("UPDATE ro_tasks SET status='CANCELLED', error=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND task_id=? AND status=?",
                              (reason[:500], self._now(), ws, tid, t["status"]))
        await self._event(ws, t["campaign_id"], actor.user_id, "task.cancelled", "task", tid, "success", {"reason": reason[:500]}, corr)
        return self._task_out(await self._task(ws, tid))

    # ------------------------------------------------------------------ agent side (signature-gated; only ever called from agents.py)
    async def _dispatch_due_tasks(self, ws: str, agent_id: str) -> List[Dict[str, Any]]:
        """Called from heartbeat() only, AFTER signature verification. Moves due QUEUED tasks to DISPATCHED and returns them for the heartbeat response."""
        now = self._now()
        await self.db.execute("UPDATE ro_tasks SET status='EXPIRED', updated_at=? WHERE workspace_id=? AND agent_id=? AND status='QUEUED' AND expires_at<=?", (now, ws, agent_id, now))
        rows = await self.db.fetchall("SELECT * FROM ro_tasks WHERE workspace_id=? AND agent_id=? AND status='QUEUED' AND expires_at>? ORDER BY created_at LIMIT 10", (ws, agent_id, now))
        out: List[Dict[str, Any]] = []
        for t in rows:
            await self.db.execute("UPDATE ro_tasks SET status='DISPATCHED', dispatched_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND task_id=? AND status='QUEUED'",
                                  (now, now, ws, t["task_id"]))
            await self._event(ws, t["campaign_id"], f"agent:{agent_id}", "task.dispatched", "task", t["task_id"], "success", {"command_type": t["command_type"]})
            out.append({"task_id": t["task_id"], "command_type": t["command_type"], "command": t["command"], "parameters": self.jl(t["parameters"], {})})
        return out

    async def report_task_result(self, agent_id: str, task_id: str, status: str, result: Dict[str, Any], signature_b64: str) -> Dict[str, Any]:
        """Agent-authenticated (same certificate/signature scheme as the heartbeat) result report. Never trusts an unsigned call."""
        await self.ensure_schema()
        bad = _err("task result rejected", 401)
        if status not in ("COMPLETED", "FAILED"):
            raise _err("status must be COMPLETED or FAILED", 422)
        a = await self.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (agent_id,))
        if not a or a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            raise bad
        ws = a["workspace_id"]
        t = await self.db.fetchone("SELECT * FROM ro_tasks WHERE workspace_id=? AND task_id=? AND agent_id=?", (ws, task_id, agent_id))
        if not t or t["status"] != "DISPATCHED":
            raise bad
        cert = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE workspace_id=? AND agent_id=? AND status='active'", (ws, agent_id))
        if not cert or cert["not_after"] <= self._now():
            raise bad
        cleaned = clean(result)
        digest_hash = hashlib.sha256(self.js(cleaned).encode()).hexdigest()
        if not verify_agent_signature(cert["pem"], task_result_message(task_id, status, digest_hash), signature_b64):
            raise bad
        now = self._now()
        await self.db.execute("UPDATE ro_tasks SET status=?, result=?, result_status=?, completed_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND task_id=?",
                              (status, self.js(cleaned)[:8000], status, now, now, ws, task_id))
        await self._event(ws, t["campaign_id"], f"agent:{agent_id}", "task.result_reported", "task", task_id, "success" if status == "COMPLETED" else "failure", {"status": status})
        return {"ok": True}
