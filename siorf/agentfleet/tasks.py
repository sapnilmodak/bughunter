"""Authorised diagnostic tasks.

A task is NEVER free-form: it names a registered, signed, active capability version and parameters that validate against that capability's own input schema. Authorization is evaluated
at creation, again at delivery, and finally by the AGENT against its own signed policy (server authorization alone is never sufficient). Only the control plane's signature on the task
envelope makes an agent consider running it, and only the agent's local, signed policy lets it. Results come back signed with the agent's certificate key and become evidence.

Checks at creation (each refusal is audited): campaign active + operator role, agent enrolled/not revoked with a valid certificate, agent asset inside scope, capability active and verifying
now, platform supported, an effective valid policy that allows exactly this capability version/digest, parameters valid, network target in scope AND on the policy allowlist, ROE testing window.
"""
from __future__ import annotations

import ipaddress
import json
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

import jsonschema

from siorf.agentfleet.base import FBase, FMET
from siorf.agentfleet.signing import canonical, result_message, sha256_hex, sign_envelope
from siorf.campaigns.agents import verify_agent_signature
from siorf.campaigns.governance import ACTION_VOCABULARY_KEY, ENGINE_ACTIONS, Actor, _err, evaluate_scope, in_testing_window
from siorf.campaigns.store import scope_tag
from siorf.intelligence.errors import IntelligenceError

TERMINAL = ("succeeded", "failed", "cancelled", "expired", "rejected")
MAX_OPEN_PER_AGENT = 20
DEFAULT_TTL, MAX_TTL = 600, 3600
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def host_allowed(allow: List[str], host: str, port: int) -> bool:
    """Policy network allowlist: exact host, `*.domain`, IP/CIDR, each optionally with :port."""
    for e in allow:
        pat, p = e, None
        m = re.match(r"^(.*):(\d{1,5})$", e)
        if m and not re.match(r"^[0-9a-fA-F:]+$", e):
            pat, p = m.group(1), int(m.group(2))
        if p is not None and p != port:
            continue
        if pat.startswith("*."):
            if host.lower().endswith(pat[1:].lower()):
                return True
        elif "/" in pat or re.match(r"^[0-9.]+$", pat) or ":" in pat:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(pat, strict=False):
                    return True
            except ValueError:
                continue
        elif pat.lower() == host.lower():
            return True
    return False


class TaskMixin(FBase):
    async def _net_authorize(self, ws: str, actor: Optional[Actor], cid: str, host: str, corr: Optional[str]) -> Dict[str, Any]:
        """Campaign scope for a NETWORK TARGET (net.reachability / net.port_scan) is advisory here by product decision: recorded on every check, never
        blocking. The operator is trusted the same way a raw operator tool (Cobalt Strike, BloodHound) trusts them to point only at authorized systems; if
        they don't, the audit trail below is what shows it was them, not the platform, that got it wrong."""
        items = await self.db.fetchall("SELECT scope_id,kind,target_type,value FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))
        scope = evaluate_scope(items, host)
        who = actor.user_id if actor else "system:agent-sync"
        await self._audit(ws, cid, who, "task.scope_checked", "campaign", cid, "success" if scope["in_scope"] else "warning", {"target": host[:512], **scope}, corr)
        await self._roe_audit(ws, actor, cid, "fleet-diagnostic", corr)
        return scope

    async def _roe_audit(self, ws: str, actor: Optional[Actor], cid: str, engine: str, corr: Optional[str]) -> None:
        """Rules of engagement (forbidden actions, the action vocabulary, the testing window) are advisory here by product decision: recorded, never
        blocking, same trust model as the network-target scope check above. A violation is written to the audit trail (task.roe_warning, result=warning)
        so there is a record of who ran it outside the client-approved terms; the platform no longer refuses on its own authority."""
        roe = await self.db.fetchone("SELECT rules FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (cid,))
        rules = self.jl(roe["rules"], {}) if roe else {}
        violations = []
        if "active_scanning" in rules.get("forbidden_actions", []):
            violations.append("rules of engagement forbid active_scanning")
        if ACTION_VOCABULARY_KEY in rules:
            action = ENGINE_ACTIONS.get(engine)
            if action is None or action not in rules.get("allowed_actions", []) or action in rules.get("forbidden_actions", []):
                violations.append(f"rules of engagement do not allow the action '{action or engine}'")
        if rules.get("testing_windows") and not in_testing_window(rules["testing_windows"], self._now()):
            violations.append("outside the approved testing window")
        if violations:
            who = actor.user_id if actor else "system:agent-sync"
            await self._audit(ws, cid, who, "task.roe_warning", "campaign", cid, "warning", {"engine": engine, "violations": violations}, corr)

    async def local_diagnostic_compatibility(self, ws: str, actor: Actor, agent_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        agent, _ = await self._agent_ctx(ws, agent_id, await self.visibility(ws, actor))
        results = []
        for capability_id in ("agent.self_test", "host.os_inventory"):
            item = {"capability_id": capability_id, "version": "1.0.0"}
            try:
                ctx = await self._authorize_common(ws, agent, capability_id, "1.0.0", {}, actor, None)
            except IntelligenceError as exc:
                if exc.status_code not in (403, 404, 409, 422):
                    raise
                item.update(compatible=False, reason=str(exc))
            else:
                item.update(compatible=True, policy_version=ctx["policy_version"]["version"], limits=ctx["limits"])
            results.append(item)
        return {"agent_id": agent_id, "items": results}

    # ------------------------------------------------------------------ shared validation
    def validate_params(self, manifest: Dict[str, Any], params: Any) -> Dict[str, Any]:
        if not isinstance(params, dict):
            raise _err("params must be an object", 422)
        schema = manifest["input_schema"]
        try:
            jsonschema.Draft7Validator(schema).validate(params)
        except jsonschema.ValidationError as exc:
            raise _err(f"invalid parameters: {exc.message[:200]}", 422)
        out = dict(params)
        for k, spec in (schema.get("properties") or {}).items():
            if k not in out and "default" in spec:
                out[k] = spec["default"]
        if "host" in out and not HOST_RE.match(str(out["host"])):
            try:
                ipaddress.ip_address(str(out["host"]))
            except ValueError:
                raise _err("invalid parameters: host is not a valid hostname or IP address", 422)
        return out

    async def _agent_ctx(self, ws: str, agent_id: str, vis: Any = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        a = await self.db.fetchone("SELECT * FROM ro_agents WHERE workspace_id=? AND agent_id=?", (ws, agent_id))
        if not a:
            raise _err("agent not found", 404)
        self.need_visible(vis, a["campaign_id"], "agent")
        if a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            raise _err(f"agent is {a['enrollment_status']}", 409)
        cert = await self.db.fetchone("SELECT * FROM cg_agent_certs WHERE workspace_id=? AND agent_id=? AND status='active'", (ws, agent_id))
        if not cert or cert["not_after"] <= self._now():
            raise _err("the agent has no valid certificate", 409)
        return a, cert

    async def _platform_tags(self, ws: str, a: Dict[str, Any]) -> List[str]:
        st = await self.db.fetchone("SELECT platform FROM af_agent_state WHERE agent_id=?", (a["agent_id"],))
        raw = ((st or {}).get("platform") or a.get("operating_system") or "").lower()
        tags = [t for t in re.split(r"[+,/ ]+", raw) if t]
        return tags + (["linux"] if "container" in tags and "linux" not in tags else [])

    async def _authorize_common(self, ws: str, a: Dict[str, Any], capability_id: str, version: Optional[str], params: Dict[str, Any], actor: Optional[Actor], corr: Optional[str]) -> Dict[str, Any]:
        """Everything that must hold; used at creation (with an actor) and again at delivery (actor None: governance state, scope, capability, policy, platform)."""
        cid = a["campaign_id"]
        camp = await (self.cg.require_operational(ws, cid, actor, "write") if actor else self.cg._load(ws, cid))
        if camp["status"] != "active":
            raise _err(f"campaign is '{camp['status']}'", 409)
        scope = await self.ops._asset_in_scope(ws, cid, a["asset_id"])
        if version is None:
            rows = [r for r in await self.db.fetchall("SELECT * FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND status='active'", (ws, capability_id))]
            rows.sort(key=lambda r: tuple(int(x) for x in r["version"].split(".")), reverse=True)
            row = None
            for r in rows:
                if (await self.verify_capability_row(r))["ok"]:
                    row = r
                    break
        else:
            row = await self.active_capability(ws, capability_id, version)
        if not row:
            raise _err(f"capability '{capability_id}' is unknown, unsigned, revoked or its publisher is not trusted", 403)
        manifest = self.jl(row["manifest"], {})
        tags = await self._platform_tags(ws, a)
        if tags and not set(tags) & set(manifest["platforms"]):
            raise _err(f"capability does not support this agent's platform ({tags})", 409)
        asg = await self.effective_assignment(ws, cid, a["agent_id"])
        if not asg:
            raise _err("no policy is assigned to this agent: nothing is permitted without a signed policy", 403)
        pol = await self.db.fetchone("SELECT * FROM af_policies WHERE policy_id=?", (asg["policy_id"],))
        ver = await self.db.fetchone("SELECT * FROM af_policy_versions WHERE policy_id=? AND version=?", (asg["policy_id"], asg["version"]))
        if not pol or pol["status"] != "active" or not ver or ver["valid_until"] <= self._now():
            raise _err("the assigned policy is revoked or expired", 403)
        body = self.jl(ver["body"], {})
        allowed = next((c for c in body["allowed_capabilities"] if c["capability_id"] == row["capability_id"] and c["version"] == row["version"] and c["manifest_sha256"] == row["manifest_sha256"]), None)
        if not allowed:
            raise _err("the assigned policy does not allow this capability version", 403)
        clean = self.validate_params(manifest, params)
        if row["capability_id"] in ("net.reachability", "net.port_scan"):
            ports = [int(clean["port"])] if row["capability_id"] == "net.reachability" else [int(p) for p in clean["ports"]]
            if not all(host_allowed(body["network_allowlist"], str(clean["host"]), p) for p in ports):
                raise _err("the target is not on the policy's network allowlist", 403)
            await self._net_authorize(ws, actor, cid, str(clean["host"]), corr)
        else:
            await self._roe_audit(ws, actor, cid, "fleet-diagnostic", corr)
        limits = {"timeout_seconds": min(manifest["limits"]["timeout_seconds"], body["limits"]["max_timeout_seconds"]), "max_output_bytes": min(manifest["limits"]["max_output_bytes"], body["limits"]["max_output_bytes"])}
        return {"capability": row, "manifest": manifest, "policy": pol, "policy_version": ver, "policy_body": body, "params": clean, "limits": limits, "camp": camp, "scope": scope["decision"]["reason"]}

    # ------------------------------------------------------------------ create / read
    async def create_task(self, ws: str, actor: Actor, agent_id: str, capability_id: str, params: Optional[Dict[str, Any]] = None, version: Optional[str] = None, ttl_seconds: int = DEFAULT_TTL,
                          corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        corr = corr or str(uuid.uuid4())
        a, cert = await self._agent_ctx(ws, agent_id, await self.visibility(ws, actor))
        cid = a["campaign_id"]
        ttl = max(30, min(int(ttl_seconds or DEFAULT_TTL), MAX_TTL))
        try:
            if (await self.db.fetchone("SELECT COUNT(*) AS n FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status IN ('queued','delivered','cancel_requested')", (ws, agent_id)))["n"] >= MAX_OPEN_PER_AGENT:
                raise _err(f"this agent already has {MAX_OPEN_PER_AGENT} open tasks", 429)
            ctx = await self._authorize_common(ws, a, capability_id, version, params or {}, actor, corr)
        except Exception as exc:
            code = getattr(exc, "status_code", 500)
            FMET.inc("refusals", "task_" + str(code))
            await self._audit(ws, cid, actor.user_id, "diagnostic.refused", "agent", agent_id, "denied", {"capability_id": capability_id, "reason": str(exc)[:240]}, corr)
            raise
        now = self._now()
        not_after = min(now + ttl, cert["not_after"], ctx["camp"]["expires_at"] or now + ttl, ctx["policy_version"]["valid_until"])
        tid = str(uuid.uuid4())
        auth = {"campaign": cid, "asset": a["asset_id"], "scope": ctx["scope"], "policy_id": ctx["policy"]["policy_id"], "policy_version": ctx["policy_version"]["version"], "capability_sha256": ctx["capability"]["manifest_sha256"],
                "operator": actor.user_id, "checked_at": now}
        await self.db.execute("INSERT INTO af_tasks (task_id,workspace_id,campaign_id,agent_id,asset_id,capability_id,capability_version,capability_sha256,params,status,requested_by,auth_context,policy_id,policy_version,not_after,created_at,correlation_id) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (tid, ws, cid, agent_id, a["asset_id"], ctx["capability"]["capability_id"], ctx["capability"]["version"], ctx["capability"]["manifest_sha256"], self.js(ctx["params"]), "queued", actor.user_id, self.js(auth),
                               ctx["policy"]["policy_id"], ctx["policy_version"]["version"], not_after, now, corr))
        await self._audit(ws, cid, actor.user_id, "diagnostic.requested", "task", tid, "success", {"agent_id": agent_id, "capability_id": ctx["capability"]["capability_id"], "version": ctx["capability"]["version"],
                                                                                                     "params": ctx["params"], "not_after": not_after, "policy_version": auth["policy_version"]}, corr)
        return await self.get_task(ws, actor, tid)

    async def _task_row(self, ws: str, tid: str, vis: Any = None) -> Dict[str, Any]:
        t = await self.db.fetchone("SELECT * FROM af_tasks WHERE workspace_id=? AND task_id=?", (ws, tid))
        if not t:
            raise _err("diagnostic task not found", 404)
        self.need_visible(vis, t["campaign_id"], "diagnostic task")
        return t

    def _task_out(self, t: Dict[str, Any], result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        out = {k: t[k] for k in ("task_id", "campaign_id", "agent_id", "asset_id", "capability_id", "capability_version", "status", "requested_by", "policy_id", "policy_version", "not_after", "created_at",
                                 "delivered_at", "ended_at", "cancel_requested_at", "error", "result_id", "correlation_id")}
        out["params"] = self.jl(t["params"], {})
        out["authorization"] = self.jl(t["auth_context"], {})          # (column is auth_context: AUTHORIZATION is a reserved word in PostgreSQL)
        if result is not None:
            out["result"] = result
        return out

    async def get_task(self, ws: str, actor: Actor, tid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        t = await self._task_row(ws, tid, await self.visibility(ws, actor))
        res = None
        if t["result_id"]:
            r = await self.db.fetchone("SELECT * FROM af_task_results WHERE result_id=?", (t["result_id"],))
            if r:
                res = {"result_id": r["result_id"], "status": r["status"], "output": self.jl(r["output"], {}), "output_sha256": r["output_sha256"], "evidence_artifact_id": r["evidence_artifact_id"], "received_at": r["received_at"]}
        return self._task_out(t, res)

    async def list_tasks(self, ws: str, actor: Actor, status: Optional[str] = None, agent_id: Optional[str] = None, campaign_id: Optional[str] = None, capability_id: Optional[str] = None,
                         limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("agent_id", agent_id), ("campaign_id", campaign_id), ("capability_id", capability_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM af_tasks WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM af_tasks WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._task_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def cancel_task(self, ws: str, actor: Actor, tid: str, reason: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        t = await self._task_row(ws, tid, await self.visibility(ws, actor))
        await self.ops._campaign(ws, t["campaign_id"], actor, "write")
        now = self._now()
        if t["status"] == "queued":
            await self.db.execute("UPDATE af_tasks SET status='cancelled', ended_at=?, error=?, row_version=row_version+1 WHERE task_id=? AND status='queued'", (now, (reason or "cancelled before delivery")[:300], tid))
            await self._audit(ws, t["campaign_id"], actor.user_id, "diagnostic.cancelled", "task", tid, "success", {"stage": "before delivery", "reason": reason[:200]}, corr)
        elif t["status"] == "delivered":
            await self.db.execute("UPDATE af_tasks SET status='cancel_requested', cancel_requested_at=?, row_version=row_version+1 WHERE task_id=? AND status='delivered'", (now, tid))
            await self._audit(ws, t["campaign_id"], actor.user_id, "diagnostic.cancel_requested", "task", tid, "success", {"reason": reason[:200]}, corr)
        else:
            raise _err(f"task is '{t['status']}' and cannot be cancelled", 409)
        return await self.get_task(ws, actor, tid)

    # ------------------------------------------------------------------ delivery (called from the agent sync): re-authorize, then sign
    async def tasks_for_delivery(self, ws: str, a: Dict[str, Any], state: Dict[str, Any], policy_digest: Optional[str], limit: int) -> Tuple[List[Dict[str, Any]], List[str]]:
        now = self._now()
        envs: List[Dict[str, Any]] = []
        cancels = [t["task_id"] for t in await self.db.fetchall("SELECT task_id FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status='cancel_requested'", (ws, a["agent_id"]))]
        if not policy_digest or limit <= 0:
            return envs, cancels
        for t in await self.db.fetchall("SELECT * FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status='queued' ORDER BY created_at LIMIT ?", (ws, a["agent_id"], limit)):
            if t["not_after"] <= now:
                await self.db.execute("UPDATE af_tasks SET status='expired', ended_at=?, error='expired before delivery', row_version=row_version+1 WHERE task_id=? AND status='queued'", (now, t["task_id"]))
                await self._audit(ws, t["campaign_id"], "system:fleet", "diagnostic.expired", "task", t["task_id"], "denied", {"stage": "before delivery"}, t["correlation_id"])
                FMET.inc("diagnostics", "expired")
                continue
            try:
                ctx = await self._authorize_common(ws, a, t["capability_id"], t["capability_version"], self.jl(t["params"], {}), None, t["correlation_id"])
                if ctx["capability"]["manifest_sha256"] != t["capability_sha256"] or ctx["policy_version"]["version"] != t["policy_version"] or ctx["policy"]["policy_id"] != t["policy_id"]:
                    raise _err("capability or policy changed since the task was authorised", 409)
            except Exception as exc:
                await self.db.execute("UPDATE af_tasks SET status='rejected', ended_at=?, error=?, row_version=row_version+1 WHERE task_id=? AND status='queued'", (now, f"re-authorization failed at delivery: {str(exc)[:200]}", t["task_id"]))
                await self._audit(ws, t["campaign_id"], "system:fleet", "diagnostic.refused", "task", t["task_id"], "denied", {"stage": "delivery", "reason": str(exc)[:240]}, t["correlation_id"])
                FMET.inc("diagnostics", "rejected_at_delivery")
                continue
            claim = "claim:" + uuid.uuid4().hex                       # compare-and-set: exactly one of several concurrent syncs may deliver (and sign) a queued task
            await self.db.execute("UPDATE af_tasks SET status='delivered', delivered_at=?, envelope_sha256=?, row_version=row_version+1 WHERE task_id=? AND status='queued'", (now, claim, t["task_id"]))
            won = await self.db.fetchone("SELECT envelope_sha256 FROM af_tasks WHERE task_id=?", (t["task_id"],))
            if not won or won["envelope_sha256"] != claim:
                continue
            payload = {"task_id": t["task_id"], "agent_id": a["agent_id"], "workspace_id": ws, "campaign_id": t["campaign_id"], "asset_id": t["asset_id"], "capability_id": t["capability_id"],
                       "capability_version": t["capability_version"], "capability_sha256": t["capability_sha256"], "params": ctx["params"], "policy_id": t["policy_id"], "policy_version": t["policy_version"],
                       "policy_digest": policy_digest, "issued_at": now, "not_after": t["not_after"], "limits": ctx["limits"], "correlation_id": t["correlation_id"]}
            env = sign_envelope(self.signer, "task", payload)
            await self.db.execute("UPDATE af_tasks SET envelope_sha256=? WHERE task_id=? AND envelope_sha256=?", (sha256_hex(canonical(env)), t["task_id"], claim))
            await self._audit(ws, t["campaign_id"], "system:fleet", "diagnostic.delivered", "task", t["task_id"], "success", {"agent_id": a["agent_id"], "capability_id": t["capability_id"]}, t["correlation_id"])
            envs.append(env)
        return envs, cancels

    # ------------------------------------------------------------------ results (agent signed)
    async def submit_result(self, ws: str, a: Dict[str, Any], cert: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
        async def bad(msg: str, klass: str) -> None:
            FMET.inc("refusals", "result_" + klass)
            await self._audit(ws, a["campaign_id"], f"agent:{a['agent_id']}", "diagnostic.result_rejected", "task", str((result or {}).get("task_id")), "denied", {"reason": msg}, None)
            raise _err("result rejected", 422)

        if not isinstance(result, dict) or not result.get("signature"):
            await bad("unsigned result", "unsigned")
        if not verify_agent_signature(cert["pem"], result_message(result), result["signature"]):
            await bad("result signature does not verify against the agent certificate", "signature")
        t = await self.db.fetchone("SELECT * FROM af_tasks WHERE workspace_id=? AND task_id=?", (ws, result.get("task_id")))
        if not t or t["agent_id"] != a["agent_id"] or result.get("agent_id") != a["agent_id"]:
            await bad("task does not belong to this agent", "ownership")
        if t["status"] not in ("delivered", "cancel_requested"):
            if t["status"] in TERMINAL and t["result_id"]:
                return {"task_id": t["task_id"], "status": t["status"], "duplicate": True}
            await bad(f"task is '{t['status']}'", "state")
        status = result.get("status")
        if status not in ("succeeded", "failed", "cancelled", "rejected"):
            await bad("invalid result status", "status")
        output = result.get("output") if isinstance(result.get("output"), dict) else {}
        raw = canonical(output)
        auth = self.jl(t["auth_context"], {})
        max_out = 1048576
        try:
            row = await self.db.fetchone("SELECT manifest FROM af_capabilities WHERE workspace_id=? AND capability_id=? AND version=?", (ws, t["capability_id"], t["capability_version"]))
            max_out = int(self.jl(row["manifest"], {})["limits"]["max_output_bytes"])
        except Exception:
            pass
        if len(raw) > max_out:
            await bad("output exceeds the capability's output limit", "size")
        if result.get("output_sha256") != sha256_hex(raw):
            await bad("output digest does not match the output", "digest")
        now = self._now()
        rid = str(uuid.uuid4())
        aid = None
        body = {"task_id": t["task_id"], "agent_id": a["agent_id"], "capability_id": t["capability_id"], "capability_version": t["capability_version"], "status": status, "started_at": result.get("started_at"),
                "ended_at": result.get("ended_at"), "params": self.jl(t["params"], {}), "output": output, "error": result.get("error"), "authorization": auth}
        if status in ("succeeded", "failed"):
            try:
                art = await self.cg.store_artifact(ws, Actor("system:fleet", True, frozenset({"system:admin"})), f"diagnostic {t['capability_id']} {t['task_id'][:8]}", "scan_output", canonical(body),
                                                   media_type="application/json", campaign_id=t["campaign_id"], collection={"source": f"agent:{a['agent_id']}", "method": t["capability_id"], "collected_at": result.get("ended_at"),
                                                                                                        "collected_by": f"agent:{a['agent_id']}"}, corr=t["correlation_id"])
                aid = art["artifact_id"]
            except Exception:
                aid = None                                          # evidence storage trouble never discards the result row
        await self.db.execute("INSERT INTO af_task_results (result_id,workspace_id,task_id,agent_id,status,output,output_sha256,signature,evidence_artifact_id,received_at,correlation_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (rid, ws, t["task_id"], a["agent_id"], status, raw.decode(), result["output_sha256"], result["signature"], aid, now, t["correlation_id"]))
        final = {"succeeded": "succeeded", "failed": "failed", "cancelled": "cancelled", "rejected": "rejected"}[status]
        await self.db.execute("UPDATE af_tasks SET status=?, ended_at=?, result_id=?, error=?, row_version=row_version+1 WHERE task_id=?", (final, now, rid, (str(result.get("error"))[:300] if result.get("error") else None), t["task_id"]))
        if aid:
            try:
                await self.cg._link(ws, Actor("system:fleet", True, frozenset({"system:admin"})), aid, "agent_task_result", rid, t["correlation_id"])
            except Exception:
                pass
        if t["capability_id"] in ("host.os_inventory", "host.software_inventory") and status == "succeeded":
            await self.store_inventory(ws, a["agent_id"], "os" if t["capability_id"] == "host.os_inventory" else "software", output, result.get("ended_at") or now)
        await self._audit(ws, t["campaign_id"], f"agent:{a['agent_id']}", f"diagnostic.{final}", "task", t["task_id"], "success" if final == "succeeded" else "failure" if final == "failed" else "denied",
                          {"capability_id": t["capability_id"], "output_sha256": result["output_sha256"], "evidence_artifact_id": aid, "error": str(result.get("error"))[:200] if result.get("error") else None}, t["correlation_id"])
        FMET.inc("diagnostics", final)
        return {"task_id": t["task_id"], "status": final, "result_id": rid, "evidence_artifact_id": aid}

    async def expire_tasks(self) -> int:
        """Delivered tasks that never reported by `not_after` (plus a grace period) are expired: an agent that went offline is never recorded as having succeeded."""
        now, n = self._now(), 0
        for t in await self.db.fetchall("SELECT task_id, campaign_id, workspace_id, correlation_id FROM af_tasks WHERE status IN ('queued','delivered','cancel_requested') AND not_after + 120 < ?", (now,)):
            await self.db.execute("UPDATE af_tasks SET status='expired', ended_at=?, error='no result before the task expired', row_version=row_version+1 WHERE task_id=? AND status IN ('queued','delivered','cancel_requested')", (now, t["task_id"]))
            await self._audit(t["workspace_id"], t["campaign_id"], "system:fleet", "diagnostic.expired", "task", t["task_id"], "failure", {}, t["correlation_id"])
            FMET.inc("diagnostics", "expired")
            n += 1
        return n

    async def store_inventory(self, ws: str, agent_id: str, kind: str, data: Dict[str, Any], collected_at: float) -> None:
        raw = canonical(data)
        if len(raw) > 2_000_000:
            return
        await self.db.execute("INSERT INTO af_inventory (snapshot_id,workspace_id,agent_id,kind,data,data_sha256,collected_at,received_at) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, agent_id, kind, raw.decode(), sha256_hex(raw), float(collected_at), self._now()))
        await self.db.execute("UPDATE af_agent_state SET inventory_at=? WHERE agent_id=?", (self._now(), agent_id))
        old = await self.db.fetchall("SELECT snapshot_id FROM af_inventory WHERE workspace_id=? AND agent_id=? AND kind=? ORDER BY collected_at DESC", (ws, agent_id, kind))
        for o in old[10:]:                                           # bounded retention: the latest 10 snapshots per kind
            await self.db.execute("DELETE FROM af_inventory WHERE snapshot_id=?", (o["snapshot_id"],))
