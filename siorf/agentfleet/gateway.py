"""Agent-facing side of the control plane.

Every request is signed with the private key of the agent's CERTIFICATE (the identity 4B issued and bound to the asset), over method + path + body digest + timestamp, and is re-checked against
governance state on EVERY call (campaign active, controller serving, endpoint admission, asset still in scope, certificate valid and not revoked). The transport additionally requires a client
certificate at the TLS layer when the gateway is served with `--ssl-cert-reqs`; the application-layer signature is what binds the request to ONE agent identity regardless of the terminator.

`sync` is the only channel that carries anything to an agent, and what it carries is limited to: a signed policy (or a signed policy revocation), signed diagnostic task envelopes that passed
authorization again, task cancellations, and a signed update offer. It never carries a command, script or shell. Results, inventory, update status and audit events come back."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from siorf.agentfleet.base import FBase, FMET
from siorf.agentfleet.signing import canonical, request_message, sha256_hex
from siorf.campaigns.agents import verify_agent_signature
from siorf.campaigns.governance import _err
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops import states as st
from siorf.redteam_ops.agents import HB_SKEW
from siorf.redteam_ops.base import clean

MAX_BODY = 1_500_000
SEMVER = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")


class GatewayMixin(FBase):
    def trust_block(self, release_keys: List[str]) -> Dict[str, Any]:
        """What an agent pins at enrollment: the control-plane signing key (policies, tasks, offers) and the release-signing keys."""
        return {"protocol": 1, "fleet_signing_key_pem": self.signer.public_pem, "fleet_key_id": self.signer.key_id, "release_keys": release_keys}

    async def release_key_pems(self, ws: str) -> List[str]:
        return [r["public_key_pem"] for r in await self.db.fetchall("SELECT public_key_pem FROM af_publishers WHERE workspace_id=? AND purpose='release' AND status='trusted'", (ws,))]

    async def authenticate(self, agent_id: str, ts: Any, sig: str, method: str, path: str, body: bytes, remote_addr: Optional[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM ro_agents WHERE agent_id=?", (agent_id,))
        if not a or len(body) > MAX_BODY:
            FMET.inc("sync_fail", "unknown_or_size")
            raise _err("request rejected", 401)
        ws, cid = a["workspace_id"], a["campaign_id"]

        async def refuse(reason: str, klass: str, code: int = 401) -> None:
            FMET.inc("sync_fail", klass)
            if not self.ops._throttled(f"fs:{agent_id}:{reason}"):
                await self._audit(ws, cid, f"agent:{agent_id}", "sync.rejected", "agent", agent_id, "denied", {"reason": reason, "remote_addr": remote_addr})
            raise _err("request rejected", code)

        if a["enrollment_status"] != "enrolled" or a["revoked_at"]:
            await refuse(f"agent is {a['enrollment_status']}", "revoked")
        now = self._now()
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
        if not verify_agent_signature(cert["pem"], request_message(agent_id, ts, method, path, body), sig or ""):
            await refuse("signature invalid", "signature")
        s = await self.db.fetchone("SELECT last_req_ts FROM af_agent_state WHERE agent_id=?", (agent_id,))
        if s is None:
            await self.db.execute("INSERT INTO af_agent_state (agent_id,workspace_id) VALUES (?,?)", (agent_id, ws))
            s = {"last_req_ts": None}
        if s["last_req_ts"] is not None and ts <= s["last_req_ts"]:
            await refuse("replayed or reordered request", "replay")
        try:
            camp = await self.cg._load(ws, cid)
        except IntelligenceError:
            await refuse("campaign missing", "policy")
        if camp["status"] != "active":
            await refuse(f"campaign is {camp['status']}", "policy")
        ctl = await self.db.fetchone("SELECT * FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, a["controller_id"]))
        if not ctl or ctl["status"] not in st.CONTROLLER_SERVING:
            await refuse("controller is not serving", "policy")
        ep = await self.db.fetchone("SELECT * FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, a["endpoint_id"])) if a["endpoint_id"] else None
        why = await self.ops.endpoint_admission(ws, ep, remote_addr)
        if why:
            await refuse(why, "policy")
        try:
            await self.ops._asset_in_scope(ws, cid, a["asset_id"])
        except IntelligenceError as exc:
            await refuse(f"asset: {exc}", "policy")
        await self.db.execute("UPDATE af_agent_state SET last_req_ts=?, last_sync_at=? WHERE agent_id=?", (ts, now, agent_id))
        return a, cert

    @staticmethod
    def _state(raw: Any) -> Dict[str, Any]:
        s = raw if isinstance(raw, dict) else {}
        out: Dict[str, Any] = {}
        for k, mx in (("platform", 60), ("agent_version", 30), ("policy_id", 64), ("policy_digest", 64), ("release_version", 20)):
            v = s.get(k)
            if isinstance(v, str) and 0 < len(v) <= mx:
                out[k] = v
        if isinstance(s.get("policy_version"), int) and not isinstance(s.get("policy_version"), bool):
            out["policy_version"] = s["policy_version"]
        if isinstance(s.get("policy_valid_until"), (int, float)) and not isinstance(s.get("policy_valid_until"), bool):
            out["policy_valid_until"] = float(s["policy_valid_until"])
        if out.get("release_version") and not SEMVER.match(out["release_version"]):
            out.pop("release_version")
        u = s.get("update")
        if isinstance(u, dict):
            out["update"] = {k: (str(u.get(k))[:300] if u.get(k) is not None else None) for k in ("deployment_id", "status", "version", "detail")}
        return out

    async def sync(self, a: Dict[str, Any], cert: Dict[str, Any], body: Dict[str, Any], remote_addr: Optional[str]) -> Dict[str, Any]:
        ws, aid = a["workspace_id"], a["agent_id"]
        now = self._now()
        state = self._state(body.get("state"))
        await self.db.execute("UPDATE af_agent_state SET policy_id=?, policy_version=?, policy_valid_until=?, release_version=COALESCE(?, release_version), platform=COALESCE(?, platform), agent_version=COALESCE(?, agent_version), "
                              "last_sync_at=?, row_version=row_version+1 WHERE agent_id=?",
                              (state.get("policy_id"), state.get("policy_version"), state.get("policy_valid_until"), state.get("release_version"), state.get("platform"), state.get("agent_version"), now, aid))
        outcomes: List[Dict[str, Any]] = []
        for r in (body.get("results") or [])[:10]:
            try:
                outcomes.append(await self.submit_result(ws, a, cert, r))
            except IntelligenceError as exc:
                outcomes.append({"task_id": (r or {}).get("task_id"), "error": str(exc)})
        inv = body.get("inventory")
        if isinstance(inv, dict) and isinstance(inv.get("os"), dict):
            await self.store_inventory(ws, aid, "os", inv["os"], inv.get("collected_at") if isinstance(inv.get("collected_at"), (int, float)) else now)
        for ev in (body.get("audit") or [])[:20]:
            if isinstance(ev, dict) and isinstance(ev.get("event"), str) and re.fullmatch(r"[a-z_.]{1,48}", ev["event"]):
                await self._audit(ws, a["campaign_id"], f"agent:{aid}", "agent.audit", "agent", aid, "success", {"event": ev["event"], "detail": clean(str(ev.get("detail", ""))[:300]), "agent_time": ev.get("at")})
        if state.get("update"):
            await self.record_update_status(ws, a, state["update"])
        # ---- what to send back
        camp = await self.cg._load(ws, a["campaign_id"])
        asg = await self.effective_assignment(ws, a["campaign_id"], aid)
        policy_env, revocation, pol_payload, digest = None, None, None, None
        if asg:
            env = await self.build_policy_envelope(ws, a, asg, cert, camp)
            if env:
                pol_payload, digest = env["payload"], env["payload"]["digest"]
                left = (state.get("policy_valid_until") or 0) - now
                window = max(pol_payload["valid_until"] - pol_payload["valid_from"], 1)
                if state.get("policy_digest") != digest or left < max(600, 0.25 * window):
                    policy_env = env
        if not policy_env and state.get("policy_id") and not (pol_payload and state.get("policy_id") == pol_payload["policy_id"]):
            revocation = self.revocation_notice(aid, state["policy_id"], "the policy is no longer assigned to this agent, or was revoked or expired")
        if not pol_payload and state.get("policy_id") and not revocation:
            revocation = self.revocation_notice(aid, state["policy_id"], "the policy is revoked, expired or no longer valid")
        applied = bool(pol_payload and state.get("policy_digest") == digest)
        open_n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM af_tasks WHERE workspace_id=? AND agent_id=? AND status IN ('delivered','cancel_requested')", (ws, aid)))["n"]
        room = (pol_payload["limits"]["max_concurrent"] - open_n) if (pol_payload and applied) else 0
        tasks, cancels = await self.tasks_for_delivery(ws, a, state, digest if applied else None, room)
        offer = await self.update_offer(ws, a, state, pol_payload if applied else None, digest if applied else None)
        iv = (pol_payload or {}).get("intervals", {})
        return {"server_time": now, "protocol": 1, "next_sync_seconds": iv.get("sync_seconds", 60), "policy": policy_env, "policy_revocation": revocation, "tasks": tasks, "cancel": cancels, "update": offer,
                "results": outcomes}
