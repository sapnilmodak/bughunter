"""Controller registry + lifecycle, communication endpoint administration, and the health engine that observes both.

Registering a controller or an endpoint never starts a listener or opens a socket: it records an administrator's declaration that the platform should ADMIT agents through
it. Admission is enforced here (enrollment/heartbeat check controller state, endpoint state, expiry and allowed networks). Whether a remote process is actually up is a
separate fact (`observed_state`), established by probes, never by a database write."""
from __future__ import annotations

import asyncio
import ssl
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, SYSTEM, TERMINAL, _err
from siorf.redteam_ops import states as st
from siorf.redteam_ops.base import CONTROLLER_TYPES, ENVIRONMENTS, EVENT_HASHED, OpsBase, check_host, clean, parse_networks, valid_name
from siorf.redteam_ops.prober import Prober

HEALTH_TIMEOUT = float(__import__("os").getenv("REDTEAM_HEALTH_TIMEOUT", "5"))
POLICY_KEYS = {"max_token_ttl_seconds", "allowed_platforms", "require_scope"}
CRITICAL = {"api_availability", "database", "certificate_validity", "authentication_service"}
CERT_WARN_DAYS = 14


def _overall(checks: Dict[str, Dict[str, Any]]) -> str:
    bad = {k for k, v in checks.items() if v["status"] == "fail"}
    if bad & CRITICAL:
        return "unhealthy"
    if bad or any(v["status"] == "warn" for v in checks.values()):
        return "degraded"
    return "healthy"


class RegistryMixin(OpsBase):
    # ------------------------------------------------------------------ controllers
    async def _ctl(self, ws: str, cid: str, vis=None, *, lock: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.db.fetchone("SELECT * FROM ro_controllers WHERE workspace_id=? AND controller_id=?", (ws, cid))
        if not c:
            raise _err("controller not found", 404)
        self.need_visible(vis, c["campaign_id"], "controller")
        return c

    def _ctl_out(self, c: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: c[k] for k in ("controller_id", "workspace_id", "campaign_id", "controller_name", "controller_type", "deployment_environment", "version", "endpoint_reference",
                                 "certificate_reference", "status", "observed_state", "health_status", "last_health_check", "last_healthy_at", "revoked_at", "revoke_reason",
                                 "created_by", "created_at", "updated_at", "row_version")}
        out["config"] = clean(self.jl(c.get("config"), {}))
        out["state_note"] = ("requested lifecycle state; observed_state is what the last probe saw" if c["controller_type"] == "remote" else "platform-internal controller: the platform itself controls it")
        return out

    async def register_controller(self, ws: str, actor: Actor, campaign_id: str, name: str, controller_type: str, environment: str, version: Optional[str] = None,
                                  endpoint_reference: Optional[str] = None, certificate_reference: Optional[str] = None, config: Optional[Dict[str, Any]] = None,
                                  corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self._campaign(ws, campaign_id, actor, "write")
        if c["status"] in TERMINAL:
            raise _err(f"campaign is '{c['status']}'; controllers cannot be registered", 409)
        name = valid_name(name, "controller_name")
        if controller_type not in CONTROLLER_TYPES:
            raise _err(f"controller_type must be one of {list(CONTROLLER_TYPES)}", 422)
        if environment not in ENVIRONMENTS:
            raise _err(f"deployment_environment must be one of {list(ENVIRONMENTS)}", 422)
        ref = self._check_ref(controller_type, endpoint_reference)
        if await self.db.fetchone("SELECT 1 AS x FROM ro_controllers WHERE workspace_id=? AND controller_name=?", (ws, name)):
            raise _err("a controller with this name already exists", 409)
        cid, now = str(uuid.uuid4()), self._now()
        await self.db.execute("INSERT INTO ro_controllers (controller_id,workspace_id,campaign_id,controller_name,controller_type,deployment_environment,version,endpoint_reference,certificate_reference,status,"
                              "observed_state,health_status,config,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (cid, ws, campaign_id, name, controller_type, environment, (version or "")[:50] or None, ref, (certificate_reference or "")[:200] or None, "REGISTERED", "unknown", "unknown",
                               self.js(clean(config or {})), actor.user_id, now, now))
        await self._event(ws, campaign_id, actor.user_id, "controller.registered", "controller", cid, "success", {"name": name, "type": controller_type, "environment": environment}, corr)
        return await self.get_controller(ws, actor, cid)

    @staticmethod
    def _check_ref(controller_type: str, ref: Optional[str]) -> Optional[str]:
        if controller_type == "internal" and not ref:
            return None
        if not ref:
            raise _err("endpoint_reference (https URL) is required for remote controllers", 422)
        p = urlparse(ref.strip())
        if p.scheme != "https" or not p.hostname or p.username or p.password:
            raise _err("endpoint_reference must be an https:// URL without credentials", 422)
        check_host(p.hostname)
        if p.port is not None and not 1 <= p.port <= 65535:
            raise _err("invalid port", 422)
        return f"https://{p.netloc.lower()}{p.path.rstrip('/')}"

    async def list_controllers(self, ws: str, actor: Actor, q: Optional[str] = None, status: Optional[str] = None, campaign_id: Optional[str] = None,
                               health: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vis = await self.visibility(ws, actor)
        vsql, vp = self.vis_sql(vis)
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("campaign_id", campaign_id), ("health_status", health)):
            if val:
                where += f" AND {col}=?"
                params.append(val)
        if q:
            where += " AND (controller_name LIKE ? OR COALESCE(endpoint_reference,'') LIKE ?)"
            params += [f"%{q[:100]}%"] * 2
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_controllers WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_controllers WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._ctl_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_controller(self, ws: str, actor: Actor, cid: str) -> Dict[str, Any]:
        vis = await self.visibility(ws, actor)
        c = await self._ctl(ws, cid, vis)
        out = self._ctl_out(c)
        out["endpoints"] = [self._ep_out(e) for e in await self.db.fetchall("SELECT * FROM ro_endpoints WHERE workspace_id=? AND controller_id=? ORDER BY created_at", (ws, cid))]
        out["agents"] = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_agents WHERE workspace_id=? AND controller_id=? AND enrollment_status='enrolled'", (ws, cid)))["n"]
        out["live_sessions"] = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_sessions WHERE workspace_id=? AND controller_id=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, cid)))["n"]
        return out

    async def update_controller(self, ws: str, actor: Actor, cid: str, patch: Dict[str, Any], expected_version: Optional[int] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """Configuration change with optimistic locking: `expected_version` must match row_version or the update is refused (409)."""
        c = await self._ctl(ws, cid)
        await self._campaign(ws, c["campaign_id"], actor, "write")
        if c["status"] == "REVOKED":
            raise _err("controller is revoked and cannot be modified", 409)
        sets, params, changed = [], [], {}
        if "version" in patch:
            sets.append("version=?"); params.append(str(patch["version"] or "")[:50] or None); changed["version"] = patch["version"]
        if "endpoint_reference" in patch:
            ref = self._check_ref(c["controller_type"], patch["endpoint_reference"])
            sets.append("endpoint_reference=?"); params.append(ref); changed["endpoint_reference"] = ref
        if "certificate_reference" in patch:
            sets.append("certificate_reference=?"); params.append(str(patch["certificate_reference"] or "")[:200] or None); changed["certificate_reference"] = "[set]"
        if "config" in patch:
            sets.append("config=?"); params.append(self.js(clean(patch["config"] or {}))); changed["config"] = "[updated]"
        if "controller_name" in patch:
            n = valid_name(patch["controller_name"], "controller_name")
            if n != c["controller_name"] and await self.db.fetchone("SELECT 1 AS x FROM ro_controllers WHERE workspace_id=? AND controller_name=?", (ws, n)):
                raise _err("a controller with this name already exists", 409)
            sets.append("controller_name=?"); params.append(n); changed["controller_name"] = n
        if not sets:
            raise _err("nothing to update", 422)
        expect = c["row_version"] if expected_version is None else int(expected_version)
        await self._cas("ro_controllers", ws, "controller_id", cid, ", ".join(sets), params, expect, "controller")
        await self._event(ws, c["campaign_id"], actor.user_id, "controller.configured", "controller", cid, "success", changed, corr)
        return await self.get_controller(ws, actor, cid)

    async def _set_ctl_status(self, ws: str, c: Dict[str, Any], to: str, actor: str, reason: str, corr: Optional[str] = None, observed: Optional[str] = None) -> None:
        st.check(st.CONTROLLER_TRANSITIONS, "controller", c["status"], to)
        sets, params = "status=?, updated_at=?, row_version=row_version+1", [to, self._now()]
        if observed:
            sets += ", observed_state=?"; params.append(observed)
        await self.db.execute(f"UPDATE ro_controllers SET {sets} WHERE workspace_id=? AND controller_id=?", (*params, ws, c["controller_id"]))
        await self._event(ws, c["campaign_id"], actor, "controller.status_changed", "controller", c["controller_id"], "success", {"from": c["status"], "to": to, "reason": reason}, corr)

    async def start_controller(self, ws: str, actor: Actor, cid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """REGISTERED/STOPPED/FAILED -> INITIALIZING, then a real health check decides READY / DEGRADED / FAILED. Needs an active campaign."""
        c = await self._ctl(ws, cid)
        await self._campaign(ws, c["campaign_id"], actor, "write", operational=True)
        await self._set_ctl_status(ws, c, "INITIALIZING", actor.user_id, "start requested", corr)
        await self.check_controller(ws, cid, actor=actor, corr=corr)
        return await self.get_controller(ws, actor, cid)

    async def set_maintenance(self, ws: str, actor: Actor, cid: str, on: bool, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._ctl(ws, cid)
        await self._campaign(ws, c["campaign_id"], actor, "manage")
        await self._set_ctl_status(ws, c, "MAINTENANCE" if on else "READY", actor.user_id, "maintenance on" if on else "maintenance off", corr)
        if not on:
            await self.check_controller(ws, cid, actor=actor, corr=corr)
        return await self.get_controller(ws, actor, cid)

    async def deactivate_controller(self, ws: str, actor: Actor, cid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """Stop admitting agents through this controller (immediate, platform side) and request that it stop. A platform-internal controller is stopped by the platform
        itself, so it goes straight to STOPPED. For a remote controller the status becomes STOPPING and only a probe that actually finds it unreachable moves it to STOPPED."""
        c = await self._ctl(ws, cid)
        await self._campaign(ws, c["campaign_id"], actor, "manage")
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        await self._set_ctl_status(ws, c, "STOPPING", actor.user_id, reason[:500], corr)
        ended = await self._end_sessions(ws, "controller_id", cid, "REVOKED", "controller deactivated", actor.user_id, corr)
        await self.db.execute("UPDATE ro_endpoints SET status='inactive', deactivated_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND controller_id=? AND status IN ('registered','active')", (self._now(), self._now(), ws, cid))
        fresh = await self._ctl(ws, cid)
        if c["controller_type"] == "internal":
            await self._set_ctl_status(ws, fresh, "STOPPED", "system:ops", "internal controller stopped by the platform", corr, observed="stopped")
        await self._event(ws, c["campaign_id"], actor.user_id, "controller.deactivated", "controller", cid, "success", {"reason": reason[:500], "sessions_ended": ended,
                          "remote_stop_confirmed": c["controller_type"] == "internal"}, corr)
        return await self.get_controller(ws, actor, cid)

    # ------------------------------------------------------------------ endpoints
    def _ep_out(self, e: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: e[k] for k in ("endpoint_id", "workspace_id", "controller_id", "campaign_id", "endpoint_name", "protocol", "hostname", "port", "certificate_reference", "connection_limit",
                                 "status", "health_status", "last_health_check", "expires_at", "deactivated_at", "created_by", "created_at", "updated_at", "row_version")}
        out["allowed_networks"] = self.jl(e["allowed_networks"], [])
        out["enrollment_policy"] = self.jl(e["enrollment_policy"], {})
        out["listener_started_by_platform"] = False
        return out

    async def _ep(self, ws: str, eid: str, vis=None) -> Dict[str, Any]:
        await self.ensure_schema()
        e = await self.db.fetchone("SELECT * FROM ro_endpoints WHERE workspace_id=? AND endpoint_id=?", (ws, eid))
        if not e:
            raise _err("endpoint not found", 404)
        self.need_visible(vis, e["campaign_id"], "endpoint")
        return e

    @staticmethod
    def _policy(p: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        p = dict(p or {})
        unknown = set(p) - POLICY_KEYS
        if unknown:
            raise _err(f"unknown enrollment policy keys {sorted(unknown)}; allowed {sorted(POLICY_KEYS)}", 422)
        ttl = int(p.get("max_token_ttl_seconds", 3600))
        if not 60 <= ttl <= 86400:
            raise _err("max_token_ttl_seconds must be 60-86400", 422)
        if p.get("require_scope", True) is not True:
            raise _err("require_scope cannot be disabled: every agent must be bound to an in-scope asset", 422)
        plats = p.get("allowed_platforms") or []
        if not isinstance(plats, list) or len(plats) > 20 or any(not isinstance(x, str) or len(x) > 50 for x in plats):
            raise _err("allowed_platforms must be a list of at most 20 short strings", 422)
        return {"max_token_ttl_seconds": ttl, "require_scope": True, "allowed_platforms": [x.lower() for x in plats]}

    async def register_endpoint(self, ws: str, actor: Actor, controller_id: str, name: str, protocol: str, hostname: str, port: int, certificate_reference: Optional[str] = None,
                                allowed_networks: Optional[List[str]] = None, enrollment_policy: Optional[Dict[str, Any]] = None, connection_limit: int = 100,
                                expires_at: Optional[float] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._ctl(ws, controller_id)
        await self._campaign(ws, c["campaign_id"], actor, "write")
        if c["status"] == "REVOKED":
            raise _err("controller is revoked", 409)
        name = valid_name(name, "endpoint_name")
        if protocol not in ("https", "mtls"):
            raise _err("protocol must be 'https' or 'mtls' (TLS 1.2+, TLS 1.3 preferred)", 422)
        host = check_host(hostname)
        if not 1 <= int(port) <= 65535:
            raise _err("port must be 1-65535", 422)
        if not 1 <= int(connection_limit) <= 10000:
            raise _err("connection_limit must be 1-10000", 422)
        if expires_at is not None and float(expires_at) <= self._now():
            raise _err("expires_at must be in the future", 422)
        nets, pol = parse_networks(allowed_networks), self._policy(enrollment_policy)
        if await self.db.fetchone("SELECT 1 AS x FROM ro_endpoints WHERE workspace_id=? AND endpoint_name=?", (ws, name)):
            raise _err("an endpoint with this name already exists", 409)
        eid, now = str(uuid.uuid4()), self._now()
        await self.db.execute("INSERT INTO ro_endpoints (endpoint_id,workspace_id,controller_id,campaign_id,endpoint_name,protocol,hostname,port,certificate_reference,allowed_networks,enrollment_policy,"
                              "connection_limit,status,expires_at,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (eid, ws, controller_id, c["campaign_id"], name, protocol, host, int(port), (certificate_reference or "")[:200] or None, self.js(nets), self.js(pol),
                               int(connection_limit), "registered", expires_at, actor.user_id, now, now))
        await self._event(ws, c["campaign_id"], actor.user_id, "endpoint.registered", "endpoint", eid, "success", {"name": name, "protocol": protocol, "host": host, "port": int(port)}, corr)
        return self._ep_out(await self._ep(ws, eid))

    async def validate_endpoint(self, ws: str, e: Dict[str, Any]) -> List[Dict[str, str]]:
        """Configuration validation (no network I/O): returns blocking `errors` and non-blocking `warnings`."""
        probs: List[Dict[str, str]] = []
        if e["protocol"] == "mtls" and not e["certificate_reference"]:
            probs.append({"level": "error", "message": "mtls endpoints need a bound server certificate (certificate_reference)"})
        if e["certificate_reference"]:
            cert = await self.cert_by_ref(ws, e["certificate_reference"])
            if not cert:
                probs.append({"level": "error", "message": "certificate_reference does not match a registered certificate"})
            else:
                s = self.cert_state(cert)
                if s in ("expired", "revoked", "superseded", "not_yet_valid"):
                    probs.append({"level": "error", "message": f"bound certificate is {s}"})
                elif s == "expiring":
                    probs.append({"level": "warning", "message": "bound certificate expires within 14 days"})
        if e["expires_at"] and e["expires_at"] <= self._now():
            probs.append({"level": "error", "message": "endpoint has expired"})
        if not self.jl(e["allowed_networks"], []):
            probs.append({"level": "warning", "message": "no allowed_networks: agents may connect from any address"})
        return probs

    async def activate_endpoint(self, ws: str, actor: Actor, eid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        e = await self._ep(ws, eid)
        await self._campaign(ws, e["campaign_id"], actor, "manage", operational=True)
        c = await self._ctl(ws, e["controller_id"])
        if c["status"] not in st.CONTROLLER_SERVING:
            raise _err(f"controller is {c['status']}; it must be READY or DEGRADED before an endpoint is activated", 409)
        errors = [p["message"] for p in await self.validate_endpoint(ws, e) if p["level"] == "error"]
        if errors:
            raise _err("endpoint configuration is not valid: " + "; ".join(errors), 409)
        st.check(st.ENDPOINT_TRANSITIONS, "endpoint", e["status"], "active")
        await self.db.execute("UPDATE ro_endpoints SET status='active', deactivated_at=NULL, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND endpoint_id=?", (self._now(), ws, eid))
        await self._event(ws, e["campaign_id"], actor.user_id, "endpoint.activated", "endpoint", eid, "success", {}, corr)
        return self._ep_out(await self._ep(ws, eid))

    async def update_endpoint(self, ws: str, actor: Actor, eid: str, patch: Dict[str, Any], expected_version: Optional[int] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        e = await self._ep(ws, eid)
        await self._campaign(ws, e["campaign_id"], actor, "write")
        if e["status"] == "revoked":
            raise _err("endpoint is revoked and cannot be modified", 409)
        sets, params, changed = [], [], {}
        if "allowed_networks" in patch:
            n = parse_networks(patch["allowed_networks"]); sets.append("allowed_networks=?"); params.append(self.js(n)); changed["allowed_networks"] = n
        if "enrollment_policy" in patch:
            p = self._policy(patch["enrollment_policy"]); sets.append("enrollment_policy=?"); params.append(self.js(p)); changed["enrollment_policy"] = p
        if "connection_limit" in patch:
            v = int(patch["connection_limit"])
            if not 1 <= v <= 10000:
                raise _err("connection_limit must be 1-10000", 422)
            sets.append("connection_limit=?"); params.append(v); changed["connection_limit"] = v
        if "certificate_reference" in patch:
            sets.append("certificate_reference=?"); params.append(str(patch["certificate_reference"] or "")[:200] or None); changed["certificate_reference"] = "[set]"
        if "expires_at" in patch:
            v = patch["expires_at"]
            if v is not None and float(v) <= self._now():
                raise _err("expires_at must be in the future", 422)
            sets.append("expires_at=?"); params.append(v); changed["expires_at"] = v
        if not sets:
            raise _err("nothing to update", 422)
        expect = e["row_version"] if expected_version is None else int(expected_version)
        await self._cas("ro_endpoints", ws, "endpoint_id", eid, ", ".join(sets), params, expect, "endpoint")
        await self._event(ws, e["campaign_id"], actor.user_id, "endpoint.configured", "endpoint", eid, "success", changed, corr)
        return self._ep_out(await self._ep(ws, eid))

    async def deactivate_endpoint(self, ws: str, actor: Actor, eid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        e = await self._ep(ws, eid)
        await self._campaign(ws, e["campaign_id"], actor, "manage")
        if not (reason or "").strip():
            raise _err("a reason is required", 422)
        st.check(st.ENDPOINT_TRANSITIONS, "endpoint", e["status"], "inactive")
        await self.db.execute("UPDATE ro_endpoints SET status='inactive', deactivated_at=?, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND endpoint_id=?", (self._now(), self._now(), ws, eid))
        ended = await self._end_sessions(ws, "endpoint_id", eid, "REVOKED", "endpoint deactivated", actor.user_id, corr)
        await self._event(ws, e["campaign_id"], actor.user_id, "endpoint.deactivated", "endpoint", eid, "success", {"reason": reason[:500], "sessions_ended": ended}, corr)
        return self._ep_out(await self._ep(ws, eid))

    async def list_endpoints(self, ws: str, actor: Actor, controller_id: Optional[str] = None, status: Optional[str] = None, campaign_id: Optional[str] = None,
                             q: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("controller_id", controller_id), ("status", status), ("campaign_id", campaign_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        if q:
            where += " AND (endpoint_name LIKE ? OR hostname LIKE ?)"; params += [f"%{q[:100]}%"] * 2
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM ro_endpoints WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM ro_endpoints WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._ep_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_endpoint(self, ws: str, actor: Actor, eid: str) -> Dict[str, Any]:
        e = await self._ep(ws, eid, await self.visibility(ws, actor))
        out = self._ep_out(e)
        out["validation"] = await self.validate_endpoint(ws, e)
        out["live_sessions"] = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_sessions WHERE workspace_id=? AND endpoint_id=? AND connection_status IN ('REGISTERED','CONNECTING','CONNECTED','IDLE')", (ws, eid)))["n"]
        return out

    async def endpoint_admission(self, ws: str, e: Optional[Dict[str, Any]], remote_addr: Optional[str]) -> Optional[str]:
        """None if the agent may be admitted through this endpoint, else the (internal) reason. Used by enrollment and heartbeat; the agent only ever sees a generic error."""
        from siorf.redteam_ops.base import addr_allowed
        if e is None:
            return None
        if e["status"] != "active":
            return f"endpoint is {e['status']}"
        if e["expires_at"] and e["expires_at"] <= self._now():
            return "endpoint has expired"
        if not addr_allowed(self.jl(e["allowed_networks"], []), remote_addr):
            return "source address is outside the endpoint's allowed networks"
        return None

    # ------------------------------------------------------------------ health engine
    def _prober(self) -> Any:
        if self.prober is None:
            self.prober = Prober()
        return self.prober

    async def _anchor_pems(self, ws: str) -> Optional[str]:
        """PEM bundle of the workspace's REGISTERED trust anchors, used (in addition to the system roots) to verify private-CA controller/endpoint certificates."""
        rows = await self.db.fetchall("SELECT pem FROM ro_trust_anchors WHERE workspace_id=? AND removed_at IS NULL", (ws,))
        return "\n".join(r["pem"] for r in rows) or None

    async def _timed(self, coro, name: str) -> Dict[str, Any]:
        try:
            return await asyncio.wait_for(coro, HEALTH_TIMEOUT + 2)
        except asyncio.TimeoutError:
            return {"status": "fail", "detail": f"{name} check timed out"}
        except Exception as exc:
            return {"status": "fail", "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}

    async def check_controller(self, ws: str, cid: str, actor: Optional[Actor] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """Run the real checks, persist the observation (append-only), update observed state and apply the lifecycle consequences."""
        c = await self._ctl(ws, cid)
        if c["status"] in ("REVOKED",):
            return {"skipped": True, "reason": "controller is revoked"}
        actor_id = (actor or SYSTEM).user_id
        t0, now = time.perf_counter(), self._now()
        checks: Dict[str, Dict[str, Any]] = {}

        async def database() -> Dict[str, Any]:
            t = time.perf_counter()
            await self.db.fetchone("SELECT 1 AS x")
            return {"status": "pass", "detail": f"{(time.perf_counter() - t) * 1000:.1f} ms"}

        async def api() -> Dict[str, Any]:
            if c["controller_type"] == "internal" or not c["endpoint_reference"]:
                return {"status": "pass", "detail": "platform-internal controller: served by this API process"} if c["controller_type"] == "internal" else {"status": "fail", "detail": "no endpoint_reference"}
            r = await self._prober().http_get(c["endpoint_reference"].rstrip("/") + "/health", HEALTH_TIMEOUT, await self._anchor_pems(ws))
            return {"status": "pass" if r["ok"] else "fail", "detail": f"HTTP {r['status']} in {r['ms']} ms" if r["status"] else (r["error"] or "unreachable"), "ms": r["ms"]}

        async def auth_service() -> Dict[str, Any]:
            ca = self.cg.ca
            na = ca.cert.not_valid_after_utc if hasattr(ca.cert, "not_valid_after_utc") else ca.cert.not_valid_after.replace(tzinfo=__import__("datetime").timezone.utc)
            days = (na.timestamp() - now) / 86400
            return {"status": "fail" if days <= 0 else "warn" if days < 30 else "pass", "detail": f"agent CA valid for {days:.0f} more days"}

        async def certificate() -> Dict[str, Any]:
            if not c["certificate_reference"]:
                return {"status": "not_applicable", "detail": "no certificate bound to this controller"}
            cert = await self.cert_by_ref(ws, c["certificate_reference"])
            if not cert:
                return {"status": "fail", "detail": "certificate_reference does not match a registered certificate"}
            s = self.cert_state(cert)
            return {"status": "pass" if s == "valid" else "warn" if s == "expiring" else "fail", "detail": f"certificate is {s}"}

        async def audit_chain() -> Dict[str, Any]:
            rows = await self.db.fetchall("SELECT * FROM ro_events WHERE workspace_id=? ORDER BY seq DESC LIMIT 200", (ws,))
            if not rows:
                return {"status": "pass", "detail": "no events yet"}
            rows = list(reversed(rows))
            first = rows[0]["seq"]
            ok = True
            prev = rows[0]["prev_hash"]
            for r in rows:
                calc = chain.link_hash(prev, "workspace_id", ws, r["seq"], {k: r.get(k) for k in EVENT_HASHED})
                if calc != r["entry_hash"] or r["prev_hash"] != prev:
                    ok = False
                    break
                prev = r["entry_hash"]
            return {"status": "pass" if ok else "fail", "detail": f"last {len(rows)} audit events {'verify' if ok else 'FAIL verification'} (from seq {first})"}

        async def sessions() -> Dict[str, Any]:
            n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_sessions WHERE workspace_id=? AND controller_id=? AND connection_status IN ('CONNECTED','IDLE') AND expiration_time<?", (ws, cid, now)))["n"]
            return {"status": "warn" if n else "pass", "detail": f"{n} live session(s) past expiry awaiting the worker" if n else "session registry consistent"}

        async def errors() -> Dict[str, Any]:
            n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM ro_events WHERE workspace_id=? AND campaign_id=? AND result IN ('failure','denied') AND occurred_at>?", (ws, c["campaign_id"], now - 3600)))["n"]
            return {"status": "warn" if n >= 10 else "pass", "detail": f"{n} failed/denied operation(s) in the last hour"}

        for name, fn in (("api_availability", api), ("database", database), ("authentication_service", auth_service), ("certificate_validity", certificate),
                         ("event_pipeline", audit_chain), ("session_registry", sessions), ("recent_errors", errors)):
            checks[name] = await self._timed(fn(), name)
        checks["queue"] = {"status": "not_applicable", "detail": "no job queue is attached to controllers in this deployment (nothing to measure, so nothing is reported)"}
        overall = _overall(checks)
        reachable = checks["api_availability"]["status"] == "pass"
        observed = "reachable" if reachable else "unreachable"
        dur = round((time.perf_counter() - t0) * 1000, 1)
        err = "; ".join(f"{k}: {v['detail']}" for k, v in checks.items() if v["status"] == "fail")[:500] or None
        await self.db.execute("INSERT INTO ro_controller_health (obs_id,workspace_id,controller_id,checked_at,overall,checks,error,duration_ms,observed_state) VALUES (?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, cid, now, overall, self.js(checks), err, dur, observed))
        await self.db.execute("UPDATE ro_controllers SET health_status=?, observed_state=?, last_health_check=?, last_healthy_at=CASE WHEN ?='healthy' THEN ? ELSE last_healthy_at END, updated_at=? "
                              "WHERE workspace_id=? AND controller_id=?", (overall, observed, now, overall, now, now, ws, cid))
        c = await self._ctl(ws, cid)
        # lifecycle consequences of the OBSERVATION
        try:
            if c["status"] == "INITIALIZING":
                await self._set_ctl_status(ws, c, "READY" if overall == "healthy" else "DEGRADED" if overall == "degraded" else "FAILED", actor_id, f"initial health check: {overall}", corr)
            elif c["status"] == "READY" and overall != "healthy":
                await self._set_ctl_status(ws, c, "DEGRADED" if overall == "degraded" else "FAILED", actor_id, f"health check: {overall}", corr)
            elif c["status"] == "DEGRADED":
                if overall == "healthy":
                    await self._set_ctl_status(ws, c, "READY", actor_id, "recovered", corr)
                elif overall == "unhealthy":
                    await self._set_ctl_status(ws, c, "FAILED", actor_id, "health check: unhealthy", corr)
            elif c["status"] == "STOPPING" and not reachable:
                await self._set_ctl_status(ws, c, "STOPPED", actor_id, "probe confirmed the controller is unreachable", corr, observed="unreachable")
            elif c["status"] == "FAILED" and overall == "healthy":
                pass                                                       # recovery from FAILED is an explicit administrator action (start_controller)
        except Exception:
            pass                                                           # a concurrent transition won; the observation itself is already stored
        return {"controller_id": cid, "overall": overall, "observed_state": observed, "checks": checks, "checked_at": now, "duration_ms": dur}

    async def controller_health(self, ws: str, actor: Actor, cid: str, limit: int = 50) -> Dict[str, Any]:
        c = await self._ctl(ws, cid, await self.visibility(ws, actor))
        rows = await self.db.fetchall("SELECT obs_id,checked_at,overall,checks,error,duration_ms,observed_state FROM ro_controller_health WHERE workspace_id=? AND controller_id=? ORDER BY checked_at DESC LIMIT ?",
                                      (ws, cid, max(1, min(int(limit), 500))))
        hist = [{**r, "checks": self.jl(r["checks"], {})} for r in rows]
        last_ok = next((r for r in hist if r["overall"] == "healthy"), None)
        latest = hist[0] if hist else None
        return {"controller_id": cid, "status": c["status"], "observed_state": c["observed_state"], "health_status": c["health_status"], "last_health_check": c["last_health_check"],
                "last_successful_check": last_ok["checked_at"] if last_ok else None,
                "degradation_reasons": [f"{k}: {v['detail']}" for k, v in (latest or {}).get("checks", {}).items() if v["status"] in ("fail", "warn")],
                "last_error": next((r["error"] for r in hist if r["error"]), None), "history": hist}

    async def check_endpoint(self, ws: str, eid: str, actor: Optional[Actor] = None) -> Dict[str, Any]:
        e = await self._ep(ws, eid)
        if e["status"] in ("revoked",):
            return {"skipped": True, "reason": "endpoint is revoked"}
        t0, now = time.perf_counter(), self._now()
        checks: Dict[str, Dict[str, Any]] = {}
        probs = await self.validate_endpoint(ws, e)
        bad = [p["message"] for p in probs if p["level"] == "error"]
        checks["configuration"] = {"status": "fail" if bad else "warn" if probs else "pass", "detail": "; ".join(p["message"] for p in probs) or "valid"}
        if e["status"] == "active":
            p = await self._timed(self._tls(e), "tls")
            checks["tls"] = p
        else:
            checks["tls"] = {"status": "not_applicable", "detail": f"endpoint is {e['status']}; not probed"}
        overall = "unhealthy" if any(v["status"] == "fail" for v in checks.values()) else "degraded" if any(v["status"] == "warn" for v in checks.values()) else "healthy"
        dur = round((time.perf_counter() - t0) * 1000, 1)
        err = "; ".join(f"{k}: {v['detail']}" for k, v in checks.items() if v["status"] == "fail")[:500] or None
        await self.db.execute("INSERT INTO ro_endpoint_health (obs_id,workspace_id,endpoint_id,checked_at,overall,checks,error,duration_ms) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, eid, now, overall, self.js(checks), err, dur))
        await self.db.execute("UPDATE ro_endpoints SET health_status=?, last_health_check=?, updated_at=? WHERE workspace_id=? AND endpoint_id=?", (overall, now, now, ws, eid))
        return {"endpoint_id": eid, "overall": overall, "checks": checks, "checked_at": now, "duration_ms": dur}

    async def _tls(self, e: Dict[str, Any]) -> Dict[str, Any]:
        r = await self._prober().tls_probe(e["hostname"], e["port"], HEALTH_TIMEOUT, await self._anchor_pems(e["workspace_id"]))
        if not r["ok"]:
            return {"status": "fail", "detail": r["error"] or "TLS handshake failed", "ms": r["ms"]}
        return {"status": "pass", "detail": f"{r['tls_version']} handshake in {r['ms']} ms", "ms": r["ms"], "tls_version": r["tls_version"]}

    async def endpoint_health(self, ws: str, actor: Actor, eid: str, limit: int = 50) -> Dict[str, Any]:
        e = await self._ep(ws, eid, await self.visibility(ws, actor))
        rows = await self.db.fetchall("SELECT obs_id,checked_at,overall,checks,error,duration_ms FROM ro_endpoint_health WHERE workspace_id=? AND endpoint_id=? ORDER BY checked_at DESC LIMIT ?",
                                      (ws, eid, max(1, min(int(limit), 500))))
        return {"endpoint_id": eid, "status": e["status"], "health_status": e["health_status"], "last_health_check": e["last_health_check"],
                "history": [{**r, "checks": self.jl(r["checks"], {})} for r in rows]}
