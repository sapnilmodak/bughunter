"""Shared plumbing for the Phase 4B operations services: schema bootstrap, hash-chained audit events, tenant/campaign visibility, input validation, metrics.

Phase 4B itself is ADMINISTRATION of authorized agents (registry, enrollment, identity, sessions, health, certificates, revocation) and deliberately has no command
channel. tasks.py (TaskOpsMixin) is a later, additive task-dispatch channel layered on top of this plumbing — see its module docstring and agents.py's heartbeat()
for how dispatch is scope-checked, permission-gated and only ever reached after the agent's own request signature has verified."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import uuid
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err, _j, _l
from siorf.redteam_ops import schema as sch

try:                                                     # optional: no dummy values when the library is missing
    from prometheus_client import Counter, Gauge, Histogram
    _PROM = True
except Exception:                                        # pragma: no cover
    _PROM = False

EVENT_HASHED: List[str] = ["event_id", "campaign_id", "event_type", "actor", "resource_kind", "resource_id", "result", "occurred_at", "correlation_id", "payload"]
_SECRET_KEY = re.compile(r"(secret|token|password|passwd|private|signature|csr|key_pem|api_?key)", re.I)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,98}[A-Za-z0-9]$|^[A-Za-z0-9]$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
ENVIRONMENTS = ("production", "staging", "development", "lab")
CONTROLLER_TYPES = ("internal", "remote")


class Metrics:
    """Prometheus metrics fed from real events/DB reads. Gauges are refreshed by the worker from the database, counters/histograms on the actual event."""

    def __init__(self) -> None:
        self.ok = _PROM
        if not _PROM:
            return
        self.enroll = Counter("anaveshak_ops_enrollments_total", "Agent enrollments by outcome", ["outcome"])
        self.auth_fail = Counter("anaveshak_ops_auth_failures_total", "Rejected agent authentications by reason", ["reason"])
        self.revocations = Counter("anaveshak_ops_revocations_total", "Revocations by kind and resulting state", ["kind", "state"])
        self.revoke_latency = Histogram("anaveshak_ops_revocation_enforcement_seconds", "Seconds from revocation request to enforcement", buckets=(0.01, 0.05, 0.25, 1, 5, 30, 120, 600))
        self.controllers = Gauge("anaveshak_ops_controllers", "Controllers by lifecycle status", ["status"])
        self.endpoints = Gauge("anaveshak_ops_endpoints", "Endpoints by health", ["health"])
        self.sessions = Gauge("anaveshak_ops_sessions", "Sessions by state", ["state"])
        self.cert_expiring = Gauge("anaveshak_ops_certificates_expiring", "Active certificates expiring within 14 days")

    def inc(self, name: str, *labels: str) -> None:
        if self.ok:
            getattr(self, name).labels(*labels).inc()

    def observe(self, name: str, value: float) -> None:
        if self.ok:
            getattr(self, name).observe(value)

    def set(self, name: str, value: float, *labels: str) -> None:
        if self.ok:
            g = getattr(self, name)
            (g.labels(*labels) if labels else g).set(value)


METRICS = Metrics()


def clean(o: Any, depth: int = 0) -> Any:
    """Never let secrets reach events/logs: redact by key name, truncate long strings, bound nesting."""
    if depth > 4:
        return "[truncated]"
    if isinstance(o, dict):
        return {str(k)[:64]: ("[redacted]" if _SECRET_KEY.search(str(k)) else clean(v, depth + 1)) for k, v in list(o.items())[:50]}
    if isinstance(o, (list, tuple)):
        return [clean(v, depth + 1) for v in list(o)[:50]]
    if isinstance(o, str):
        return o if len(o) <= 500 else o[:500] + "...[truncated]"
    return o


def valid_name(name: str, what: str = "name") -> str:
    n = (name or "").strip()
    if not NAME_RE.match(n):
        raise _err(f"{what} must be 1-100 characters: letters, digits, space, '.', '_' or '-'", 422)
    return n


def parse_networks(nets: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for n in nets or []:
        try:
            out.append(str(ipaddress.ip_network(str(n).strip(), strict=False)))
        except ValueError:
            raise _err(f"invalid network '{str(n)[:64]}' (CIDR expected)", 422)
    if len(out) > 100:
        raise _err("at most 100 allowed networks", 422)
    return out


def addr_allowed(networks: List[str], remote_addr: Optional[str]) -> bool:
    """Empty list = no restriction. With a list, an unknown or unparsable address is refused (fail closed)."""
    if not networks:
        return True
    try:
        ip = ipaddress.ip_address((remote_addr or "").strip())
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(n, strict=False) for n in networks)


def check_host(host: str) -> str:
    """Endpoint hostnames: syntactically valid; never userinfo/paths; link-local and cloud-metadata addresses are always refused, loopback only when explicitly allowed (tests/dev)."""
    h = (host or "").strip().lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    if ip is None:
        if not HOST_RE.match(h):
            raise _err("invalid hostname", 422)
        return h
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise _err("this address range is not allowed for endpoints", 422)
    if ip.is_loopback and os.getenv("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "false").lower() not in ("1", "true", "yes"):
        raise _err("loopback endpoints are not allowed (set REDTEAM_ALLOW_LOOPBACK_ENDPOINTS=true for development)", 422)
    return str(ip)


class OpsBase:
    """Composition over CampaignService (`self.cg`): it supplies the database handle, clock, CA, campaign governance and the Phase 4A agent identity primitives."""

    def __init__(self, cg: Any, prober: Any = None):
        self.cg, self.db = cg, cg.db
        self.prober = prober
        self._ready = False
        self._throttle: Dict[str, float] = {}

    def _now(self) -> float:
        return self.cg._now()

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await self.cg.ensure_schema()
        for stmt in sch.DDL:
            await self.db.execute(stmt)
        postgres = type(self.db).__name__ == "PostgreSQLDatabase"
        for stmt in sch.trigger_ddl(postgres):
            await self.db.execute(stmt)
        self._ready = True

    # ------------------------------------------------------------------ audit
    async def _event(self, ws: str, cid: Optional[str], actor: str, etype: str, kind: Optional[str], rid: Optional[str], result: str = "success",
                     payload: Optional[Dict[str, Any]] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """One hash-chained, append-only event per workspace (plus the platform audit log). Every state change and every refusal goes through here."""
        row = {"event_id": str(uuid.uuid4()), "campaign_id": cid, "event_type": etype, "actor": actor, "resource_kind": kind, "resource_id": rid, "result": result,
               "occurred_at": self._now(), "correlation_id": corr or str(uuid.uuid4()), "payload": _j(clean(payload or {})), "workspace_id": ws}
        try:
            full = await chain.append(self.db, "ro_events", "workspace_id", ws, row, EVENT_HASHED)
        except chain.ChainConflict as exc:
            raise _err(str(exc), 409)
        try:
            await self.cg._audit_log(actor, f"redteam.{etype}", {"workspace_id": ws, "campaign_id": cid, "resource_kind": kind, "resource_id": rid, "result": result, "correlation_id": row["correlation_id"]})
        except Exception:
            pass                                                         # the chained event above is the authoritative record
        return full

    def _throttled(self, key: str, seconds: float = 60.0) -> bool:
        """True if this key already fired within `seconds` (used so unauthenticated failures cannot flood the audit trail)."""
        now = time.monotonic()
        if len(self._throttle) > 5000:
            self._throttle = {k: v for k, v in self._throttle.items() if now - v < seconds}
        if now - self._throttle.get(key, -1e9) < seconds:
            return True
        self._throttle[key] = now
        return False

    # ------------------------------------------------------------------ tenant / campaign visibility
    async def visibility(self, ws: str, actor: Actor) -> Optional[Set[str]]:
        """None = every campaign in the workspace (platform admins and audit-capable roles, read only). Otherwise only campaigns the actor is an active member of.
        Mutations additionally need campaign roles (see CampaignService._authorize)."""
        if actor.admin or "audits:read" in actor.perms:
            return None
        rows = await self.db.fetchall("SELECT campaign_id FROM cg_members WHERE workspace_id=? AND user_id=? AND removed_at IS NULL", (ws, actor.user_id))
        return {r["campaign_id"] for r in rows}

    @staticmethod
    def vis_sql(vis: Optional[Set[str]], col: str = "campaign_id") -> Tuple[str, tuple]:
        if vis is None:
            return "", ()
        if not vis:
            return " AND 1=0", ()
        return f" AND {col} IN ({','.join('?' for _ in vis)})", tuple(sorted(vis))

    @staticmethod
    def need_visible(vis: Optional[Set[str]], campaign_id: Optional[str], what: str) -> None:
        if vis is not None and campaign_id not in vis:
            raise _err(f"{what} not found", 404)               # 404, not 403: do not confirm that something exists in another campaign

    async def _campaign(self, ws: str, cid: str, actor: Actor, action: str = "write", *, operational: bool = False) -> Dict[str, Any]:
        """Load the campaign (tenant-scoped, lazily expiring) and apply campaign RBAC. `operational=True` additionally requires status 'active' (fail closed)."""
        if operational:
            return await self.cg.require_operational(ws, cid, actor, action)
        c = await self.cg._load(ws, cid)
        await self.cg._authorize(ws, cid, actor, action)
        return c

    # ------------------------------------------------------------------ small helpers
    @staticmethod
    def page(limit: int, offset: int) -> Tuple[int, int]:
        return max(1, min(int(limit or 50), 500)), max(0, int(offset or 0))

    @staticmethod
    def jl(s: Optional[str], d: Any = None) -> Any:
        return _l(s, d)

    @staticmethod
    def js(o: Any) -> str:
        return _j(o)

    async def _asset_in_scope(self, ws: str, cid: str, asset_id: str) -> Dict[str, Any]:
        """The agent's asset must be a registered Intelligence Core asset of THIS workspace and inside the campaign's approved scope (exclusions win, default deny)."""
        from siorf.campaigns.governance import evaluate_scope
        a = await self.db.fetchone("SELECT asset_id, asset_type, canonical_key, display_name FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not a:
            raise _err("asset is not registered in this workspace", 404)
        items = await self.db.fetchall("SELECT scope_id,kind,target_type,value FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))
        verdicts = [evaluate_scope(items, t) for t in dict.fromkeys([asset_id, str(a["canonical_key"]), str(a["display_name"])]) if t]
        excluded = next((v for v in verdicts if not v["in_scope"] and v["reason"].startswith("excluded")), None)
        included = next((v for v in verdicts if v["in_scope"]), None)
        if excluded or not included:
            raise _err(f"asset is outside the campaign scope: {(excluded or verdicts[0])['reason']}", 403)
        return {"asset_id": asset_id, "asset_type": a["asset_type"], "name": a["display_name"], "decision": included}

    async def _cas(self, table: str, ws: str, idcol: str, rid: str, sets: str, params: list, expect: int, what: str) -> None:
        """Optimistic-locking update: applies only if row_version still equals `expect`; the stamp we wrote proves that OUR update (and not a concurrent one) is the one stored."""
        stamp = self._now()
        await self.db.execute(f"UPDATE {table} SET {sets}, updated_at=?, row_version=row_version+1 WHERE workspace_id=? AND {idcol}=? AND row_version=?", (*params, stamp, ws, rid, expect))
        r = await self.db.fetchone(f"SELECT row_version, updated_at FROM {table} WHERE workspace_id=? AND {idcol}=?", (ws, rid))
        if not r or r["row_version"] != expect + 1 or r["updated_at"] != stamp:
            raise _err(f"{what} was modified concurrently; reload and retry", 409)