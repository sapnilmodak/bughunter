"""Campaign governance: lifecycle, scope, rules of engagement, operator RBAC, approvals, expiry, emergency suspension. Enforced server-side in the service layer (the
router only authenticates and checks platform permissions + workspace membership).

Design: every governance change appends an event to the campaign's hash-chained, append-only event log FIRST (with a compare-and-swap on the chain head, so two concurrent
decisions cannot both commit) and then updates the projection tables (cg_campaigns/cg_scope/...). A crash between the two leaves the log ahead of the projection; replay
(siorf.campaigns.replay) reports that as drift. Nothing here executes tests, agents or network actions - it is record-keeping and authorization only."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import posixpath
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import unquote, urlparse, urlsplit

from siorf.campaigns import chain, schema as sch
from siorf.campaigns.chain import canonical
from siorf.intelligence.errors import IntelligenceError

STATUSES = ("draft", "pending_approval", "approved", "active", "suspended", "completed", "expired", "cancelled")
TERMINAL = ("completed", "expired", "cancelled")
OP_ROLES = ("lead", "operator", "approver", "observer")
SCOPE_KINDS = ("include", "exclude")
TARGET_TYPES = ("domain", "url", "ip", "cidr", "asset")
APPROVAL_KINDS = ("activation", "scope_change", "roe_change", "extension", "resume")
ROE_KEYS = {"allowed_actions", "forbidden_actions", "testing_windows", "max_rate_per_min", "notification_contacts", "required_approvals", "data_handling", "notes"}
MAX_TEXT = 2000
# What a rules-of-engagement document may allow: one action per kind of run that passes through the execution gate. A document written under this vocabulary carries
# ACTION_VOCABULARY_KEY (stamped by the server) and its allowed_actions are enforced; versions stored before it exist without the key and keep their old behaviour.
ACTIONS = ("web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics")
ACTION_VOCABULARY_KEY, ACTION_VOCABULARY = "action_vocabulary", 1
ENGINE_ACTIONS = {"scan": "web_scan", "schedule:web_scan": "web_scan", "recon": "recon", "network_discovery": "network_discovery", "schedule:network_discovery": "network_discovery",
                  "scanner_module": "scanner_module", "schedule:scanner_module": "scanner_module", "purple_team": "purple_team", "validation": "validation", "purple_validation": "validation",
                  "fleet-diagnostic": "agent_diagnostics"}
ROLE_ACTIONS = {"manage": {"lead"}, "write": {"lead", "operator"}, "approve": {"approver"}, "suspend": {"lead", "approver"}}


@dataclass
class Actor:
    user_id: str
    admin: bool = False
    perms: FrozenSet[str] = field(default_factory=frozenset)
    username: Optional[str] = None

    @classmethod
    def from_user(cls, user: Dict[str, Any]) -> "Actor":
        perms = frozenset(getattr(p, "value", p) for p in user.get("permissions", []))
        admin = str(user.get("role", "")).lower() == "admin" or "system:admin" in perms
        return cls(str(user.get("user_id") or user.get("username") or "unknown"), admin, perms, user.get("username"))


SYSTEM = Actor("system:scheduler", True)


def _err(msg: str, code: int = 409) -> IntelligenceError:
    return IntelligenceError(msg, code)


def _j(o: Any) -> str:
    return json.dumps(o, sort_keys=True, default=str)


def _l(s: Optional[str], d: Any = None) -> Any:
    return json.loads(s) if s else d


def _max_duration_s() -> float:
    return float(os.getenv("CAMPAIGN_MAX_DAYS", "365")) * 86400


def normalize_scope(target_type: str, value: str) -> str:
    v = (value or "").strip()
    if not v or len(v) > 512:
        raise _err("scope value must be 1-512 characters", 422)
    if target_type == "domain":
        v = v.lower().rstrip(".")
        if not re.fullmatch(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", v):
            raise _err("invalid domain", 422)
    elif target_type == "ip":
        try:
            v = str(ipaddress.ip_address(v))
        except ValueError:
            raise _err("invalid IP address", 422)
    elif target_type == "cidr":
        try:
            v = str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            raise _err("invalid CIDR", 422)
    elif target_type == "url":
        p = urlparse(v)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise _err("url scope must be http(s)://host[/path]", 422)
        v = f"{p.scheme}://{p.netloc.lower()}{p.path.rstrip('/')}"
    return v


def _host_of(target: str) -> str:
    t = target.strip()
    if "://" in t:
        try:
            t = urlsplit(t).hostname or ""
        except ValueError:
            return ""
    return t.lower().rstrip(".")


def _url_parts(url: str) -> Optional[Tuple[Tuple[str, str, Optional[int]], Tuple[str, str]]]:
    """((scheme, host, non-default port), (path as written, path as a server may decode it)), both paths with dot segments and repeated slashes resolved. Query, fragment and
    user info never take part in matching. None if `url` is not an absolute URL."""
    try:
        p = urlsplit(url.strip())
        host, port = (p.hostname or "").rstrip("."), p.port
    except ValueError:
        return None
    if not p.scheme or not host:
        return None
    scheme = p.scheme.lower()
    if port == {"http": 80, "https": 443}.get(scheme):
        port = None

    def clean(path: str) -> str:
        return posixpath.normpath("/" + path.lstrip("/")).rstrip("/")

    return (scheme, host, port), (clean(p.path), clean(re.sub(r";[^/]*", "", unquote(p.path).replace("\\", "/"))))


def _url_matches(rule: str, target: str, exclude: bool) -> bool:
    """True if `target` is the rule's URL or below it. Ambiguity fails closed: an include needs BOTH readings of the target path under the rule (case-sensitive); an exclude
    applies if EITHER reading is under it, ignoring case."""
    r, t = _url_parts(rule), _url_parts(target)
    if not r or not t or r[0] != t[0]:
        return False
    fold = str.lower if exclude else str
    bases = {fold(x) for x in r[1]}
    hits = [any(fold(x) == b or fold(x).startswith(b + "/") for b in bases) for x in t[1]]
    return any(hits) if exclude else all(hits)


def _matches(item: Dict[str, Any], target: str) -> bool:
    tt, val = item["target_type"], item["value"]
    if tt == "url":
        return _url_matches(val, target, item.get("kind") == "exclude")
    host = _host_of(target)
    if tt == "asset":
        return target.strip() == val
    if tt == "domain":
        if val.startswith("*."):
            return host.endswith(val[1:])
        return host == val or host.endswith("." + val)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip == ipaddress.ip_address(val) if tt == "ip" else ip in ipaddress.ip_network(val)


def evaluate_scope(items: List[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """Pure: exclusions always win; a target matching no include rule is out of scope (default deny). A CIDR target is in scope only if the WHOLE range is inside one
    include rule, and out of scope if it overlaps any exclude rule."""
    try:
        tnet = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        tnet = None
    if tnet is not None and tnet.num_addresses > 1:
        def nets(it):
            try:
                return ipaddress.ip_network(it["value"], strict=False) if it["target_type"] in ("ip", "cidr") else None
            except ValueError:
                return None
        for it in items:
            n = nets(it)
            if it["kind"] == "exclude" and n is not None and n.version == tnet.version and n.overlaps(tnet):
                return {"in_scope": False, "reason": f"range overlaps exclusion {it['value']}", "rule": it["scope_id"]}
        for it in items:
            n = nets(it)
            if it["kind"] == "include" and n is not None and n.version == tnet.version and tnet.subnet_of(n):
                return {"in_scope": True, "reason": f"range inside include {it['value']}", "rule": it["scope_id"]}
        return {"in_scope": False, "reason": "range is not fully inside any include rule (default deny)", "rule": None}
    for it in items:
        if it["kind"] == "exclude" and _matches(it, target):
            return {"in_scope": False, "reason": f"excluded by {it['target_type']}:{it['value']}", "rule": it["scope_id"]}
    for it in items:
        if it["kind"] == "include" and _matches(it, target):
            return {"in_scope": True, "reason": f"included by {it['target_type']}:{it['value']}", "rule": it["scope_id"]}
    return {"in_scope": False, "reason": "no include rule matches (default deny)", "rule": None}


def in_testing_window(windows: List[Dict[str, Any]], ts: float) -> bool:
    """Windows are UTC. {"start":"HH:MM","end":"HH:MM","days":[0..6]} (0=Monday; omitted = every day). start>end means the window crosses midnight."""
    import datetime as _dt
    t = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc)
    cur = t.hour * 60 + t.minute
    for w in windows:
        sh, sm = (int(x) for x in w["start"].split(":"))
        eh, em = (int(x) for x in w["end"].split(":"))
        s, e = sh * 60 + sm, eh * 60 + em
        days = w.get("days")
        if s <= e:
            ok = s <= cur < e and (days is None or t.weekday() in days)
        else:                                            # crosses midnight: the part after midnight belongs to the previous day's window
            ok = (cur >= s and (days is None or t.weekday() in days)) or (cur < e and (days is None or ((t.weekday() - 1) % 7) in days))
        if ok:
            return True
    return False


def validate_roe(rules: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(rules, dict) or not rules:
        raise _err("rules of engagement must be a non-empty object", 422)
    bad = set(rules) - ROE_KEYS - {ACTION_VOCABULARY_KEY}
    if bad:
        raise _err(f"unknown rules-of-engagement keys: {sorted(bad)}", 422)
    for k in ("allowed_actions", "forbidden_actions", "notification_contacts"):
        v = rules.get(k, [])
        if not isinstance(v, list) or len(v) > 100 or any(not isinstance(x, str) or not x or len(x) > 200 for x in v):
            raise _err(f"{k} must be a list of short strings", 422)
    if not rules.get("allowed_actions"):
        raise _err("rules of engagement must list at least one allowed action", 422)
    unknown = sorted(set(rules["allowed_actions"]) - set(ACTIONS))
    if unknown:
        raise _err(f"unknown allowed_actions {unknown}; choose from {list(ACTIONS)}", 422)
    both = set(rules.get("allowed_actions", [])) & set(rules.get("forbidden_actions", []))
    if both:
        raise _err(f"actions both allowed and forbidden: {sorted(both)}", 422)
    ra = rules.get("required_approvals", 1)
    if not isinstance(ra, int) or isinstance(ra, bool) or not 1 <= ra <= 5:
        raise _err("required_approvals must be an integer 1-5", 422)
    mr = rules.get("max_rate_per_min")
    if mr is not None and (not isinstance(mr, int) or isinstance(mr, bool) or not 1 <= mr <= 100000):
        raise _err("max_rate_per_min must be an integer 1-100000", 422)
    for w in rules.get("testing_windows", []) or []:
        if not (isinstance(w, dict) and re.fullmatch(r"\d\d:\d\d", str(w.get("start", ""))) and re.fullmatch(r"\d\d:\d\d", str(w.get("end", "")))):
            raise _err("testing_windows entries need start/end as HH:MM", 422)
        hh = [int(x) for x in (w["start"] + ":" + w["end"]).split(":")]
        if not (0 <= hh[0] <= 23 and 0 <= hh[2] <= 23 and 0 <= hh[1] <= 59 and 0 <= hh[3] <= 59) or w["start"] == w["end"]:
            raise _err("testing_windows times must be valid UTC HH:MM and start must differ from end", 422)
        if "days" in w and not (isinstance(w["days"], list) and w["days"] and all(isinstance(d, int) and not isinstance(d, bool) and 0 <= d <= 6 for d in w["days"])):
            raise _err("testing_windows days must be a non-empty list of 0 (Monday) to 6 (Sunday)", 422)
    for k in ("data_handling", "notes"):
        if k in rules and (not isinstance(rules[k], str) or len(rules[k]) > MAX_TEXT):
            raise _err(f"{k} must be a string up to {MAX_TEXT} characters", 422)
    return {**rules, ACTION_VOCABULARY_KEY: ACTION_VOCABULARY}


class GovernanceMixin:
    # ------------------------------------------------------------------ internals
    def _now(self) -> float:
        return getattr(self, "clock", time.time)()

    async def _attribution(self, actor: Actor) -> Dict[str, Any]:
        """Operator attribution recorded with every event: platform user id/username plus identity-provider linkage when the account came from OIDC."""
        out: Dict[str, Any] = {"user_id": actor.user_id, "username": actor.username}
        try:
            u = await self.db.fetchone("SELECT username, role, metadata FROM users WHERE user_id=?", (actor.user_id,))
            if u:
                md = _l(u.get("metadata"), {}) or {}
                out.update({"username": u["username"], "platform_role": u["role"], "auth_provider": md.get("auth_provider", "local"), "idp_sub": md.get("oidc_sub")})
        except Exception:
            pass
        return out

    async def _emit(self, ws: str, cid: str, actor: Actor, etype: str, payload: Dict[str, Any], corr: Optional[str] = None, expect: Optional[int] = None) -> Dict[str, Any]:
        payload = {**payload, "_actor": await self._attribution(actor)}
        row = {"workspace_id": ws, "event_id": str(uuid.uuid4()), "event_type": etype, "actor": actor.user_id, "occurred_at": self._now(), "payload": _j(payload),
               "correlation_id": corr or str(uuid.uuid4())}
        try:
            return await chain.append(self.db, "cg_events", "campaign_id", cid, row, chain.EVENT_HASHED, expect_seq=expect)
        except chain.ChainConflict as exc:
            raise _err(str(exc), 409)

    async def _head(self, cid: str) -> int:
        r = await self.db.fetchone("SELECT MAX(seq) AS m FROM cg_events WHERE campaign_id=?", (cid,))
        return int((r or {}).get("m") or 0)

    async def _load(self, ws: str, cid: str, refresh: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.db.fetchone("SELECT * FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid))
        if not c:
            raise _err("campaign not found", 404)
        if refresh and c["status"] in ("active", "approved", "suspended", "pending_approval") and c["expires_at"] and c["expires_at"] <= self._now():
            await self._expire(ws, c)
            c = await self.db.fetchone("SELECT * FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid))
        return c

    async def _expire(self, ws: str, c: Dict[str, Any]) -> None:
        """Lazy expiry enforcement: any read/write on an expired campaign first records the expiry (so an expired campaign can never be treated as active)."""
        head = await self._head(c["campaign_id"])
        try:
            await self._emit(ws, c["campaign_id"], SYSTEM, "status.changed", {"from": c["status"], "to": "expired", "reason": "expires_at reached"}, expect=head)
        except IntelligenceError:
            return                                     # someone else recorded a change; next read re-evaluates
        await self.db.execute("UPDATE cg_campaigns SET status='expired', updated_at=?, version=version+1 WHERE workspace_id=? AND campaign_id=?", (self._now(), ws, c["campaign_id"]))
        await self._invalidate_pending(ws, c["campaign_id"], SYSTEM, APPROVAL_KINDS, "campaign expired", None)

    async def sweep_expired(self, ws: str) -> int:
        n = 0
        for c in await self.db.fetchall("SELECT campaign_id FROM cg_campaigns WHERE workspace_id=? AND status IN ('active','approved','suspended','pending_approval') AND expires_at<=?", (ws, self._now())):
            await self._load(ws, c["campaign_id"])
            n += 1
        return n

    async def _op_role(self, ws: str, cid: str, actor: Actor) -> Optional[str]:
        m = await self.db.fetchone("SELECT op_role FROM cg_members WHERE campaign_id=? AND user_id=? AND removed_at IS NULL", (cid, actor.user_id))
        return m["op_role"] if m else None

    async def _authorize(self, ws: str, cid: str, actor: Actor, action: str) -> Optional[str]:
        """Campaign-level RBAC on top of the platform permission already checked by the router. Platform admins pass 'manage/write/suspend' but NOT as a substitute for
        a missing approver role on their own requests (segregation of duties is enforced in vote())."""
        role = await self._op_role(ws, cid, actor)
        if actor.admin:
            return role or "admin"
        if role in ROLE_ACTIONS.get(action, set()):
            return role
        raise _err(f"campaign role '{role or 'none'}' may not {action} on this campaign", 403)

    async def require_member(self, ws: str, cid: str, actor: Actor) -> None:
        """Read access to one campaign's record (detail, replay, audit trail): its members (any role), platform admins and holders of audits:read - the same rule as
        campaign evidence."""
        await self._load(ws, cid, refresh=False)                       # 404 first: a campaign of another workspace does not exist here
        if actor.admin or "audits:read" in actor.perms or await self._op_role(ws, cid, actor):
            return
        raise _err("you are not a member of this campaign", 403)

    def _need_state(self, c: Dict[str, Any], *allowed: str) -> None:
        if c["status"] not in allowed:
            raise _err(f"campaign is '{c['status']}'; this action requires status {list(allowed)}", 409)

    # ------------------------------------------------------------------ create/read
    async def create_campaign(self, ws: str, actor: Actor, name: str, objectives: List[str], description: Optional[str], starts_at: Optional[float], expires_at: float,
                              corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > 200:
            raise _err("name must be 1-200 characters", 422)
        objs = [o.strip() for o in objectives or [] if isinstance(o, str) and o.strip()]
        if not objs or len(objs) > 50 or any(len(o) > 500 for o in objs):
            raise _err("1-50 objectives of up to 500 characters are required", 422)
        now = self._now()
        if expires_at <= now:
            raise _err("expires_at must be in the future (every campaign must expire)", 422)
        if starts_at is not None and starts_at >= expires_at:
            raise _err("starts_at must be before expires_at", 422)
        if expires_at - now > _max_duration_s():
            raise _err("campaign duration exceeds CAMPAIGN_MAX_DAYS", 422)
        cid = str(uuid.uuid4())
        corr = corr or str(uuid.uuid4())
        await self._emit(ws, cid, actor, "campaign.created", {"name": name, "description": description, "objectives": objs, "starts_at": starts_at, "expires_at": expires_at}, corr, expect=0)
        await self.db.execute("INSERT INTO cg_campaigns (campaign_id,workspace_id,name,description,objectives,status,starts_at,expires_at,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              (cid, ws, name, description, _j(objs), "draft", starts_at, expires_at, actor.user_id, now, now))
        await self._emit(ws, cid, actor, "member.added", {"user_id": actor.user_id, "op_role": "lead"}, corr)
        await self.db.execute("INSERT INTO cg_members (workspace_id,campaign_id,user_id,op_role,added_by,added_at) VALUES (?,?,?,?,?,?)", (ws, cid, actor.user_id, "lead", actor.user_id, now))
        await self._audit_log(actor.user_id, "campaign.created", {"workspace_id": ws, "campaign_id": cid, "correlation_id": corr})
        return await self.get_campaign(ws, cid)

    async def get_campaign(self, ws: str, cid: str) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        scope = await self.db.fetchall("SELECT scope_id,kind,target_type,value,added_by,added_at FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL ORDER BY added_at, scope_id", (ws, cid))
        roes = await self.db.fetchall("SELECT roe_id,version,digest,status,proposed_by,created_at,rules FROM cg_roe WHERE workspace_id=? AND campaign_id=? ORDER BY version", (ws, cid))
        members = await self.db.fetchall("SELECT user_id,op_role,added_by,added_at FROM cg_members WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL ORDER BY added_at", (ws, cid))
        approvals = await self.list_approvals(ws, cid)
        return {**{k: c[k] for k in ("campaign_id", "workspace_id", "name", "description", "status", "starts_at", "expires_at", "created_by", "created_at", "updated_at", "suspended_by",
                                      "suspended_reason", "suspended_at", "version")}, "objectives": _l(c["objectives"], []), "scope": scope,
                "roe": [{**r, "rules": _l(r["rules"], {})} for r in roes], "members": members, "approvals": approvals}

    async def list_campaigns(self, ws: str, status: Optional[str] = None) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        await self.sweep_expired(ws)
        q, p = "SELECT campaign_id,name,status,starts_at,expires_at,created_by,created_at,updated_at FROM cg_campaigns WHERE workspace_id=?", [ws]
        if status:
            if status not in STATUSES:
                raise _err(f"status must be one of {list(STATUSES)}", 422)
            q, p = q + " AND status=?", p + [status]
        return await self.db.fetchall(q + " ORDER BY created_at DESC LIMIT 500", tuple(p))

    # ------------------------------------------------------------------ members / scope / ROE
    async def add_member(self, ws: str, actor: Actor, cid: str, user_id: str, op_role: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft", "pending_approval", "approved", "active", "suspended")
        if op_role not in OP_ROLES:
            raise _err(f"op_role must be one of {list(OP_ROLES)}", 422)
        u = await self.db.fetchone("SELECT user_id FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, user_id))
        if not u:
            adm = await self.db.fetchone("SELECT role FROM users WHERE user_id=?", (user_id,))
            if not (adm and str(adm["role"]).lower() == "admin"):
                raise _err("user is not a member of this workspace", 422)
        if op_role != "lead":
            await self._keep_a_lead(cid, user_id, "demote")
        head = await self._head(cid)
        await self._emit(ws, cid, actor, "member.added", {"user_id": user_id, "op_role": op_role}, corr, expect=head)
        existing = await self.db.fetchone("SELECT 1 AS x FROM cg_members WHERE campaign_id=? AND user_id=?", (cid, user_id))
        if existing:
            await self.db.execute("UPDATE cg_members SET op_role=?, removed_at=NULL, added_by=?, added_at=? WHERE campaign_id=? AND user_id=?", (op_role, actor.user_id, self._now(), cid, user_id))
        else:
            await self.db.execute("INSERT INTO cg_members (workspace_id,campaign_id,user_id,op_role,added_by,added_at) VALUES (?,?,?,?,?,?)", (ws, cid, user_id, op_role, actor.user_id, self._now()))
        return {"user_id": user_id, "op_role": op_role}

    async def remove_member(self, ws: str, actor: Actor, cid: str, user_id: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft", "pending_approval", "approved", "active", "suspended")
        m = await self.db.fetchone("SELECT op_role FROM cg_members WHERE campaign_id=? AND user_id=? AND removed_at IS NULL", (cid, user_id))
        if not m:
            raise _err("member not found", 404)
        await self._keep_a_lead(cid, user_id, "remove")
        head = await self._head(cid)
        await self._emit(ws, cid, actor, "member.removed", {"user_id": user_id}, corr, expect=head)
        await self.db.execute("UPDATE cg_members SET removed_at=? WHERE campaign_id=? AND user_id=?", (self._now(), cid, user_id))
        return {"removed": user_id}

    async def _keep_a_lead(self, cid: str, user_id: str, verb: str) -> None:
        """A campaign must always keep at least one lead, whether the change is a removal or a role change."""
        leads = [r["user_id"] for r in await self.db.fetchall("SELECT user_id FROM cg_members WHERE campaign_id=? AND op_role='lead' AND removed_at IS NULL", (cid,))]
        if leads == [user_id]:
            raise _err(f"cannot {verb} the last campaign lead", 409)

    async def _invalidate_pending(self, ws: str, cid: str, actor: Actor, kinds: Tuple[str, ...], why: str, corr: Optional[str]) -> None:
        for a in await self.db.fetchall("SELECT approval_id,kind FROM cg_approvals WHERE workspace_id=? AND campaign_id=? AND status='pending'", (ws, cid)):
            if a["kind"] in kinds:
                await self._emit(ws, cid, actor, "approval.decided", {"approval_id": a["approval_id"], "status": "cancelled", "reason": why}, corr)
                await self.db.execute("UPDATE cg_approvals SET status='cancelled', decided_at=? WHERE approval_id=?", (self._now(), a["approval_id"]))

    async def _demote_if_approved(self, ws: str, cid: str, c: Dict[str, Any], actor: Actor, why: str, corr: Optional[str]) -> None:
        """Editing scope/ROE of a campaign that was approved (or awaiting approval) invalidates that approval: it goes back to draft."""
        if c["status"] in ("approved", "pending_approval"):
            await self._invalidate_pending(ws, cid, actor, ("activation",), why, corr)
            await self._emit(ws, cid, actor, "status.changed", {"from": c["status"], "to": "draft", "reason": why}, corr)
            await self.db.execute("UPDATE cg_campaigns SET status='draft', updated_at=?, version=version+1 WHERE campaign_id=?", (self._now(), cid))
            await self._revert_approved_roe(ws, cid, actor, why, corr)

    async def _revert_approved_roe(self, ws: str, cid: str, actor: Actor, why: str, corr: Optional[str]) -> None:
        appr = await self.db.fetchone("SELECT roe_id FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (cid,))
        if appr:
            await self._emit(ws, cid, actor, "roe.reverted", {"roe_id": appr["roe_id"], "reason": why}, corr)
            await self.db.execute("UPDATE cg_roe SET status='pending' WHERE campaign_id=? AND roe_id=?", (cid, appr["roe_id"]))

    async def change_scope(self, ws: str, actor: Actor, cid: str, add: List[Dict[str, str]], remove: List[str], justification: Optional[str], corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft", "pending_approval", "approved", "active", "suspended")
        if not add and not remove:
            raise _err("nothing to change", 422)
        if len(add) + len(remove) > 200:
            raise _err("at most 200 scope changes per request", 422)
        norm = []
        for a in add:
            if a.get("kind") not in SCOPE_KINDS or a.get("target_type") not in TARGET_TYPES:
                raise _err(f"kind must be {list(SCOPE_KINDS)} and target_type {list(TARGET_TYPES)}", 422)
            norm.append({"kind": a["kind"], "target_type": a["target_type"], "value": normalize_scope(a["target_type"], a.get("value", ""))})
        cur = {r["scope_id"] for r in await self.db.fetchall("SELECT scope_id FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))}
        for sid in remove:
            if sid not in cur:
                raise _err(f"scope item {sid} not found", 404)
        corr = corr or str(uuid.uuid4())
        if c["status"] in ("active", "suspended"):          # live scope changes need a second person
            return await self._request(ws, actor, cid, c, "scope_change", {"add": norm, "remove": remove, "justification": justification}, corr)
        await self._demote_if_approved(ws, cid, c, actor, "scope changed after approval was requested", corr)
        await self._apply_scope(ws, cid, actor, norm, remove, corr, expect=await self._head(cid))
        return await self.get_campaign(ws, cid)

    async def _apply_scope(self, ws: str, cid: str, actor: Actor, add: List[Dict[str, str]], remove: List[str], corr: Optional[str], expect: Optional[int] = None) -> None:
        for sid in remove:
            await self._emit(ws, cid, actor, "scope.removed", {"scope_id": sid}, corr, expect=expect)
            expect = None
            await self.db.execute("UPDATE cg_scope SET removed_at=?, removed_by=? WHERE workspace_id=? AND scope_id=?", (self._now(), actor.user_id, ws, sid))
        for a in add:
            sid = str(uuid.uuid4())
            await self._emit(ws, cid, actor, "scope.added", {"scope_id": sid, **a}, corr, expect=expect)
            expect = None
            await self.db.execute("INSERT INTO cg_scope (scope_id,workspace_id,campaign_id,kind,target_type,value,added_by,added_at) VALUES (?,?,?,?,?,?,?,?)",
                                  (sid, ws, cid, a["kind"], a["target_type"], a["value"], actor.user_id, self._now()))

    async def propose_roe(self, ws: str, actor: Actor, cid: str, rules: Dict[str, Any], corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft", "pending_approval", "approved", "active", "suspended")
        rules = validate_roe(rules)
        digest = hashlib.sha256(canonical(rules)).hexdigest()
        ver = int((await self.db.fetchone("SELECT COALESCE(MAX(version),0) AS m FROM cg_roe WHERE campaign_id=?", (cid,)))["m"]) + 1
        roe_id = str(uuid.uuid4())
        corr = corr or str(uuid.uuid4())
        if c["status"] in ("active", "suspended"):
            await self._store_roe(ws, cid, actor, roe_id, ver, rules, digest, corr, expect=await self._head(cid))
            return await self._request(ws, actor, cid, c, "roe_change", {"roe_id": roe_id, "version": ver, "digest": digest}, corr)
        await self._demote_if_approved(ws, cid, c, actor, "rules of engagement changed after approval was requested", corr)
        await self._store_roe(ws, cid, actor, roe_id, ver, rules, digest, corr, expect=await self._head(cid))
        return {"roe_id": roe_id, "version": ver, "digest": digest, "status": "pending"}

    async def _store_roe(self, ws, cid, actor, roe_id, ver, rules, digest, corr, expect=None) -> None:
        await self._emit(ws, cid, actor, "roe.proposed", {"roe_id": roe_id, "version": ver, "digest": digest, "rules": rules}, corr, expect=expect)
        await self.db.execute("INSERT INTO cg_roe (roe_id,workspace_id,campaign_id,version,rules,digest,status,proposed_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (roe_id, ws, cid, ver, _j(rules), digest, "pending", actor.user_id, self._now()))

    # ------------------------------------------------------------------ approvals
    async def _request(self, ws: str, actor: Actor, cid: str, c: Dict[str, Any], kind: str, subject: Dict[str, Any], corr: Optional[str], required: Optional[int] = None) -> Dict[str, Any]:
        if kind not in APPROVAL_KINDS:
            raise _err("unknown approval kind", 422)
        if required is None:
            roe = await self.db.fetchone("SELECT rules FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (cid,))
            required = int((_l(roe["rules"], {}) if roe else {}).get("required_approvals", 1))
        aid = str(uuid.uuid4())
        await self._emit(ws, cid, actor, "approval.requested", {"approval_id": aid, "kind": kind, "subject": subject, "required": required}, corr)
        await self.db.execute("INSERT INTO cg_approvals (approval_id,workspace_id,campaign_id,kind,subject,requested_by,required_approvals,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (aid, ws, cid, kind, _j(subject), actor.user_id, required, "pending", self._now()))
        await self._audit_log(actor.user_id, "campaign.approval_requested", {"workspace_id": ws, "campaign_id": cid, "approval_id": aid, "kind": kind})
        return {"approval_id": aid, "kind": kind, "status": "pending", "required_approvals": required, "pending_approval": True}

    async def request_activation(self, ws: str, actor: Actor, cid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft")
        scope = await self.db.fetchall("SELECT kind FROM cg_scope WHERE campaign_id=? AND removed_at IS NULL", (cid,))
        if not any(s["kind"] == "include" for s in scope):
            raise _err("activation requires at least one in-scope (include) target", 422)
        roe = await self.db.fetchone("SELECT roe_id,version,rules,digest FROM cg_roe WHERE campaign_id=? AND status='pending' ORDER BY version DESC LIMIT 1", (cid,))
        if not roe:
            raise _err("activation requires proposed rules of engagement", 422)
        corr = corr or str(uuid.uuid4())
        head = await self._head(cid)
        await self._emit(ws, cid, actor, "status.changed", {"from": "draft", "to": "pending_approval", "reason": "activation requested"}, corr, expect=head)
        await self.db.execute("UPDATE cg_campaigns SET status='pending_approval', updated_at=?, version=version+1 WHERE campaign_id=?", (self._now(), cid))
        scope_digest = hashlib.sha256(canonical(sorted(f"{s['kind']}" for s in scope))).hexdigest()
        return await self._request(ws, actor, cid, c, "activation", {"roe_id": roe["roe_id"], "roe_digest": roe["digest"], "scope_items": len(scope), "scope_digest": scope_digest}, corr,
                                   required=int(_l(roe["rules"], {}).get("required_approvals", 1)))

    async def request_extension(self, ws: str, actor: Actor, cid: str, new_expires_at: float, justification: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "approved", "active", "suspended")
        if new_expires_at <= (c["expires_at"] or 0) or not justification.strip():
            raise _err("extension needs a later expires_at and a justification", 422)
        if new_expires_at - self._now() > _max_duration_s():
            raise _err("campaign duration exceeds CAMPAIGN_MAX_DAYS", 422)
        return await self._request(ws, actor, cid, c, "extension", {"expires_at": new_expires_at, "justification": justification[:MAX_TEXT]}, corr or str(uuid.uuid4()))

    async def list_approvals(self, ws: str, cid: str) -> List[Dict[str, Any]]:
        out = []
        for a in await self.db.fetchall("SELECT * FROM cg_approvals WHERE workspace_id=? AND campaign_id=? ORDER BY created_at", (ws, cid)):
            votes = await self.db.fetchall("SELECT voter,decision,comment,created_at FROM cg_approval_votes WHERE approval_id=? ORDER BY created_at", (a["approval_id"],))
            out.append({**{k: a[k] for k in ("approval_id", "kind", "requested_by", "required_approvals", "status", "created_at", "decided_at")}, "subject": _l(a["subject"], {}), "votes": votes})
        return out

    async def vote(self, ws: str, actor: Actor, approval_id: str, decision: str, comment: Optional[str], corr: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if decision not in ("approve", "reject"):
            raise _err("decision must be approve or reject", 422)
        a = await self.db.fetchone("SELECT * FROM cg_approvals WHERE workspace_id=? AND approval_id=?", (ws, approval_id))
        if not a:
            raise _err("approval not found", 404)
        cid = a["campaign_id"]
        c = await self._load(ws, cid)
        a = await self.db.fetchone("SELECT * FROM cg_approvals WHERE approval_id=?", (approval_id,))      # expiry may have cancelled it
        if a["status"] != "pending":
            raise _err(f"approval is already {a['status']}", 409)
        if c["status"] in TERMINAL:
            raise _err(f"campaign is '{c['status']}'; its approval requests can no longer be decided", 409)
        role = await self._op_role(ws, cid, actor)
        if not (role == "approver" or actor.admin):
            raise _err("only a campaign approver (or platform admin) may vote", 403)
        if actor.user_id == a["requested_by"]:
            raise _err("segregation of duties: the requester cannot approve their own request", 403)
        if await self.db.fetchone("SELECT 1 AS x FROM cg_approval_votes WHERE approval_id=? AND voter=?", (approval_id, actor.user_id)):
            raise _err("you have already voted on this approval", 409)
        corr = corr or str(uuid.uuid4())
        head = await self._head(cid)
        await self._emit(ws, cid, actor, "approval.voted", {"approval_id": approval_id, "voter": actor.user_id, "decision": decision}, corr, expect=head)
        await self.db.execute("INSERT INTO cg_approval_votes (vote_id,workspace_id,approval_id,voter,decision,comment,created_at) VALUES (?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, approval_id, actor.user_id, decision, (comment or "")[:MAX_TEXT], self._now()))
        votes = await self.db.fetchall("SELECT decision FROM cg_approval_votes WHERE approval_id=?", (approval_id,))
        if decision == "reject":
            await self._decide(ws, actor, c, a, "rejected", corr)
        elif sum(1 for v in votes if v["decision"] == "approve") >= a["required_approvals"]:
            await self._decide(ws, actor, c, a, "approved", corr)
        await self._audit_log(actor.user_id, "campaign.approval_vote", {"workspace_id": ws, "campaign_id": cid, "approval_id": approval_id, "decision": decision})
        return (await self._approval(ws, approval_id))

    async def _approval(self, ws: str, aid: str) -> Dict[str, Any]:
        a = await self.db.fetchone("SELECT campaign_id FROM cg_approvals WHERE workspace_id=? AND approval_id=?", (ws, aid))
        return next(x for x in await self.list_approvals(ws, a["campaign_id"]) if x["approval_id"] == aid)

    async def _decide(self, ws: str, actor: Actor, c: Dict[str, Any], a: Dict[str, Any], outcome: str, corr: str) -> None:
        cid, subj = c["campaign_id"], _l(a["subject"], {})
        await self._emit(ws, cid, actor, "approval.decided", {"approval_id": a["approval_id"], "status": outcome}, corr)
        await self.db.execute("UPDATE cg_approvals SET status=?, decided_at=? WHERE approval_id=?", (outcome, self._now(), a["approval_id"]))
        kind = a["kind"]
        if outcome == "rejected":
            if kind == "activation" and c["status"] == "pending_approval":
                await self._emit(ws, cid, actor, "status.changed", {"from": "pending_approval", "to": "draft", "reason": "activation rejected"}, corr)
                await self.db.execute("UPDATE cg_campaigns SET status='draft', updated_at=?, version=version+1 WHERE campaign_id=?", (self._now(), cid))
            return
        if kind == "activation" and c["status"] == "pending_approval":
            await self._approve_roe(ws, cid, actor, subj["roe_id"], corr)
            await self._emit(ws, cid, actor, "status.changed", {"from": "pending_approval", "to": "approved", "reason": "activation approved"}, corr)
            await self.db.execute("UPDATE cg_campaigns SET status='approved', updated_at=?, version=version+1 WHERE campaign_id=?", (self._now(), cid))
        elif kind == "roe_change":
            await self._approve_roe(ws, cid, actor, subj["roe_id"], corr)
        elif kind == "scope_change":
            await self._apply_scope(ws, cid, actor, subj.get("add", []), [s for s in subj.get("remove", [])], corr)
        elif kind == "extension":
            await self._emit(ws, cid, actor, "expiry.changed", {"expires_at": subj["expires_at"]}, corr)
            await self.db.execute("UPDATE cg_campaigns SET expires_at=?, updated_at=?, version=version+1 WHERE campaign_id=?", (subj["expires_at"], self._now(), cid))
        elif kind == "resume" and c["status"] == "suspended":
            to = await self._resume_status(cid)
            if to == "draft":
                await self._revert_approved_roe(ws, cid, actor, "resumed to draft: activation had not been approved", corr)
            await self._emit(ws, cid, actor, "status.changed", {"from": "suspended", "to": to, "reason": "resume approved"}, corr)
            await self.db.execute("UPDATE cg_campaigns SET status=?, suspended_by=NULL, suspended_reason=NULL, suspended_at=NULL, updated_at=?, version=version+1 WHERE campaign_id=?", (to, self._now(), cid))

    async def _resume_status(self, cid: str) -> str:
        """Resume restores what the suspension interrupted and never skips a step: 'active' only if it was active, 'approved' (still to be activated) if it was approved,
        otherwise 'draft' (activation has to be requested again). Read from the hash-chained event log; unknown means 'draft'."""
        for r in await self.db.fetchall("SELECT payload FROM cg_events WHERE campaign_id=? AND event_type='status.changed' ORDER BY seq DESC", (cid,)):
            p = _l(r["payload"], {})
            if p.get("to") == "suspended":
                return p["from"] if p.get("from") in ("active", "approved") else "draft"
        return "draft"

    async def _approve_roe(self, ws: str, cid: str, actor: Actor, roe_id: str, corr: str) -> None:
        await self._emit(ws, cid, actor, "roe.approved", {"roe_id": roe_id}, corr)
        await self.db.execute("UPDATE cg_roe SET status='superseded' WHERE campaign_id=? AND status='approved'", (cid,))
        await self.db.execute("UPDATE cg_roe SET status='approved' WHERE campaign_id=? AND roe_id=?", (cid, roe_id))

    # ------------------------------------------------------------------ lifecycle
    async def _transition(self, ws: str, actor: Actor, cid: str, c: Dict[str, Any], to: str, reason: str, corr: Optional[str], extra_sql: str = "", extra_params: tuple = ()) -> Dict[str, Any]:
        head = await self._head(cid)
        await self._emit(ws, cid, actor, "status.changed", {"from": c["status"], "to": to, "reason": reason}, corr, expect=head)
        await self.db.execute(f"UPDATE cg_campaigns SET status=?, updated_at=?, version=version+1{extra_sql} WHERE workspace_id=? AND campaign_id=?", (to, self._now(), *extra_params, ws, cid))
        await self._audit_log(actor.user_id, f"campaign.{to}", {"workspace_id": ws, "campaign_id": cid, "reason": reason})
        return await self.get_campaign(ws, cid)

    async def activate(self, ws: str, actor: Actor, cid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "approved")
        if c["starts_at"] and c["starts_at"] > self._now():
            raise _err("campaign start time has not been reached", 409)
        if not await self.db.fetchone("SELECT 1 AS x FROM cg_roe WHERE campaign_id=? AND status='approved'", (cid,)):
            raise _err("no approved rules of engagement", 409)
        return await self._transition(ws, actor, cid, c, "active", "activated", corr)

    async def suspend(self, ws: str, actor: Actor, cid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """EMERGENCY suspension: immediate, no second approver (resuming does need one). Allowed for the campaign lead/approver, platform admins and holders of
        campaign:suspend. Stops evidence ingestion, event recording and finding links for the campaign (require_operational)."""
        c = await self._load(ws, cid)
        if not (actor.admin or "campaign:suspend" in actor.perms):
            await self._authorize(ws, cid, actor, "suspend")
        if not (reason or "").strip():
            raise _err("a suspension reason is required", 422)
        self._need_state(c, "active", "approved", "pending_approval")
        await self._transition(ws, actor, cid, c, "suspended", reason[:MAX_TEXT], corr, ", suspended_by=?, suspended_reason=?, suspended_at=?", (actor.user_id, reason[:MAX_TEXT], self._now()))
        # requests made before this stop are stale: an unfinished activation must be requested again, and an old resume request must not lift a new suspension
        await self._invalidate_pending(ws, cid, actor, ("activation", "resume"), "campaign suspended", corr)
        return await self.get_campaign(ws, cid)

    async def request_resume(self, ws: str, actor: Actor, cid: str, justification: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "suspended")
        if not (justification or "").strip():
            raise _err("a resume justification is required", 422)
        return await self._request(ws, actor, cid, c, "resume", {"justification": justification[:MAX_TEXT]}, corr or str(uuid.uuid4()))

    async def complete(self, ws: str, actor: Actor, cid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "active", "suspended")
        await self._invalidate_pending(ws, cid, actor, APPROVAL_KINDS, "campaign completed", corr)
        return await self._transition(ws, actor, cid, c, "completed", "completed by lead", corr)

    async def cancel(self, ws: str, actor: Actor, cid: str, reason: str, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        await self._authorize(ws, cid, actor, "manage")
        self._need_state(c, "draft", "pending_approval", "approved", "suspended", "active")
        await self._invalidate_pending(ws, cid, actor, APPROVAL_KINDS, "campaign cancelled", corr)
        return await self._transition(ws, actor, cid, c, "cancelled", (reason or "cancelled")[:MAX_TEXT], corr)

    # ------------------------------------------------------------------ runtime enforcement used by other components
    async def require_operational(self, ws: str, cid: str, actor: Actor, action: str = "write") -> Dict[str, Any]:
        """Gate for anything that attaches work to a campaign. Fails closed: the campaign must exist in this workspace, be 'active' (not suspended/expired/draft) and the
        actor must hold the needed campaign role."""
        c = await self._load(ws, cid)
        if c["status"] != "active":
            raise _err(f"campaign is '{c['status']}'; operations are only allowed while it is 'active'", 409)
        await self._authorize(ws, cid, actor, action)
        return c

    async def check_scope(self, ws: str, actor: Actor, cid: str, target: str, record: bool = True, corr: Optional[str] = None) -> Dict[str, Any]:
        c = await self._load(ws, cid)
        items = await self.db.fetchall("SELECT scope_id,kind,target_type,value FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))
        res = evaluate_scope(items, target)
        if c["status"] != "active":
            res = {"in_scope": False, "reason": f"campaign is '{c['status']}', not active", "rule": None}
        if record and c["status"] == "active":
            await self._emit(ws, cid, actor, "scope.check", {"target": target[:512], **res}, corr)
        return {"target": target, "campaign_status": c["status"], **res}

    async def authorize_execution(self, ws: str, actor: Actor, cid: str, target: str, corr: Optional[str] = None, engine: str = "scan",
                                  extra_targets: Tuple[str, ...] = (), recheck: bool = False) -> Dict[str, Any]:
        """Execution gate used by scan creation: the campaign must be active, the actor must hold lead/operator, the target must be in scope (default deny) and the
        approved ROE must not forbid active testing and (for ROE written under the action vocabulary) must allow this kind of run. `extra_targets` are further
        destinations of the same run: every one must be in scope, and the run counts once against the rate limit. Every authorization AND refusal is written to the
        campaign event log. Checked at start time only: a scan that is already running is not stopped by a later suspension."""
        c = await self.require_operational(ws, cid, actor, "write")
        items = await self.db.fetchall("SELECT scope_id,kind,target_type,value FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))
        res = evaluate_scope(items, target)
        for extra in extra_targets:
            if not res["in_scope"]:
                break
            more = evaluate_scope(items, extra)
            if not more["in_scope"]:
                target, res = extra, more
        roe = await self.db.fetchone("SELECT rules FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (cid,))
        rules = _l(roe["rules"], {}) if roe else {}
        now = self._now()
        if res["in_scope"] and "active_scanning" in rules.get("forbidden_actions", []):
            res = {"in_scope": False, "reason": "rules of engagement forbid active_scanning", "rule": None}
        if res["in_scope"] and ACTION_VOCABULARY_KEY in rules:
            action = ENGINE_ACTIONS.get(engine)                     # an engine nobody mapped is refused, not waved through
            if action is None or action not in rules.get("allowed_actions", []) or action in rules.get("forbidden_actions", []):
                res = {"in_scope": False, "reason": f"rules of engagement do not allow the action '{action or engine}'", "rule": None}
        if res["in_scope"] and rules.get("testing_windows") and not in_testing_window(rules["testing_windows"], now):
            res = {"in_scope": False, "reason": "outside the approved testing window (UTC)", "rule": None}
        mr = rules.get("max_rate_per_min")
        if res["in_scope"] and mr and not recheck:
            r = await self.db.fetchone("SELECT COUNT(*) AS c FROM cg_events WHERE campaign_id=? AND event_type='scan.authorized' AND occurred_at>?", (cid, now - 60))
            if r["c"] >= mr:
                res = {"in_scope": False, "reason": f"rules of engagement allow at most {mr} run starts per minute", "rule": None}
        allowed_event = "scan.rechecked" if recheck else "scan.authorized"
        await self._emit(ws, cid, actor, allowed_event if res["in_scope"] else "scan.refused", {"target": target[:512], "engine": engine, **res}, corr)
        if not res["in_scope"]:
            raise _err(f"campaign refuses this scan: {res['reason']}", 403)
        return {"campaign_id": cid, "target": target, **res}

    async def link_finding(self, ws: str, actor: Actor, cid: str, finding_id: str, corr: Optional[str] = None) -> Dict[str, Any]:
        await self.require_operational(ws, cid, actor, "write")
        f = await self.db.fetchone("SELECT finding_id FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, finding_id))
        if not f:
            raise _err("finding not found in this workspace", 404)
        if await self.db.fetchone("SELECT 1 AS x FROM cg_campaign_findings WHERE campaign_id=? AND finding_id=?", (cid, finding_id)):
            return {"campaign_id": cid, "finding_id": finding_id, "already_linked": True}
        await self._emit(ws, cid, actor, "finding.linked", {"finding_id": finding_id}, corr)
        await self.db.execute("INSERT INTO cg_campaign_findings (workspace_id,campaign_id,finding_id,linked_by,linked_at) VALUES (?,?,?,?,?)", (ws, cid, finding_id, actor.user_id, self._now()))
        return {"campaign_id": cid, "finding_id": finding_id, "already_linked": False}

    async def record_event(self, ws: str, actor: Actor, cid: str, etype: str, payload: Dict[str, Any], corr: Optional[str] = None) -> Dict[str, Any]:
        """Operators may only add 'op.*' observations to the timeline; governance event types are reserved to this module, so the log cannot be forged through the API."""
        await self.require_operational(ws, cid, actor, "write")
        if not re.fullmatch(r"op\.[a-z0-9_.]{1,40}", etype or ""):
            raise _err("operator event types must look like op.<name>", 422)
        if len(_j(payload)) > 8000:
            raise _err("payload too large (8000 bytes max)", 422)
        e = await self._emit(ws, cid, actor, etype, payload, corr)
        return {"seq": e["seq"], "event_id": e["event_id"], "entry_hash": e["entry_hash"]}

    async def audit_trail(self, ws: str, cid: str, *, actor: Optional[str] = None, event_type: Optional[str] = None,
                          correlation_id: Optional[str] = None, after_seq: int = 0, limit: Optional[int] = None) -> Dict[str, Any]:
        await self._load(ws, cid, refresh=False)
        rows = await self.db.fetchall("SELECT * FROM cg_events WHERE workspace_id=? AND campaign_id=? ORDER BY seq", (ws, cid))
        integrity = chain.verify(rows, "campaign_id", cid, chain.EVENT_HASHED)
        filters = {key: value for key, value in {
            "actor": actor, "event_type": event_type, "correlation_id": correlation_id,
        }.items() if value is not None}
        matches = [row for row in rows if row["seq"] > after_seq and all(row[key] == value for key, value in filters.items())]
        page = matches[:limit]
        return {
            "integrity": integrity,
            "events": [{**{k: r[k] for k in ("seq", "event_id", "event_type", "actor", "occurred_at", "correlation_id", "prev_hash", "entry_hash")},
                        "payload": _l(r["payload"], {})} for r in page],
            "next_after_seq": page[-1]["seq"] if page and len(matches) > len(page) else None,
        }
