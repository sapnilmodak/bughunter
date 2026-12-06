"""Deterministic campaign replay.

Replay is a PURE FOLD over the campaign's recorded, hash-chained events: it reads rows, verifies the chain, and reduces events to state. It never calls the scanner, agents,
the network or any write path (the service methods below only issue SELECTs; tests assert row counts are unchanged). Event ordering is the chain sequence number, never wall
clock, so the same log always yields the same timeline and the same state digest."""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Dict, List, Optional

from siorf.campaigns import chain
from siorf.campaigns.governance import _err, _l
from siorf.campaigns.store import canonical

REPLAY_VERSION = 1


def initial_state() -> Dict[str, Any]:
    return {"exists": False, "name": None, "objectives": [], "status": None, "starts_at": None, "expires_at": None, "scope": {}, "roe": {}, "roe_approved": None, "members": {},
            "approvals": {}, "evidence": [], "findings": [], "notes": 0, "scope_checks": {"in": 0, "out": 0}, "events_applied": 0}


def apply_event(state: Dict[str, Any], ev: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce one event. Unknown event types are counted but ignored, so older replays of newer logs degrade rather than fail."""
    s, p, t = state, ev["payload"], ev["event_type"]
    s["events_applied"] += 1
    if t == "campaign.created":
        s.update(exists=True, name=p["name"], objectives=list(p["objectives"]), status="draft", starts_at=p.get("starts_at"), expires_at=p.get("expires_at"))
    elif t == "scope.added":
        s["scope"][p["scope_id"]] = {"kind": p["kind"], "target_type": p["target_type"], "value": p["value"]}
    elif t == "scope.removed":
        s["scope"].pop(p["scope_id"], None)
    elif t == "roe.proposed":
        s["roe"][p["roe_id"]] = {"version": p["version"], "digest": p["digest"], "status": "pending"}
    elif t == "roe.approved":
        for r in s["roe"].values():
            if r["status"] == "approved":
                r["status"] = "superseded"
        if p["roe_id"] in s["roe"]:
            s["roe"][p["roe_id"]]["status"] = "approved"
            s["roe_approved"] = s["roe"][p["roe_id"]]["digest"]
    elif t == "member.added":
        s["members"][p["user_id"]] = p["op_role"]
    elif t == "member.removed":
        s["members"].pop(p["user_id"], None)
    elif t == "approval.requested":
        s["approvals"][p["approval_id"]] = {"kind": p["kind"], "status": "pending", "required": p["required"], "votes": {}}
    elif t == "approval.voted":
        if p["approval_id"] in s["approvals"]:
            s["approvals"][p["approval_id"]]["votes"][p["voter"]] = p["decision"]
    elif t == "approval.decided":
        if p["approval_id"] in s["approvals"]:
            s["approvals"][p["approval_id"]]["status"] = p["status"]
    elif t == "status.changed":
        s["status"] = p["to"]
    elif t == "expiry.changed":
        s["expires_at"] = p["expires_at"]
    elif t == "evidence.attached":
        s["evidence"].append({"artifact_id": p["artifact_id"], "version": p["version"], "sha256": p["sha256"]})
    elif t == "finding.linked":
        if p["finding_id"] not in s["findings"]:
            s["findings"].append(p["finding_id"])
            s["findings"].sort()
    elif t == "roe.reverted":
        if p["roe_id"] in s["roe"]:
            s["roe"][p["roe_id"]]["status"] = "pending"
            s["roe_approved"] = None
    elif t == "scope.check":
        s["scope_checks"]["in" if p.get("in_scope") else "out"] += 1
    elif t.startswith("op."):
        s["notes"] += 1
    return s


def state_digest(state: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(state)).hexdigest()


def fold(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    st = initial_state()
    for ev in events:
        apply_event(st, ev)
    return st


def diff_states(a: Dict[str, Any], b: Dict[str, Any], path: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append({"path": f"{path}/{k}", "change": "added", "to": b[k]})
            elif k not in b:
                out.append({"path": f"{path}/{k}", "change": "removed", "from": a[k]})
            else:
                out += diff_states(a[k], b[k], f"{path}/{k}")
    elif a != b:
        out.append({"path": path or "/", "change": "changed", "from": a, "to": b})
    return out


class ReplayMixin:
    async def _events(self, ws: str, cid: str) -> List[Dict[str, Any]]:
        rows = await self.db.fetchall("SELECT * FROM cg_events WHERE workspace_id=? AND campaign_id=? ORDER BY seq", (ws, cid))
        return rows

    @staticmethod
    def _parsed(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [{"seq": r["seq"], "event_id": r["event_id"], "event_type": r["event_type"], "actor": r["actor"], "occurred_at": r["occurred_at"], "correlation_id": r["correlation_id"],
                 "entry_hash": r["entry_hash"], "payload": _l(r["payload"], {})} for r in rows]

    async def _live_projection(self, ws: str, cid: str) -> Dict[str, Any]:
        """The same shape as the replayed state, built from the projection tables, to detect drift between log and tables."""
        c = await self.db.fetchone("SELECT * FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid))
        if not c:
            return initial_state()
        st = initial_state()
        st.update(exists=True, name=c["name"], objectives=_l(c["objectives"], []), status=c["status"], starts_at=c["starts_at"], expires_at=c["expires_at"])
        st["scope"] = {r["scope_id"]: {"kind": r["kind"], "target_type": r["target_type"], "value": r["value"]}
                       for r in await self.db.fetchall("SELECT * FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))}
        st["roe"] = {r["roe_id"]: {"version": r["version"], "digest": r["digest"], "status": r["status"]} for r in await self.db.fetchall("SELECT * FROM cg_roe WHERE workspace_id=? AND campaign_id=?", (ws, cid))}
        ap = [r for r in st["roe"].values() if r["status"] == "approved"]
        st["roe_approved"] = ap[0]["digest"] if ap else None
        st["members"] = {r["user_id"]: r["op_role"] for r in await self.db.fetchall("SELECT * FROM cg_members WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))}
        for a in await self.db.fetchall("SELECT * FROM cg_approvals WHERE workspace_id=? AND campaign_id=?", (ws, cid)):
            st["approvals"][a["approval_id"]] = {"kind": a["kind"], "status": a["status"], "required": a["required_approvals"],
                                                 "votes": {v["voter"]: v["decision"] for v in await self.db.fetchall("SELECT voter,decision FROM cg_approval_votes WHERE approval_id=?", (a["approval_id"],))}}
        st["findings"] = sorted(r["finding_id"] for r in await self.db.fetchall("SELECT finding_id FROM cg_campaign_findings WHERE workspace_id=? AND campaign_id=?", (ws, cid)))
        return st

    async def replay(self, ws: str, cid: str, until_seq: Optional[int] = None, until_ts: Optional[float] = None, include_timeline: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self._events(ws, cid)
        if not rows and not await self.db.fetchone("SELECT 1 AS x FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid)):
            raise _err("campaign not found", 404)
        integrity = chain.verify(rows, "campaign_id", cid, chain.EVENT_HASHED)
        evs = self._parsed(rows)
        cut = [e for e in evs if (until_seq is None or e["seq"] <= until_seq) and (until_ts is None or e["occurred_at"] <= until_ts)]
        state = fold(cut)
        again = fold(copy.deepcopy(cut))
        digest = state_digest(state)
        partial = len(cut) != len(evs)
        res: Dict[str, Any] = {"replay_version": REPLAY_VERSION, "campaign_id": cid, "integrity": integrity, "events_total": len(evs), "events_replayed": len(cut), "historical": partial,
                               "as_of_seq": cut[-1]["seq"] if cut else 0, "state": state, "state_digest": digest, "deterministic": state_digest(again) == digest,
                               "re_executed_nothing": True}
        if include_timeline:
            res["timeline"] = [{"seq": e["seq"], "at": e["occurred_at"], "type": e["event_type"], "actor": e["actor"], "correlation_id": e["correlation_id"],
                                "summary": self._summary(e), "evidence": self._ev_refs(e)} for e in cut]
        if not partial:
            drift = diff_states(state, await self._live_projection(ws, cid))
            for d in list(drift):
                if d["path"] in ("/events_applied", "/notes", "/scope_checks/in", "/scope_checks/out", "/evidence") or d["path"].startswith("/evidence/") or d["path"].startswith("/scope_checks"):
                    drift.remove(d)               # tallies / evidence list live in other tables; evidence association is validated separately below
            res["drift_vs_live"] = drift
            res["consistent_with_live"] = not drift
        res["evidence_association"] = await self._validate_evidence(ws, state["evidence"])
        res["valid"] = bool(integrity["ok"] and res["deterministic"] and res["evidence_association"]["ok"] and res.get("consistent_with_live", True))
        return res

    @staticmethod
    def _summary(e: Dict[str, Any]) -> str:
        p, t = e["payload"], e["event_type"]
        if t == "status.changed":
            return f"status {p.get('from')} -> {p.get('to')}: {p.get('reason', '')}"
        if t.startswith("scope.") and "value" in p:
            return f"{t} {p.get('kind')} {p.get('target_type')}:{p.get('value')}"
        if t == "approval.voted":
            return f"{p.get('voter')} voted {p.get('decision')}"
        if t == "evidence.attached":
            return f"evidence {p.get('name')} v{p.get('version')} {str(p.get('sha256'))[:12]}"
        if t == "scope.check":
            return f"scope check {p.get('target')}: {'IN' if p.get('in_scope') else 'OUT'} ({p.get('reason')})"
        return t

    @staticmethod
    def _ev_refs(e: Dict[str, Any]) -> List[Dict[str, Any]]:
        p = e["payload"]
        return [{"artifact_id": p["artifact_id"], "version": p.get("version"), "sha256": p.get("sha256")}] if e["event_type"] == "evidence.attached" else []

    async def _validate_evidence(self, ws: str, refs: List[Dict[str, Any]]) -> Dict[str, Any]:
        missing = []
        for r in refs:
            v = await self.db.fetchone("SELECT sha256 FROM cg_artifact_versions WHERE workspace_id=? AND artifact_id=? AND version=?", (ws, r["artifact_id"], r["version"]))
            if not v or v["sha256"] != r["sha256"]:
                missing.append(r)
        return {"ok": not missing, "checked": len(refs), "mismatched": missing}

    async def snapshot(self, ws: str, cid: str, seq: Optional[int] = None, at: Optional[float] = None) -> Dict[str, Any]:
        if seq is None and at is None:
            raise _err("give seq or at (unix time)", 422)
        r = await self.replay(ws, cid, until_seq=seq, until_ts=at, include_timeline=False)
        return {k: r[k] for k in ("campaign_id", "as_of_seq", "events_total", "events_replayed", "state", "state_digest", "integrity", "deterministic")}

    async def compare(self, ws: str, cid: str, seq_a: int, seq_b: int) -> Dict[str, Any]:
        if seq_a < 0 or seq_b < 0:
            raise _err("sequence numbers must be >= 0", 422)
        a = await self.replay(ws, cid, until_seq=seq_a, include_timeline=False)
        b = await self.replay(ws, cid, until_seq=seq_b, include_timeline=False)
        rows = await self._events(ws, cid)
        lo, hi = sorted((seq_a, seq_b))
        between = [{"seq": e["seq"], "type": e["event_type"], "actor": e["actor"]} for e in self._parsed(rows) if lo < e["seq"] <= hi]
        return {"campaign_id": cid, "a": {"seq": a["as_of_seq"], "digest": a["state_digest"]}, "b": {"seq": b["as_of_seq"], "digest": b["state_digest"]},
                "identical": a["state_digest"] == b["state_digest"], "differences": diff_states(a["state"], b["state"]), "events_between": between, "integrity_ok": a["integrity"]["ok"]}
