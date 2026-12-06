"""Unified campaign event journal + deterministic recorded-event replay.

The journal is a READ-ONLY merge of the three hash-chained logs that describe a campaign: campaign governance events (cg_events), validation events (vm_events) and operations
events (ro_events). Nothing is copied or rewritten, so the originals stay the single source of truth. Replay is a pure fold over those rows: no module, agent, scanner or network
call exists on this path (tests assert that no table changes during replay).

Order: a stable merge by recorded time that NEVER reorders events inside one source (each source's own sequence is its truth). Ties break by source rank then sequence, so the
same logs always give the same order and the same state digest.

Integrity: every source chain is verified before use. If one is broken the replay reconstructs only the trusted prefix of that source and says so (`trusted: false`); events are
never silently skipped. Snapshots are verified (digest + the chain still holds the snapshotted entry) before use and replay falls back to the events if they fail."""
from __future__ import annotations

import copy
import hashlib
import heapq
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.campaigns import chain
from siorf.campaigns.governance import Actor, _err
from siorf.campaigns.replay import apply_event as cg_apply, diff_states, fold as cg_fold, initial_state as cg_initial, state_digest
from siorf.campaigns.store import canonical
from siorf.evidence_intel.base import EBase

SNAPSHOT_SCHEMA = 1
JOURNAL_VERSION = 1
SOURCES: List[Tuple[str, str]] = [("campaign", "cg_events"), ("validation", "vm_events"), ("operations", "ro_events")]
RANK = {"campaign": 0, "validation": 1, "operations": 2}


def _hashed(source: str) -> List[str]:
    if source == "campaign":
        return chain.EVENT_HASHED
    if source == "validation":
        from siorf.validation.base import EVENT_HASHED
        return EVENT_HASHED
    from siorf.redteam_ops.base import EVENT_HASHED
    return EVENT_HASHED


def initial_state() -> Dict[str, Any]:
    return {"journal_version": JOURNAL_VERSION, "campaign": cg_initial(), "validation": {"plans": {}, "results": {}, "modules": {}, "events": 0},
            "operations": {"controllers": {}, "endpoints": {}, "sessions": {}, "agents": {}, "revocations": {}, "events": 0}, "position": 0}


def apply_entry(state: Dict[str, Any], e: Dict[str, Any]) -> Dict[str, Any]:
    src, t, p, rid = e["source"], e["event_type"], e["payload"], e.get("resource_id")
    state["position"] += 1
    if src == "campaign":
        cg_apply(state["campaign"], e)
    elif src == "validation":
        v = state["validation"]
        v["events"] += 1
        if t == "plan.created":
            v["plans"][rid] = {"status": "draft", "items": p.get("items"), "risk": p.get("risk"), "version": p.get("version")}
        elif t.startswith("plan.") and rid in v["plans"]:
            new = {"plan.validated": "validated" if p.get("ok") else "draft", "plan.submitted": "submitted", "plan.approved": "approved", "plan.rejected": "rejected", "plan.cancelled": "cancelled",
                   "plan.superseded": "superseded", "plan.invalidated": "invalid", "plan.executed": "completed"}.get(t)
            if new:
                v["plans"][rid]["status"] = new
        elif t == "result.recorded":
            v["results"][rid] = {"status": p.get("status"), "level": p.get("level"), "module": p.get("module"), "version": p.get("version"), "asset_id": p.get("asset_id"), "finding_id": p.get("finding_id")}
        elif t.startswith("module."):
            v["modules"][rid or p.get("module_id") or "?"] = t.split(".", 1)[1]
    else:
        o = state["operations"]
        o["events"] += 1
        if t.startswith("controller."):
            c = o["controllers"].setdefault(rid, {"status": "REGISTERED"})
            if t == "controller.status_changed":
                c["status"] = p.get("to")
            elif t == "controller.deactivated":
                c["status"] = "DEACTIVATED"
        elif t.startswith("endpoint."):
            o["endpoints"][rid] = t.split(".", 1)[1]
        elif t.startswith("session."):
            o["sessions"][rid] = t.split(".", 1)[1]
        elif t.startswith("agent.") or t.startswith("enrollment."):
            o["agents"][rid] = t
        elif t.startswith("revocation."):
            o["revocations"][rid] = t.split(".", 1)[1]
    return state


def fold_entries(entries: List[Dict[str, Any]], state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    st = state if state is not None else initial_state()
    for e in entries:
        apply_entry(st, e)
    return st


class JournalMixin(EBase):
    # ------------------------------------------------------------------ load + verify + merge
    async def _campaign(self, ws: str, actor: Actor, cid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.db.fetchone("SELECT campaign_id, name, status FROM cg_campaigns WHERE workspace_id=? AND campaign_id=?", (ws, cid))
        vis = await self.visibility(ws, actor)
        if not c or (vis is not None and cid not in vis):
            raise _err("campaign not found", 404)
        return c

    async def _source_entries(self, ws: str, cid: str, source: str, table: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        try:
            if source == "campaign":
                rows = await self.db.fetchall(f"SELECT * FROM {table} WHERE workspace_id=? AND campaign_id=? ORDER BY seq", (ws, cid))
                integ = chain.verify(rows, "campaign_id", cid, _hashed(source))
            else:
                rows = await self.db.fetchall(f"SELECT * FROM {table} WHERE workspace_id=? ORDER BY seq", (ws,))
                integ = chain.verify(rows, "workspace_id", ws, _hashed(source))
        except Exception:                                                 # the optional 4B/4C table does not exist in this deployment
            return [], {"ok": True, "checked": 0, "first_bad_seq": None, "reason": None, "present": False}
        bad = integ["first_bad_seq"]
        out = []
        for r in rows:
            if source != "campaign" and r.get("campaign_id") != cid:
                continue
            if bad is not None and r["seq"] >= bad:
                continue                                                  # only the trusted prefix of a broken chain is used
            out.append({"source": source, "seq": r["seq"], "event_id": r["event_id"], "event_type": r["event_type"], "actor": r["actor"], "occurred_at": r["occurred_at"], "correlation_id": r["correlation_id"],
                        "entry_hash": r["entry_hash"], "resource_kind": r.get("resource_kind"), "resource_id": r.get("resource_id"), "result": r.get("result"), "payload": self.jl(r["payload"], {})})
        return out, {**integ, "present": True, "events_used": len(out), "trusted_prefix_only": bad is not None}

    @staticmethod
    def _merge(lists: List[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        heap: List[Tuple[float, int, int, int, int]] = []
        for li, lst in enumerate(lists):
            if lst:
                heapq.heappush(heap, (lst[0]["occurred_at"], RANK[lst[0]["source"]], lst[0]["seq"], li, 0))
        out = []
        while heap:
            _, _, _, li, i = heapq.heappop(heap)
            out.append(lists[li][i])
            if i + 1 < len(lists[li]):
                n = lists[li][i + 1]
                heapq.heappush(heap, (n["occurred_at"], RANK[n["source"]], n["seq"], li, i + 1))
        return out

    async def journal(self, ws: str, actor: Actor, cid: str) -> Dict[str, Any]:
        await self._campaign(ws, actor, cid)
        lists, integrity = [], {}
        for source, table in SOURCES:
            ents, integ = await self._source_entries(ws, cid, source, table)
            lists.append(ents)
            integrity[source] = integ
        merged = self._merge(lists)
        for n, e in enumerate(merged, 1):
            e["position"] = n
        return {"campaign_id": cid, "entries": merged, "integrity": integrity, "trusted": all(i["ok"] for i in integrity.values()), "journal_version": JOURNAL_VERSION}

    # ------------------------------------------------------------------ graph state (append-only links reconstructed by time)
    async def _graph_state(self, ws: str, cid: str, as_of: Optional[float]) -> Dict[str, Any]:
        try:
            rows = await self.db.fetchall("SELECT l.state AS state, l.created_at AS at FROM ei_graph_links l JOIN vm_results r ON r.result_id=l.result_id WHERE l.workspace_id=? AND r.campaign_id=?", (ws, cid))
        except Exception:
            return {"by_state": {}, "links": 0}
        by: Dict[str, int] = {}
        n = 0
        for r in rows:
            if as_of is None or r["at"] <= as_of:
                by[r["state"]] = by.get(r["state"], 0) + 1
                n += 1
        return {"by_state": by, "links": n}

    # ------------------------------------------------------------------ snapshots
    @staticmethod
    def _cursors(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        cur: Dict[str, Any] = {}
        for e in entries:
            cur[e["source"]] = {"seq": e["seq"], "entry_hash": e["entry_hash"]}
        return cur

    async def create_snapshot(self, ws: str, actor: Actor, cid: str, position: Optional[int] = None) -> Dict[str, Any]:
        j = await self.journal(ws, actor, cid)
        if not j["trusted"]:
            raise _err("snapshots are only made from a verified journal; an event chain failed verification", 409)
        n = len(j["entries"]) if position is None else position
        if n < 0 or n > len(j["entries"]):
            raise _err("position is outside the journal", 422)
        pre = j["entries"][:n]
        state = fold_entries(copy.deepcopy(pre))
        raw = canonical(state)
        sid = str(uuid.uuid4())
        try:
            await self.db.execute("INSERT INTO ei_snapshots (snapshot_id,workspace_id,campaign_id,schema_version,position,cursors,state,digest,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                  (sid, ws, cid, SNAPSHOT_SCHEMA, n, self.js(self._cursors(pre)), raw.decode(), hashlib.sha256(raw).hexdigest(), actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a snapshot already exists at this position", 409)
            raise
        return {"snapshot_id": sid, "campaign_id": cid, "position": n, "digest": hashlib.sha256(raw).hexdigest(), "schema_version": SNAPSHOT_SCHEMA}

    async def list_snapshots(self, ws: str, actor: Actor, cid: str) -> List[Dict[str, Any]]:
        await self._campaign(ws, actor, cid)
        return await self.db.fetchall("SELECT snapshot_id,position,digest,schema_version,created_by,created_at FROM ei_snapshots WHERE workspace_id=? AND campaign_id=? ORDER BY position", (ws, cid))

    async def _usable_snapshot(self, ws: str, cid: str, position: int, entries: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Newest snapshot at or before `position` that verifies; (None, reason) if the newest candidate failed so the caller can report why events were used instead."""
        rows = await self.db.fetchall("SELECT * FROM ei_snapshots WHERE workspace_id=? AND campaign_id=? AND position<=? AND schema_version=? ORDER BY position DESC", (ws, cid, position, SNAPSHOT_SCHEMA))
        reason = None
        for r in rows:
            if hashlib.sha256(r["state"].encode()).hexdigest() != r["digest"]:
                reason = f"snapshot at position {r['position']} failed its digest check"
                continue
            cur = self.jl(r["cursors"], {})
            pre = entries[:r["position"]]
            if self._cursors(pre) != cur:
                reason = f"snapshot at position {r['position']} no longer matches the recorded events"
                continue
            return {**r, "state_obj": json.loads(r["state"])}, reason
        return None, reason

    async def state_at(self, ws: str, actor: Actor, cid: str, position: int, journal: Optional[Dict[str, Any]] = None, use_snapshots: bool = True) -> Dict[str, Any]:
        j = journal or await self.journal(ws, actor, cid)
        total = len(j["entries"])
        if position < 0 or position > total:
            raise _err(f"position must be between 0 and {total}", 422)
        entries = j["entries"][:position]
        snap, why = (await self._usable_snapshot(ws, cid, position, j["entries"])) if use_snapshots else (None, None)
        if snap:
            state = fold_entries(copy.deepcopy(j["entries"][snap["position"]:position]), snap["state_obj"])
        else:
            state = fold_entries(copy.deepcopy(entries))
        again = fold_entries(copy.deepcopy(entries))                     # always re-derivable from events alone
        digest = state_digest(state)
        as_of = entries[-1]["occurred_at"] if entries else None
        state["graph"] = await self._graph_state(ws, cid, as_of)
        return {"campaign_id": cid, "position": position, "total_events": total, "as_of": as_of, "state": state, "state_digest": digest, "deterministic": state_digest(again) == digest,
                "snapshot_used": snap["snapshot_id"] if snap else None, "snapshot_problem": why, "integrity": j["integrity"], "trusted": j["trusted"], "re_executed_nothing": True}

    # ------------------------------------------------------------------ replay sessions (cursor over the journal; nothing is executed)
    async def start_replay(self, ws: str, actor: Actor, cid: str, filters: Optional[Dict[str, Any]] = None, from_checkpoint: Optional[int] = None) -> Dict[str, Any]:
        j = await self.journal(ws, actor, cid)
        pos = 0
        if from_checkpoint is not None:
            snaps = await self.db.fetchone("SELECT position FROM ei_snapshots WHERE workspace_id=? AND campaign_id=? AND snapshot_id=?", (ws, cid, str(from_checkpoint)))
            if not snaps:
                raise _err("checkpoint (snapshot) not found for this campaign", 404)
            pos = snaps["position"]
        rid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ei_replays (replay_id,workspace_id,campaign_id,created_by,created_at,filters,position,integrity,total_events) VALUES (?,?,?,?,?,?,?,?,?)",
                              (rid, ws, cid, actor.user_id, self._now(), self.js(filters or {}), pos, self.js(j["integrity"]), len(j["entries"])))
        return await self.get_replay(ws, actor, rid)

    async def _replay(self, ws: str, actor: Actor, rid: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT * FROM ei_replays WHERE workspace_id=? AND replay_id=?", (ws, rid))
        if not r:
            raise _err("replay session not found", 404)
        await self._campaign(ws, actor, r["campaign_id"])               # cross-campaign access is refused here
        if r["created_by"] != actor.user_id and not actor.admin and "audits:read" not in actor.perms:
            raise _err("replay session not found", 404)
        return r

    async def get_replay(self, ws: str, actor: Actor, rid: str) -> Dict[str, Any]:
        r = await self._replay(ws, actor, rid)
        return {"replay_id": rid, "campaign_id": r["campaign_id"], "created_by": r["created_by"], "created_at": r["created_at"], "filters": self.jl(r["filters"], {}), "position": r["position"],
                "total_events": r["total_events"], "integrity": self.jl(r["integrity"], {}), "re_executed_nothing": True}

    @staticmethod
    def _match(e: Dict[str, Any], f: Dict[str, Any]) -> bool:
        if f.get("actor") and e["actor"] != f["actor"]:
            return False
        if f.get("source") and e["source"] != f["source"]:
            return False
        if f.get("event_type") and not e["event_type"].startswith(f["event_type"]):
            return False
        blob = json.dumps(e["payload"], default=str)
        for key in ("asset_id", "finding_id", "task_id", "plan_id"):
            v = f.get(key)
            if v and v not in blob and v != e.get("resource_id"):
                return False
        return True

    async def replay_timeline(self, ws: str, actor: Actor, rid: str, filters: Optional[Dict[str, Any]] = None, limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        r = await self._replay(ws, actor, rid)
        j = await self.journal(ws, actor, r["campaign_id"])
        f = {**self.jl(r["filters"], {}), **(filters or {})}
        items = [e for e in j["entries"] if self._match(e, f)]
        limit, offset = self.page(limit, offset)
        page = items[offset:offset + limit]
        return {"replay_id": rid, "filters": f, "total": len(items), "limit": limit, "offset": offset, "position": r["position"], "trusted": j["trusted"], "integrity": j["integrity"],
                "note": "filters narrow this list only; reconstructed state always uses every recorded event up to the position",
                "items": [{"position": e["position"], "source": e["source"], "seq": e["seq"], "event_id": e["event_id"], "type": e["event_type"], "actor": e["actor"], "at": e["occurred_at"], "result": e["result"],
                           "resource": f"{e['resource_kind']}:{e['resource_id']}" if e.get("resource_kind") else None, "correlation_id": e["correlation_id"], "entry_hash": e["entry_hash"], "payload": e["payload"]} for e in page]}

    async def replay_state(self, ws: str, actor: Actor, rid: str, position: Optional[int] = None) -> Dict[str, Any]:
        r = await self._replay(ws, actor, rid)
        return await self.state_at(ws, actor, r["campaign_id"], r["position"] if position is None else position)

    async def replay_move(self, ws: str, actor: Actor, rid: str, step: Optional[int] = None, position: Optional[int] = None, timestamp: Optional[float] = None, event_id: Optional[str] = None,
                          checkpoint: Optional[str] = None) -> Dict[str, Any]:
        """Step forward/backward, or jump to a position, timestamp, event or snapshot checkpoint. Only the cursor moves; state is reconstructed on demand."""
        r = await self._replay(ws, actor, rid)
        j = await self.journal(ws, actor, r["campaign_id"])
        total = len(j["entries"])
        given = [x for x in (step, position, timestamp, event_id, checkpoint) if x is not None]
        if len(given) != 1:
            raise _err("give exactly one of step, position, timestamp, event_id, checkpoint", 422)
        if step is not None:
            pos = max(0, min(total, r["position"] + int(step)))
        elif position is not None:
            if position < 0 or position > total:
                raise _err(f"position must be between 0 and {total}", 422)
            pos = int(position)
        elif timestamp is not None:
            pos = sum(1 for e in j["entries"] if e["occurred_at"] <= timestamp)
        elif event_id is not None:
            hit = next((e for e in j["entries"] if e["event_id"] == event_id), None)
            if not hit:
                raise _err("event not found in this campaign's journal", 404)
            pos = hit["position"]
        else:
            s = await self.db.fetchone("SELECT position FROM ei_snapshots WHERE workspace_id=? AND campaign_id=? AND snapshot_id=?", (ws, r["campaign_id"], checkpoint))
            if not s:
                raise _err("checkpoint (snapshot) not found for this campaign", 404)
            pos = s["position"]
        await self.db.execute("UPDATE ei_replays SET position=?, row_version=row_version+1 WHERE replay_id=?", (pos, rid))
        out = await self.get_replay(ws, actor, rid)
        cur = j["entries"][pos - 1] if pos else None
        out["current_event"] = {"position": pos, "type": cur["event_type"], "source": cur["source"], "at": cur["occurred_at"], "event_id": cur["event_id"]} if cur else None
        return out

    async def replay_compare(self, ws: str, actor: Actor, rid: str, position_a: int, position_b: int) -> Dict[str, Any]:
        r = await self._replay(ws, actor, rid)
        j = await self.journal(ws, actor, r["campaign_id"])
        a = await self.state_at(ws, actor, r["campaign_id"], position_a, j)
        b = await self.state_at(ws, actor, r["campaign_id"], position_b, j)
        lo, hi = sorted((position_a, position_b))
        between = [{"position": e["position"], "source": e["source"], "type": e["event_type"], "actor": e["actor"]} for e in j["entries"][lo:hi]]
        return {"replay_id": rid, "campaign_id": r["campaign_id"], "a": {"position": position_a, "digest": a["state_digest"]}, "b": {"position": position_b, "digest": b["state_digest"]},
                "identical": a["state_digest"] == b["state_digest"], "differences": diff_states(a["state"], b["state"]), "events_between": between, "trusted": j["trusted"]}

    async def list_events(self, ws: str, actor: Actor, cid: str, filters: Optional[Dict[str, Any]] = None, limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        j = await self.journal(ws, actor, cid)
        f = filters or {}
        items = [e for e in j["entries"] if self._match(e, f)]
        limit, offset = self.page(limit, offset)
        return {"campaign_id": cid, "total": len(items), "limit": limit, "offset": offset, "trusted": j["trusted"], "integrity": j["integrity"],
                "items": [{k: e[k] for k in ("position", "source", "seq", "event_id", "event_type", "actor", "occurred_at", "correlation_id", "entry_hash", "resource_kind", "resource_id", "result", "payload")} for e in items[offset:offset + limit]]}

    async def journal_consistency(self, ws: str, actor: Actor, cid: str) -> Dict[str, Any]:
        """Chains verify, sequences are gap-free, evidence references resolve, and a second fold gives the same digest."""
        j = await self.journal(ws, actor, cid)
        full = await self.state_at(ws, actor, cid, len(j["entries"]), j, use_snapshots=False)
        ev = await self.cg._validate_evidence(ws, full["state"]["campaign"]["evidence"])
        problems = [f"{s}: {i.get('reason')}" for s, i in j["integrity"].items() if not i["ok"]]
        if not full["deterministic"]:
            problems.append("replay is not deterministic")
        if not ev["ok"]:
            problems.append(f"{len(ev['mismatched'])} evidence reference(s) do not match stored artifacts")
        return {"campaign_id": cid, "ok": not problems, "problems": problems, "events": len(j["entries"]), "integrity": j["integrity"], "evidence_references": ev}
