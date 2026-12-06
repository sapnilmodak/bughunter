"""Reasoning service: orchestrates graph snapshots, rule governance, analyses, re-verification, what-if and remediation plans.

Extends IdentityService on purpose: it reuses the identity schema, audit sink, identity model loader and the background task runner (extra task kinds)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple
from urllib.parse import quote, urlencode

from siorf.identity.service import IdentityService
from siorf.identity.tasks import KINDS as BASE_KINDS, TaskCancelled
from siorf.intelligence.errors import IntelligenceError
from siorf.reasoning import engine as eng
from siorf.reasoning import remediation as rem
from siorf.reasoning import rules as R
from siorf.reasoning import schema as sch
from siorf.reasoning.graph import UnifiedGraph, load_graph

MAX_STORED_PATHS = 500
ENTRY_TYPES = ("external", "asset", "identity")
GOAL_TYPES = ("privileged_identity", "critical_asset", "capability", "asset")
REVIEW_STATUSES = ("new", "confirmed", "dismissed", "accepted_risk", "needs_evidence")
MAX_CHANGES = 50


def _j(o: Any) -> str:
    return json.dumps(o, default=str, sort_keys=True)


def _l(s: Optional[str], d: Any = None) -> Any:
    return json.loads(s) if s else d


class ReasoningService(IdentityService):
    TASK_KINDS = BASE_KINDS + ("reason_analyze", "reason_plan", "reason_simulate")

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        await super().ensure_schema()
        for stmt in sch.DDL:
            await self.db.execute(stmt)

    # ------------------------------------------------------------------ rule governance
    async def active_rules(self, ws: str) -> List[R.Rule]:
        await self.ensure_schema()
        rules = R.baseline_rules()
        latest: Dict[str, Dict[str, Any]] = {}
        for r in await self.db.fetchall("SELECT * FROM rs_rules WHERE workspace_id=? AND status='approved' ORDER BY version", (ws,)):
            latest[r["rule_id"]] = r
        for r in latest.values():
            rules.append(R.validate_rule(json.loads(r["definition"])))          # re-validated on load: a tampered row cannot smuggle in new behaviour
        return rules

    async def list_rules(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        base = [{**r.as_dict(), "status": "approved", "origin": "baseline pack", "digest": r.digest} for r in R.baseline_rules()]
        custom = [{**json.loads(r["definition"]), "status": r["status"], "origin": f"workspace ({r['author_type']})", "digest": r["digest"], "proposer": r["proposer"], "reviewer": r["reviewer"],
                   "review_comment": r["review_comment"], "reviewed_at": r["reviewed_at"]} for r in await self.db.fetchall("SELECT * FROM rs_rules WHERE workspace_id=? ORDER BY rule_id, version", (ws,))]
        return {"baseline": base, "workspace": custom, "pack": {k: R.load_pack()[k] for k in ("pack", "pack_version", "imported_note")}}

    async def propose_rule(self, ws: str, definition: Dict[str, Any], author_type: str, proposer: str) -> Dict[str, Any]:
        await self.ensure_schema()
        if author_type not in R.AUTHOR_TYPES:
            raise IntelligenceError(f"author_type must be one of {list(R.AUTHOR_TYPES)}", 422)
        rule = R.validate_rule(definition)
        if rule.rule_id in {b.rule_id for b in R.baseline_rules()}:
            raise IntelligenceError("rule_id collides with a baseline rule; propose a new id", 409)
        if await self.db.fetchone("SELECT 1 AS x FROM rs_rules WHERE workspace_id=? AND rule_id=? AND version=?", (ws, rule.rule_id, rule.version)):
            raise IntelligenceError("this rule id and version already exists (versions are immutable); bump the version", 409)
        await self.db.execute("INSERT INTO rs_rules (workspace_id,rule_id,version,status,author_type,proposer,definition,digest,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (ws, rule.rule_id, rule.version, "draft", author_type, proposer, _j(rule.as_dict()), rule.digest, time.time()))
        await self._audit(proposer, "reasoning.rule.propose", {"workspace_id": ws, "rule_id": rule.rule_id, "version": rule.version, "author_type": author_type})
        return {"rule_id": rule.rule_id, "version": rule.version, "status": "draft", "digest": rule.digest}

    async def review_rule(self, ws: str, rule_id: str, version: int, decision: str, comment: Optional[str], reviewer: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM rs_rules WHERE workspace_id=? AND rule_id=? AND version=?", (ws, rule_id, version))
        if not r:
            raise IntelligenceError("Rule not found", 404)
        requesters: Tuple[str, ...] = ()
        if r["author_type"] == "ai":       # the draft run records who asked for it, keyed here by the immutable rule digest
            requesters = tuple(x["created_by"] for x in await self.db.fetchall(
                "SELECT created_by FROM rs_ai_runs WHERE workspace_id=? AND kind='draft_rule' AND validation LIKE ?", (ws, f"%{r['digest']}%")))
        R.can_review(r["author_type"], r["proposer"], reviewer, decision, comment, requesters)
        new = {"approve": "approved", "reject": "rejected", "retire": "retired"}[decision]
        if r["status"] == "retired" or (r["status"] != "draft" and decision != "retire"):
            raise IntelligenceError(f"a {r['status']} rule cannot be {new}", 409)
        await self.db.execute("UPDATE rs_rules SET status=?, reviewer=?, review_comment=?, reviewed_at=? WHERE workspace_id=? AND rule_id=? AND version=?", (new, reviewer, comment.strip()[:1000], time.time(), ws, rule_id, version))
        await self._audit(reviewer, f"reasoning.rule.{decision}", {"workspace_id": ws, "rule_id": rule_id, "version": version})
        return {"rule_id": rule_id, "version": version, "status": new}

    # ------------------------------------------------------------------ graph snapshots
    async def graph_snapshot(self, ws: str, actor: str) -> Tuple[str, UnifiedGraph, bool]:
        await self.ensure_schema()
        g = await load_graph(self.db, ws, self)
        if not g.assets and not g.identity.nodes:
            raise IntelligenceError("This workspace has no assets or collected identities yet; ingest data first", 409)
        digest = await asyncio.to_thread(g.digest)
        ex = await self.db.fetchone("SELECT graph_id FROM rs_graphs WHERE workspace_id=? AND digest=?", (ws, digest))
        if ex:
            return ex["graph_id"], g, True
        blob = await asyncio.to_thread(g.pack)
        gid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO rs_graphs (graph_id,workspace_id,digest,counts,truncated,data,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)", (gid, ws, digest, _j(g.stats()), _j(g.truncated), blob, actor, time.time()))
        await self._audit(actor, "reasoning.graph.snapshot", {"workspace_id": ws, "graph_id": gid, "digest": digest[:16]})
        return gid, g, False

    async def load_stored_graph(self, ws: str, graph_id: str) -> UnifiedGraph:
        r = await self.db.fetchone("SELECT data FROM rs_graphs WHERE workspace_id=? AND graph_id=?", (ws, graph_id))
        if not r:
            raise IntelligenceError("Graph snapshot not found", 404)
        return await asyncio.to_thread(UnifiedGraph.unpack, r["data"])

    # ------------------------------------------------------------------ analysis
    @staticmethod
    def _validate_request(entry: Dict[str, Any], goals: Optional[List[Dict[str, Any]]], limits: Optional[Dict[str, Any]]) -> None:
        if not isinstance(entry, dict) or entry.get("type") not in ENTRY_TYPES:
            raise IntelligenceError(f"entry.type must be one of {list(ENTRY_TYPES)}", 422)
        if entry["type"] == "asset" and not entry.get("id"):
            raise IntelligenceError("entry.id (asset id) is required for an asset entry", 422)
        if entry["type"] == "identity" and not entry.get("key"):
            raise IntelligenceError("entry.key (identity key) is required for an identity entry", 422)
        for gl in goals or []:
            if not isinstance(gl, dict) or gl.get("type") not in GOAL_TYPES:
                raise IntelligenceError(f"goal.type must be one of {list(GOAL_TYPES)}", 422)
        for k, v in (limits or {}).items():
            if k not in eng.DEFAULT_LIMITS or not isinstance(v, (int, float)) or v <= 0:
                raise IntelligenceError(f"limit {k!r} is invalid; allowed: {list(eng.DEFAULT_LIMITS)} (positive numbers)", 422)

    async def analyze_attack_paths(self, ws: str, entry: Dict[str, Any], goals: Optional[List[Dict[str, Any]]], limits: Optional[Dict[str, Any]], actor: str,
                                   graph_id: Optional[str] = None, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        self._validate_request(entry, goals, limits)
        if graph_id:
            g = await self.load_stored_graph(ws, graph_id)
        else:
            graph_id, g, _ = await self.graph_snapshot(ws, actor)
        if entry["type"] == "asset" and entry["id"] not in g.assets:
            raise IntelligenceError("Entry asset not found in this workspace's graph", 404)
        if entry["type"] == "identity" and entry["key"] not in g.identity.nodes:
            raise IntelligenceError("Entry identity not found in this workspace's graph", 404)
        rules = await self.active_rules(ws)
        cancelled = {"v": False}

        def poll() -> bool:
            return cancelled["v"]
        watcher = asyncio.create_task(self._watch(cancel, cancelled)) if cancel else None
        try:
            res = await asyncio.to_thread(eng.discover, g, rules, entry, goals, limits, poll)
        except eng.Cancelled:
            raise TaskCancelled()
        finally:
            if watcher:
                watcher.cancel()
        if cancel is not None and await cancel():
            raise TaskCancelled()
        aid, now = str(uuid.uuid4()), time.time()
        summary = {"paths": len(res["paths"]), "by_status": self._count(res["paths"], lambda p: p["path_status"]), "by_level": self._count(res["paths"], lambda p: p["priority"]["level"]),
                   "truncated": res["truncated"], "nodes_visited": res["nodes_visited"], "elapsed_s": res["elapsed_s"], "entries": res["entries"], "goals": res["goals"], "notes": res["notes"],
                   "not_traversable": res["not_traversable"][:20], "intel_sources": res["intel_sources"], "graph_truncated": res["graph_truncated"], "limits": res["limits"]}
        stored = res["paths"][:MAX_STORED_PATHS]
        async with self.db.transaction():
            await self.db.execute("INSERT INTO rs_analyses (analysis_id,workspace_id,graph_id,entry,goals,limits,ruleset_digest,rule_ids,engine_version,summary,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (aid, ws, graph_id, _j(entry), _j(goals or []), _j(res["limits"]), R.ruleset_digest(rules), _j([[r.rule_id, r.version, r.digest] for r in rules]), res["engine_version"], _j(summary), "completed", actor, now))
            for p in stored:
                await self.db.execute("INSERT INTO rs_paths (workspace_id,analysis_id,path_id,status,level,score,goal_kind,hops,data,review_status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                      (ws, aid, p["path_key"], p["path_status"], p["priority"]["level"], p["priority"]["score"], p["goal"]["kind"], p["hops"], _j(p), "new", now))
        await self._audit(actor, "reasoning.analysis.create", {"workspace_id": ws, "analysis_id": aid, "paths": len(stored)})
        return {"analysis_id": aid, "graph_id": graph_id, **summary}

    @staticmethod
    async def _watch(cancel: Callable, flag: Dict[str, bool]) -> None:
        while True:
            await asyncio.sleep(0.5)
            if await cancel():
                flag["v"] = True
                return

    @staticmethod
    def _count(paths: List[Dict[str, Any]], key: Callable) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for p in paths:
            out[key(p)] = out.get(key(p), 0) + 1
        return out

    async def list_analyses(self, ws: str, limit: int = 25) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT analysis_id, graph_id, entry, ruleset_digest, engine_version, summary, status, created_by, created_at FROM rs_analyses WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?", (ws, max(1, min(limit, 100))))
        return [{**r, "entry": _l(r["entry"]), "summary": _l(r["summary"])} for r in rows]

    async def get_analysis(self, ws: str, analysis_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM rs_analyses WHERE workspace_id=? AND analysis_id=?", (ws, analysis_id))
        if not r:
            raise IntelligenceError("Analysis not found", 404)
        return {**r, "entry": _l(r["entry"]), "goals": _l(r["goals"]), "limits": _l(r["limits"]), "rule_ids": _l(r["rule_ids"]), "summary": _l(r["summary"])}

    async def list_paths(self, ws: str, analysis_id: str, status: Optional[str] = None, level: Optional[str] = None, review_status: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.get_analysis(ws, analysis_id)
        sql, p = "FROM rs_paths WHERE workspace_id=? AND analysis_id=?", [ws, analysis_id]
        for col, v in (("status", status), ("level", level), ("review_status", review_status)):
            if v:
                sql += f" AND {col}=?"; p.append(v)
        total = (await self.db.fetchone("SELECT COUNT(*) AS c " + sql, tuple(p)))["c"]
        rows = await self.db.fetchall("SELECT path_id, status, level, score, goal_kind, hops, review_status, data " + sql + " ORDER BY score DESC, hops, path_id LIMIT ? OFFSET ?", tuple(p) + (max(1, min(limit, 200)), max(0, offset)))
        items = []
        for r in rows:
            d = json.loads(r["data"])
            items.append({"path_id": r["path_id"], "status": r["status"], "level": r["level"], "score": r["score"], "goal_kind": r["goal_kind"], "hops": r["hops"], "review_status": r["review_status"],
                          "entry": d["entry"]["label"], "goal": d["goal"]["label"], "assessment": d["assessment"], "steps": [s["label"] for s in d["steps"]]})
        return {"total": total, "items": items}

    async def get_path(self, ws: str, analysis_id: str, path_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data, review_status FROM rs_paths WHERE workspace_id=? AND analysis_id=? AND path_id=?", (ws, analysis_id, path_id))
        if not r:
            raise IntelligenceError("Path not found", 404)
        h = await self.db.fetchall("SELECT event, detail, actor, created_at FROM rs_path_history WHERE workspace_id=? AND analysis_id=? AND path_id=? ORDER BY created_at, history_id", (ws, analysis_id, path_id))
        return {**json.loads(r["data"]), "review_status": r["review_status"], "history": [{**x, "detail": _l(x["detail"])} for x in h]}

    async def path_evidence(self, ws: str, analysis_id: str, path_id: str) -> Dict[str, Any]:
        analysis = await self.get_analysis(ws, analysis_id)
        path = await self.get_path(ws, analysis_id, path_id)
        history = path.pop("history")
        return {
            "schema_version": 1,
            "workspace_id": ws,
            "analysis_id": analysis_id,
            "path_id": path_id,
            "graph_id": analysis["graph_id"],
            "ruleset_digest": analysis["ruleset_digest"],
            "engine_version": analysis["engine_version"],
            "path": path,
            "timeline": history,
        }

    async def path_report(self, ws: str, analysis_id: str, path_id: str) -> Dict[str, Any]:
        evidence = await self.path_evidence(ws, analysis_id, path_id)
        path = evidence["path"]
        return {
            "schema_version": 1,
            "analysis_id": analysis_id,
            "path_id": path_id,
            "graph_id": evidence["graph_id"],
            "evidence_path": (
                f"/api/v1/reasoning/analyses/{quote(analysis_id, safe='')}/paths/"
                f"{quote(path_id, safe='')}/evidence?{urlencode({'workspace_id': ws})}"
            ),
            "workspace_id": ws,
            "executive_summary": {
                "objective": path["goal"]["label"],
                "assessment_status": path["path_status"],
                "review_status": path["review_status"],
                "priority": path["priority"]["level"],
                "evidence_confidence": path["assessment"]["evidence_confidence"],
                "potential_impact": path["impact"],
            },
            "technical_findings": {
                "steps": path["steps"],
                "assessment": path["assessment"],
                "priority": path["priority"],
                "timeline": evidence["timeline"],
                "engine_version": evidence["engine_version"],
                "ruleset_digest": evidence["ruleset_digest"],
            },
        }

    async def export_path(self, ws: str, analysis_id: str, path_id: str, actor: str,
                          kind: Literal["evidence", "report"]) -> Tuple[bytes, bytes]:
        load = {"evidence": self.path_evidence, "report": self.path_report}[kind]
        data = await load(ws, analysis_id, path_id)
        content = json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        digest = hashlib.sha256(content)
        await self.db.add_audit(actor, "reasoning.path.export", {
            "workspace_id": ws,
            "analysis_id": analysis_id,
            "path_id": path_id,
            "kind": kind,
            "sha256": digest.hexdigest(),
            "size_bytes": len(content),
        })
        return content, digest.digest()

    async def review_path(self, ws: str, analysis_id: str, path_id: str, status: str, comment: Optional[str], actor: str) -> Dict[str, Any]:
        await self.get_path(ws, analysis_id, path_id)
        if status not in REVIEW_STATUSES:
            raise IntelligenceError(f"status must be one of {list(REVIEW_STATUSES)}", 422)
        if status in ("dismissed", "accepted_risk") and not (comment or "").strip():
            raise IntelligenceError("A comment is required to dismiss a path or accept its risk", 422)
        await self.db.execute("UPDATE rs_paths SET review_status=? WHERE workspace_id=? AND analysis_id=? AND path_id=?", (status, ws, analysis_id, path_id))
        await self._history(ws, analysis_id, path_id, "review", {"status": status, "comment": (comment or "")[:1000]}, actor)
        await self._audit(actor, "reasoning.path.review", {"workspace_id": ws, "analysis_id": analysis_id, "path_id": path_id, "status": status})
        return {"path_id": path_id, "review_status": status}

    async def _history(self, ws: str, aid: str, pid: str, event: str, detail: Dict[str, Any], actor: str) -> None:
        await self.db.execute("INSERT INTO rs_path_history (history_id,workspace_id,analysis_id,path_id,event,detail,actor,created_at) VALUES (?,?,?,?,?,?,?,?)", (str(uuid.uuid4()), ws, aid, pid, event, _j(detail), actor, time.time()))

    # ------------------------------------------------------------------ reproducibility and freshness
    async def reproduce(self, ws: str, analysis_id: str, actor: str) -> Dict[str, Any]:
        """Re-run an analysis from its STORED graph snapshot, rule versions and parameters; report whether the paths are identical."""
        a = await self.get_analysis(ws, analysis_id)
        g = await self.load_stored_graph(ws, a["graph_id"])
        rules, missing = await self._rules_for(ws, a["rule_ids"])
        if missing:
            raise IntelligenceError(f"cannot reproduce exactly: rule version(s) no longer available or changed: {missing}", 409)
        res = await asyncio.to_thread(eng.discover, g, rules, a["entry"], a["goals"], a["limits"])
        old = {r["path_id"]: (r["score"], r["status"]) for r in await self.db.fetchall("SELECT path_id, score, status FROM rs_paths WHERE workspace_id=? AND analysis_id=?", (ws, analysis_id))}
        new = {p["path_key"]: (p["priority"]["score"], p["path_status"]) for p in res["paths"][:MAX_STORED_PATHS]}
        out = {"identical": old == new, "paths_stored": len(old), "paths_recomputed": len(new), "only_stored": sorted(set(old) - set(new)), "only_recomputed": sorted(set(new) - set(old)),
               "changed": sorted(k for k in set(old) & set(new) if old[k] != new[k]), "graph_digest_verified": True, "ruleset_digest": R.ruleset_digest(rules)}
        await self._audit(actor, "reasoning.analysis.reproduce", {"workspace_id": ws, "analysis_id": analysis_id, "identical": out["identical"]})
        return out

    async def _rules_for(self, ws: str, rule_ids: List[List[Any]]) -> Tuple[List[R.Rule], List[str]]:
        base = {r.rule_id: r for r in R.baseline_rules()}
        rules, missing = [], []
        for rid, ver, dig in rule_ids:
            if rid in base:
                if base[rid].digest == dig:
                    rules.append(base[rid])
                else:
                    missing.append(f"{rid}@{ver} (baseline pack changed)")
                continue
            row = await self.db.fetchone("SELECT definition, digest FROM rs_rules WHERE workspace_id=? AND rule_id=? AND version=?", (ws, rid, ver))
            if row and row["digest"] == dig:
                rules.append(R.validate_rule(json.loads(row["definition"])))
            else:
                missing.append(f"{rid}@{ver}")
        return rules, missing

    async def reverify(self, ws: str, analysis_id: str, actor: str) -> Dict[str, Any]:
        """Check stored paths against the CURRENT workspace data. Nothing is deleted or rewritten: stale/contradicted steps are recorded as history events."""
        await self.get_analysis(ws, analysis_id)
        g = await load_graph(self.db, ws, self)
        rows = await self.db.fetchall("SELECT path_id, data FROM rs_paths WHERE workspace_id=? AND analysis_id=?", (ws, analysis_id))
        checked = await asyncio.to_thread(eng.reverify, [json.loads(r["data"]) for r in rows], g)
        stale = 0
        for c in checked:
            if c["stale"]:
                stale += 1
                await self._history(ws, analysis_id, c["path_key"], "reverified_changed", {"changes": c["changed"]}, actor)
        await self._audit(actor, "reasoning.analysis.reverify", {"workspace_id": ws, "analysis_id": analysis_id, "stale": stale})
        return {"checked": len(checked), "stale": stale, "changes": [c for c in checked if c["stale"]][:100]}

    # ------------------------------------------------------------------ what-if and remediation
    async def _base(self, ws: str, analysis_id: str) -> Tuple[Dict[str, Any], UnifiedGraph, List[R.Rule], Dict[str, Any]]:
        a = await self.get_analysis(ws, analysis_id)
        g = await self.load_stored_graph(ws, a["graph_id"])
        rules, missing = await self._rules_for(ws, a["rule_ids"])
        if missing:
            raise IntelligenceError(f"cannot evaluate against the original rule set: {missing}", 409)
        paths = [json.loads(r["data"]) for r in await self.db.fetchall("SELECT data FROM rs_paths WHERE workspace_id=? AND analysis_id=? ORDER BY score DESC", (ws, analysis_id))]
        return a, g, rules, {"paths": paths}

    async def simulate_whatif(self, ws: str, analysis_id: str, changes: List[Dict[str, Any]], actor: str, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        if not changes or len(changes) > MAX_CHANGES:
            raise IntelligenceError(f"changes must contain 1-{MAX_CHANGES} items", 422)
        a, g, rules, base = await self._base(ws, analysis_id)
        res = await asyncio.to_thread(rem.simulate_changes, g, rules, base, changes, a["entry"], a["goals"], a["limits"])
        await self._check(cancel)
        sid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO rs_simulations (sim_id,workspace_id,analysis_id,changes,result,created_by,created_at) VALUES (?,?,?,?,?,?,?)", (sid, ws, analysis_id, _j(changes), _j(res), actor, time.time()))
        await self._audit(actor, "reasoning.simulate", {"workspace_id": ws, "analysis_id": analysis_id, "sim_id": sid, "changes": len(changes)})
        return {"sim_id": sid, **res}

    async def remediation_plan(self, ws: str, analysis_id: str, actor: str, cancel: Optional[Callable] = None) -> Dict[str, Any]:
        a, g, rules, base = await self._base(ws, analysis_id)
        res = await asyncio.to_thread(rem.build_plan, g, rules, base, a["entry"], a["goals"], a["limits"])
        await self._check(cancel)
        pid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO rs_plans (plan_id,workspace_id,analysis_id,result,created_by,created_at) VALUES (?,?,?,?,?,?)", (pid, ws, analysis_id, _j(res), actor, time.time()))
        await self._audit(actor, "reasoning.plan", {"workspace_id": ws, "analysis_id": analysis_id, "plan_id": pid})
        return {"plan_id": pid, **res}

    async def overview(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        last = await self.list_analyses(ws, 1)
        n = (await self.db.fetchone("SELECT COUNT(*) AS c FROM rs_analyses WHERE workspace_id=?", (ws,)))["c"]
        return {"analyses": n, "latest": last[0] if last else None, "rules": {"baseline": len(R.baseline_rules()), "workspace_approved": len(await self.active_rules(ws)) - len(R.baseline_rules())},
                "engine_version": eng.ENGINE_VERSION, "priority_version": eng.PRIORITY_VERSION}

    # ------------------------------------------------------------------ background tasks
    async def _execute(self, kind: str, ws: str, params: Dict[str, Any], actor: str, cancel) -> Dict[str, Any]:
        if kind == "reason_analyze":
            return await self.analyze_attack_paths(ws, params.get("entry") or {"type": "external"}, params.get("goals"), params.get("limits"), actor, params.get("graph_id"), cancel)
        if kind == "reason_plan":
            return await self.remediation_plan(ws, params["analysis_id"], actor, cancel)
        if kind == "reason_simulate":
            return await self.simulate_whatif(ws, params["analysis_id"], params["changes"], actor, cancel)
        return await super()._execute(kind, ws, params, actor, cancel)
