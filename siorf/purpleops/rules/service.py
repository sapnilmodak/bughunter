"""Detection rule registry and lifecycle.

DRAFT -> VALIDATING -> REVIEW_REQUIRED -> APPROVED -> TESTED -> DEPLOYMENT_APPROVED -> DEPLOYED -> MONITORING -> DEPRECATED -> ARCHIVED

Content is immutable per version; any change (including a rollback) is a new version that starts again at DRAFT. The author of a version cannot approve it. This platform does NOT push rules to
security products: DEPLOYED is an attestation by a person, and MONITORING is reached only when telemetry shows the rule firing on that control (independent verification)."""
from __future__ import annotations

import asyncio
import difflib
import hashlib
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase
from siorf.purpleops.metrics import PMET
from siorf.purpleops.rules.engines import CASE_KINDS, FORMATS, QUERY_LANGUAGE, TECH, EngineUnavailable, RuleError, engine_for

STATES = ("draft", "validating", "review_required", "approved", "tested", "deployment_approved", "deployed", "monitoring", "deprecated", "archived")
SEVERITIES = ("info", "low", "medium", "high", "critical")
EDITABLE = ("name", "description", "severity", "source", "license", "owner")
LISTS = ("platforms", "required_telemetry", "techniques")


class RuleService(PXBase):
    def __init__(self, db: Any, attack: Any = None, mappings: Any = None, engines: Any = None, **kw: Any):
        super().__init__(db, **kw)
        self.attack, self.mappings = attack, mappings
        self._engines = engines or {}
        self.query_runner: Any = None       # async (ws, actor, connector_id, language, query, since, until) -> number of matches

    def engine(self, fmt: str):
        return self._engines.get(fmt) or engine_for(fmt)

    # ------------------------------------------------------------------ helpers
    async def row(self, ws: str, rule_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_rules WHERE workspace_id=? AND rule_id=?", (ws, rule_id))
        if not r:
            raise _err("detection rule not found", 404)
        return r

    async def version_row(self, ws: str, rule_id: str, version: int) -> Dict[str, Any]:
        v = await self.db.fetchone("SELECT * FROM px_rule_versions WHERE workspace_id=? AND rule_id=? AND version=?", (ws, rule_id, version))
        if not v:
            raise _err("rule version not found", 404)
        return v

    async def _event(self, ws: str, rule_id: str, version: int, actor: str, action: str, detail: str = "") -> None:
        await self.db.execute("INSERT INTO px_rule_events (event_id,workspace_id,rule_id,version,actor,action,detail,occurred_at) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, rule_id, version, actor, action, detail[:1000], self._now()))

    async def record_cve_mapping(self, ws: str, actor: Actor, rule_id: str, cve_id: str, linked: bool) -> Dict[str, Any]:
        rule = await self.row(ws, rule_id)
        await self._event(ws, rule_id, rule["current_version"], actor.user_id,
                          "cve_linked" if linked else "cve_unlinked", cve_id)
        return {"rule_id": rule_id, "cve_id": cve_id, "linked": linked}

    async def cve_mappings(self, ws: str, cve_id: str, limit: int, offset: int) -> List[Dict[str, Any]]:
        return await self.db.fetchall(
            """WITH mapping AS (
                 SELECT rule_id, action, version, occurred_at,
                        ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY occurred_at DESC, event_id DESC) AS rank
                 FROM px_rule_events
                 WHERE workspace_id=? AND detail=? AND action IN ('cve_linked', 'cve_unlinked')
               )
               SELECT r.rule_id, r.name, r.format, r.lifecycle, r.current_version,
                      m.version AS mapped_version, m.occurred_at AS mapped_at
               FROM mapping m JOIN px_rules r ON r.rule_id=m.rule_id
               WHERE r.workspace_id=? AND m.rank=1 AND m.action='cve_linked'
               ORDER BY m.occurred_at DESC, r.rule_id
               LIMIT ? OFFSET ?""",
            (ws, cve_id, ws, limit, offset),
        )

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        for k in LISTS:
            out[k] = self.jl(r[k], [])
        out["last_test_passed"] = None if r["last_test_passed"] is None else bool(r["last_test_passed"])
        return out

    async def _move(self, ws: str, r: Dict[str, Any], state: str, **extra: Any) -> None:
        cols = {"lifecycle": state, "updated_at": self._now(), **extra}
        res = await self.db.execute(f"UPDATE px_rules SET {', '.join(k + '=?' for k in cols)}, row_version=row_version+1 WHERE workspace_id=? AND rule_id=? AND row_version=?",
                                    (*cols.values(), ws, r["rule_id"], r["row_version"]))
        if res.rowcount != 1:
            raise _err("the rule was changed by someone else; reload it", 409)

    def _meta(self, data: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k in EDITABLE:
            if data.get(k) is not None:
                out[k] = str(data[k]).strip()[:4000 if k == "description" else 200]
        for k in LISTS:
            if data.get(k) is not None:
                if not isinstance(data[k], list) or len(data[k]) > 50:
                    raise _err(f"{k} must be a list of at most 50 entries", 422)
                out[k] = sorted({str(x).strip()[:80] for x in data[k] if str(x).strip()})
        if out.get("severity") and out["severity"] not in SEVERITIES:
            raise _err(f"severity must be one of {list(SEVERITIES)}", 422)
        if any(not TECH.match(t) for t in out.get("techniques", [])):
            raise _err("techniques must look like T1234 or T1234.001", 422)
        return out

    # ------------------------------------------------------------------ registry
    async def create(self, ws: str, actor: Actor, name: str, fmt: str, content: str, meta: Optional[Dict[str, Any]] = None, source: str = "manual", ai: bool = False) -> Dict[str, Any]:
        await self.ensure_schema()
        name = (name or "").strip()
        if not name or len(name) > 200:
            raise _err("name is required (max 200 characters)", 422)
        if fmt not in FORMATS:
            raise _err(f"format must be one of {list(FORMATS)}", 422)
        if not (content or "").strip() or len(content.encode()) > 100_000:
            raise _err("content is required and at most 100 KB", 422)
        m = self._meta(meta or {})
        rid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute("INSERT INTO px_rules (rule_id,workspace_id,name,description,format,current_version,lifecycle,owner,severity,source,license,platforms,required_telemetry,techniques,ai_generated,validation_status,review_status,deployment_status,created_by,created_at,updated_at) "
                                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (rid, ws, name, m.get("description"), fmt, 1, "draft", m.get("owner") or actor.user_id, m.get("severity", "medium"), m.get("source") or source, m.get("license"),
                                   *(self.js(m.get(k, [])) for k in LISTS), 1 if ai else 0, "not_validated", "not_reviewed", "not_deployed", actor.user_id, now, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a rule with this name already exists", 409)
            raise
        await self._add_version(ws, rid, 1, content, actor.user_id, "created")
        return await self.get(ws, rid)

    async def _add_version(self, ws: str, rid: str, version: int, content: str, author: str, note: str) -> None:
        await self.db.execute("INSERT INTO px_rule_versions (version_id,workspace_id,rule_id,version,content,content_sha256,change_note,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, rid, version, content, hashlib.sha256(content.encode()).hexdigest(), note[:500], author, self._now()))
        await self._event(ws, rid, version, author, "version_created", note)

    async def get(self, ws: str, rule_id: str) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        v = await self.version_row(ws, rule_id, r["current_version"])
        out = self._out(r)
        out.update(content=v["content"], content_sha256=v["content_sha256"], version_author=v["created_by"], validation=self.jl(v["validation"], None))
        out["history"] = await self.db.fetchall("SELECT version, actor, action, detail, occurred_at FROM px_rule_events WHERE workspace_id=? AND rule_id=? ORDER BY occurred_at DESC LIMIT 200", (ws, rule_id))
        out["deployments"] = await self.db.fetchall("SELECT * FROM px_rule_deployments WHERE workspace_id=? AND rule_id=? ORDER BY requested_at DESC LIMIT 50", (ws, rule_id))
        return out

    async def list(self, ws: str, fmt: Optional[str] = None, lifecycle: Optional[str] = None, q: Optional[str] = None, technique: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, val in (("format", fmt), ("lifecycle", lifecycle)):
            if val:
                where += f" AND {col}=?"
                p.append(val)
        if q:
            where += " AND LOWER(name) LIKE ?"
            p.append(f"%{q.lower()[:100]}%")
        if technique:
            where += " AND techniques LIKE ?"
            p.append(f'%"{technique[:12]}"%')
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_rules WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_rules WHERE {where} ORDER BY updated_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def versions(self, ws: str, rule_id: str) -> Dict[str, Any]:
        await self.row(ws, rule_id)
        rows = await self.db.fetchall("SELECT version, content, content_sha256, change_note, created_by, created_at, validated_at, reviewed_by, review_decision, review_note, reviewed_at FROM px_rule_versions WHERE workspace_id=? AND rule_id=? ORDER BY version DESC", (ws, rule_id))
        return {"items": rows, "total": len(rows)}

    async def compare(self, ws: str, rule_id: str, a: int, b: int) -> Dict[str, Any]:
        await self.row(ws, rule_id)
        va, vb = await self.version_row(ws, rule_id, a), await self.version_row(ws, rule_id, b)
        diff = list(difflib.unified_diff(va["content"].splitlines(), vb["content"].splitlines(), f"v{a}", f"v{b}", lineterm=""))
        return {"from": a, "to": b, "identical": va["content_sha256"] == vb["content_sha256"], "diff": diff[:5000]}

    async def update_metadata(self, ws: str, actor: Actor, rule_id: str, data: Dict[str, Any], row_version: int) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        m = self._meta(data)
        if not m:
            raise _err("nothing to update", 422)
        if any(k in m and not m[k] for k in ("name", "owner")):
            raise _err("name and owner cannot be empty", 422)
        if r["row_version"] != row_version:
            raise _err("the rule was changed by someone else; reload it", 409)
        await self._move(ws, r, r["lifecycle"], **{k: self.js(v) if k in LISTS else v for k, v in m.items()})
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "metadata_updated", ", ".join(sorted(m)))
        return await self.get(ws, rule_id)

    async def new_version(self, ws: str, actor: Actor, rule_id: str, content: str, note: str, row_version: int) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if r["row_version"] != row_version:
            raise _err("the rule was changed by someone else; reload it", 409)
        if r["lifecycle"] == "archived":
            raise _err("an archived rule cannot be changed", 409)
        if not (content or "").strip() or len(content.encode()) > 100_000:
            raise _err("content is required and at most 100 KB", 422)
        v = r["current_version"] + 1
        await self._move(ws, r, "draft", current_version=v, validation_status="not_validated", review_status="not_reviewed", last_test_id=None, last_test_passed=None)
        await self._add_version(ws, rule_id, v, content, actor.user_id, note or "updated")
        return await self.get(ws, rule_id)

    async def rollback(self, ws: str, actor: Actor, rule_id: str, to_version: int, row_version: int) -> Dict[str, Any]:
        old = await self.version_row(ws, rule_id, to_version)
        return await self.new_version(ws, actor, rule_id, old["content"], f"rollback to version {to_version}", row_version)

    # ------------------------------------------------------------------ validation, review, tests
    async def validate(self, ws: str, actor: Actor, rule_id: str, connector_check: Any = None) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if r["lifecycle"] not in ("draft", "review_required"):
            raise _err(f"a rule in state '{r['lifecycle']}' cannot be validated again; create a new version", 409)
        v = await self.version_row(ws, rule_id, r["current_version"])
        try:
            if r["format"] in QUERY_LANGUAGE and connector_check is not None:
                report = await connector_check(v["content"])
            else:
                report = await asyncio.to_thread(self.engine(r["format"]).compile, v["content"])
            result = {"valid": True, **report}
        except EngineUnavailable as exc:
            PMET.inc("rules", r["format"], "compile", "unavailable")
            await self._event(ws, rule_id, r["current_version"], actor.user_id, "validation_unavailable", str(exc))
            raise _err(f"cannot validate: {exc}", 503)
        except RuleError as exc:
            result = {"valid": False, "error": str(exc)}
        PMET.inc("rules", r["format"], "compile", "ok" if result["valid"] else "failed")
        await self.db.execute("UPDATE px_rule_versions SET validation=?, validated_at=? WHERE version_id=?", (self.js(result), self._now(), v["version_id"]))
        extra: Dict[str, Any] = {"validation_status": "valid" if result["valid"] else "invalid"}
        techniques = result.get("metadata", {}).get("techniques") or []
        if result["valid"] and techniques:
            extra["techniques"] = self.js(sorted(set(self.jl(r["techniques"], [])) | set(techniques)))
        await self._move(ws, r, "review_required" if result["valid"] else "draft", **extra)
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "validated" if result["valid"] else "validation_failed", result.get("error", ""))
        if result["valid"] and self.mappings and techniques:
            result["mapping_suggestions"] = await self._suggest_mappings(ws, actor, rule_id, techniques)
        return {"rule_id": rule_id, "version": r["current_version"], **result}

    async def _suggest_mappings(self, ws: str, actor: Actor, rule_id: str, techniques: List[str]) -> List[Dict[str, str]]:
        out = []
        for t in techniques[:20]:
            try:
                await self.mappings.create(ws, actor, "detection_rule", rule_id, t, source="rule_metadata", methodology="tag in the rule's own metadata", confidence="low")
                out.append({"technique_id": t, "result": "suggested"})
            except Exception as exc:
                out.append({"technique_id": t, "result": str(exc)[:200]})
        return out

    async def review(self, ws: str, actor: Actor, rule_id: str, decision: str, note: str = "") -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if r["lifecycle"] != "review_required":
            raise _err("only a validated rule waiting for review can be reviewed", 409)
        if decision not in ("approve", "reject"):
            raise _err("decision must be approve or reject", 422)
        v = await self.version_row(ws, rule_id, r["current_version"])
        if actor.user_id == v["created_by"]:
            raise _err("the author of a version cannot review it", 403)
        if decision == "reject" and not note.strip():
            raise _err("a reason is required to reject", 422)
        extra: Dict[str, Any] = {"review_status": "approved" if decision == "approve" else "rejected"}
        if decision == "approve":
            extra["approved_version"] = r["current_version"]
        await self._move(ws, r, "approved" if decision == "approve" else "draft", **extra)
        await self.db.execute("UPDATE px_rule_versions SET reviewed_by=?, review_decision=?, review_note=?, reviewed_at=? WHERE version_id=?", (actor.user_id, decision, note[:1000], self._now(), v["version_id"]))
        await self._event(ws, rule_id, r["current_version"], actor.user_id, f"review_{decision}", note)
        return await self.get(ws, rule_id)

    async def add_case(self, ws: str, actor: Actor, rule_id: str, name: str, expect: str, kind: str, data: Any) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if expect not in ("match", "no_match"):
            raise _err("expect must be match or no_match", 422)
        if kind not in CASE_KINDS[r["format"]]:
            raise _err(f"a {r['format']} rule takes cases of kind {list(CASE_KINDS[r['format']])}", 422)
        blob = self.js(data)
        if kind == "query_window" and not (isinstance(data, dict) and set(data) == {"connector_id", "since", "until"} and all(isinstance(data[k], (int, float)) for k in ("since", "until"))):
            raise _err("a query_window case holds connector_id, since and until (a window of recorded data)", 422)
        if not (name or "").strip() or len(blob) > 7_000_000:
            raise _err("name is required and the case data is limited to about 5 MB", 422)
        if (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_rule_cases WHERE rule_id=? AND removed_at IS NULL", (rule_id,)))["n"] >= 50:
            raise _err("at most 50 test cases per rule", 422)
        cid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO px_rule_cases (case_id,workspace_id,rule_id,name,expect,kind,data,data_sha256,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (cid, ws, rule_id, name.strip()[:200], expect, kind, blob, hashlib.sha256(blob.encode()).hexdigest(), actor.user_id, self._now()))
        return {"case_id": cid, "rule_id": rule_id, "name": name.strip()[:200], "expect": expect, "kind": kind}

    async def cases(self, ws: str, rule_id: str, include_data: bool = False) -> Dict[str, Any]:
        await self.row(ws, rule_id)
        rows = await self.db.fetchall("SELECT * FROM px_rule_cases WHERE workspace_id=? AND rule_id=? AND removed_at IS NULL ORDER BY created_at, case_id", (ws, rule_id))
        items = [{k: r[k] for k in ("case_id", "name", "expect", "kind", "data_sha256", "created_by", "created_at")} | ({"data": self.jl(r["data"], None)} if include_data else {}) for r in rows]
        return {"items": items, "total": len(items)}

    async def remove_case(self, ws: str, actor: Actor, rule_id: str, case_id: str) -> Dict[str, Any]:
        res = await self.db.execute("UPDATE px_rule_cases SET removed_at=? WHERE workspace_id=? AND rule_id=? AND case_id=? AND removed_at IS NULL", (self._now(), ws, rule_id, case_id))
        if res.rowcount != 1:
            raise _err("test case not found", 404)
        r = await self.row(ws, rule_id)
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "test_case_removed", case_id)
        return {"case_id": case_id, "removed": True}

    async def run_tests(self, ws: str, actor: Actor, rule_id: str) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if r["validation_status"] != "valid":
            raise _err("validate the rule before testing it", 409)
        if r["lifecycle"] in ("deprecated", "archived"):
            raise _err("this rule is retired", 409)
        v = await self.version_row(ws, rule_id, r["current_version"])
        cases = await self.db.fetchall("SELECT * FROM px_rule_cases WHERE workspace_id=? AND rule_id=? AND removed_at IS NULL ORDER BY created_at, case_id", (ws, rule_id))
        if not cases:
            raise _err("the rule has no test cases", 409)
        engine, results = self.engine(r["format"]), []
        for c in cases:
            try:
                data = self.jl(c["data"], None)
                if c["kind"] == "query_window":                                  # read-only search of the recorded window on the real SIEM
                    if self.query_runner is None:
                        raise EngineUnavailable("no connector service is available")
                    n = await self.query_runner(ws, actor, data["connector_id"], QUERY_LANGUAGE[r["format"]], v["content"], data["since"], data["until"])
                    res = {"matched": n > 0, "matches": n, "connector_id": data["connector_id"], "window": [data["since"], data["until"]]}
                else:
                    res = await asyncio.to_thread(engine.test, v["content"], {"kind": c["kind"], "data": data})
                ok = res["matched"] == (c["expect"] == "match")
                results.append({"case_id": c["case_id"], "name": c["name"], "expect": c["expect"], "passed": ok, "detail": res})
            except EngineUnavailable as exc:
                raise _err(f"cannot test: {exc}", 503)
            except RuleError as exc:
                results.append({"case_id": c["case_id"], "name": c["name"], "expect": c["expect"], "passed": False, "error": str(exc)})
        both = {c["expect"] for c in cases} == {"match", "no_match"}
        passed = both and all(x["passed"] for x in results)
        run_id = str(uuid.uuid4())
        version_text = await asyncio.to_thread(engine.version)
        await self.db.execute("INSERT INTO px_rule_test_runs (run_id,workspace_id,rule_id,version,passed,has_positive_and_negative,results,engine,run_by,run_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (run_id, ws, rule_id, r["current_version"], 1 if passed else 0, 1 if both else 0, self.js(results), version_text, actor.user_id, self._now()))
        PMET.inc("rules", r["format"], "test", "passed" if passed else "failed")
        state = r["lifecycle"]
        if state == "approved" and passed:
            state = "tested"
        elif state == "tested" and not passed:
            state = "approved"
        await self._move(ws, r, state, last_test_id=run_id, last_test_passed=1 if passed else 0)
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "tests_passed" if passed else "tests_failed", "" if both else "needs at least one match and one no_match case")
        return {"run_id": run_id, "version": r["current_version"], "passed": passed, "has_positive_and_negative": both, "lifecycle": state, "engine": version_text, "results": results}

    async def test_runs(self, ws: str, rule_id: str, limit: int = 50) -> Dict[str, Any]:
        await self.row(ws, rule_id)
        rows = await self.db.fetchall(f"SELECT * FROM px_rule_test_runs WHERE workspace_id=? AND rule_id=? ORDER BY run_at DESC LIMIT {self.page(limit, 0)[0]}", (ws, rule_id))
        return {"items": [{**{k: v for k, v in x.items() if k != "workspace_id"}, "results": self.jl(x["results"], []), "passed": bool(x["passed"])} for x in rows]}

    # ------------------------------------------------------------------ deployment (attested, then verified from telemetry)
    async def approve_deployment(self, ws: str, actor: Actor, rule_id: str, control_id: str, note: str = "") -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        if r["lifecycle"] not in ("tested", "deployed", "monitoring"):
            raise _err("only a rule whose current version passed its tests can be approved for deployment", 409)
        if r["last_test_passed"] != 1:
            raise _err("the current version has no passing test run", 409)
        v = await self.version_row(ws, rule_id, r["current_version"])
        if actor.user_id == v["created_by"]:
            raise _err("the author of a version cannot authorize its deployment", 403)
        if not await self.db.fetchone("SELECT 1 AS x FROM px_controls WHERE workspace_id=? AND control_id=? AND active=1", (ws, control_id)):
            raise _err("security control not found", 404)
        did = str(uuid.uuid4())
        await self._move(ws, r, "deployment_approved")
        await self.db.execute("INSERT INTO px_rule_deployments (deployment_id,workspace_id,rule_id,version,control_id,status,note,requested_by,requested_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (did, ws, rule_id, r["current_version"], control_id, "approved", note[:1000], actor.user_id, self._now()))
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "deployment_approved", control_id)
        return await self.get(ws, rule_id)

    async def _deployment(self, ws: str, rule_id: str, deployment_id: str) -> Dict[str, Any]:
        d = await self.db.fetchone("SELECT * FROM px_rule_deployments WHERE workspace_id=? AND rule_id=? AND deployment_id=?", (ws, rule_id, deployment_id))
        if not d:
            raise _err("deployment not found", 404)
        return d

    async def attest_deployment(self, ws: str, actor: Actor, rule_id: str, deployment_id: str, external_rule_id: str, note: str) -> Dict[str, Any]:
        r, d = await self.row(ws, rule_id), await self._deployment(ws, rule_id, deployment_id)
        if r["lifecycle"] != "deployment_approved" or d["status"] != "approved" or d["version"] != r["current_version"]:
            raise _err("this deployment is not approved for the current version", 409)
        if not external_rule_id.strip() or not note.strip():
            raise _err("the rule's id in the target product and a note are required", 422)
        await self._move(ws, r, "deployed", deployment_status="attested_unverified", deployed_version=r["current_version"])
        await self.db.execute("UPDATE px_rule_deployments SET status='attested_unverified', external_rule_id=?, attested_by=?, attested_at=?, note=? WHERE deployment_id=?",
                              (external_rule_id.strip()[:200], actor.user_id, self._now(), note[:1000], deployment_id))
        await self._event(ws, rule_id, r["current_version"], actor.user_id, "deployment_attested", note)
        return await self.get(ws, rule_id)

    async def verify_deployment(self, ws: str, actor: Actor, rule_id: str, deployment_id: str) -> Dict[str, Any]:
        """Looks for telemetry from the target control that names the deployed rule, received after the attestation. Absence of such events does not prove the rule is inactive."""
        r, d = await self.row(ws, rule_id), await self._deployment(ws, rule_id, deployment_id)
        if d["status"] not in ("attested_unverified", "verified") or r["deployed_version"] != d["version"]:
            raise _err("only the currently attested deployment can be verified", 409)
        hits = await self.db.fetchall("SELECT event_id, event_time FROM px_events WHERE workspace_id=? AND control_id=? AND rule_ref=? AND ingested_at>=? ORDER BY event_time DESC LIMIT 20",
                                      (ws, d["control_id"], d["external_rule_id"], d["attested_at"]))
        if not hits:
            return {"verified": False, "status": d["status"], "reason": "no event from this control has referenced the rule since the attestation; this does not prove the rule is inactive"}
        evidence = {"event_ids": [h["event_id"] for h in hits], "latest_event_time": hits[0]["event_time"]}
        await self.db.execute("UPDATE px_rule_deployments SET status='verified', verification=?, verified_at=? WHERE deployment_id=?", (self.js(evidence), self._now(), deployment_id))
        if r["lifecycle"] == "deployed":
            await self._move(ws, r, "monitoring", deployment_status="verified")
        await self._event(ws, rule_id, d["version"], actor.user_id, "deployment_verified", f"{len(hits)} events")
        return {"verified": True, "status": "verified", "evidence": evidence}

    async def retire(self, ws: str, actor: Actor, rule_id: str, state: str, reason: str) -> Dict[str, Any]:
        r = await self.row(ws, rule_id)
        allowed = {"deprecated": [s for s in STATES if s not in ("deprecated", "archived")], "archived": ["deprecated", "draft"]}
        if state not in allowed or r["lifecycle"] not in allowed[state]:
            raise _err(f"cannot move from '{r['lifecycle']}' to '{state}'", 409)
        if not reason.strip():
            raise _err("a reason is required", 422)
        await self._move(ws, r, state)
        await self._event(ws, rule_id, r["current_version"], actor.user_id, state, reason)
        return await self.get(ws, rule_id)
