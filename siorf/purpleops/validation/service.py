"""Scenario registry, purple team campaign profiles (extending Phase 4A campaigns) and validations.

A validation snapshots the APPROVED scenario version it uses, so expected outcomes cannot be changed after the fact. Starting one passes the campaign execution gate (active campaign, role, scope,
rules of engagement); a refusal is recorded as POLICY_BLOCKED. Evaluation stores the evidence package through the Phase 4A/4E evidence store."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.base import PXBase
from siorf.purpleops.metrics import PMET
from siorf.purpleops.validation.definition import SCENARIO_CATEGORIES, clean_definition
from siorf.purpleops.validation.evaluate import METHOD_VERSION, correlate, outcomes
from siorf.purpleops.validation.templates import PLACEHOLDER

CAMPAIGN_TYPES = ("detection_validation", "prevention_validation", "telemetry_coverage", "threat_informed", "control_assessment", "rule_regression", "remediation_verification", "continuous_validation")
MARK_KINDS = ("alert_delivered", "delivery_failed", "acknowledged", "response_started", "response_completed", "contained", "no_response")
CLOCK_SKEW = 120.0
# what a campaign of each type accepts: (predicate over (definition, gap_id, schedule_id), refusal)
TYPE_RULES = {
    "detection_validation": (lambda d, g, s: bool(d["expected"]["detections"]), "needs a scenario that expects a detection"),
    "prevention_validation": (lambda d, g, s: bool(d["expected"]["prevention"]), "needs a scenario that expects a prevention decision"),
    "telemetry_coverage": (lambda d, g, s: bool(d["expected"]["events"]), "needs a scenario that expects telemetry events"),
    "threat_informed": (lambda d, g, s: bool(d["attack_techniques"]), "needs a scenario mapped to ATT&CK techniques"),
    "control_assessment": (lambda d, g, s: bool(d["required_control_categories"]), "needs a scenario that names the control categories it assesses"),
    "rule_regression": (lambda d, g, s: any(x.get("rule_id") for x in d["expected"]["detections"]), "needs a scenario that expects a registered rule"),
    "remediation_verification": (lambda d, g, s: bool(g), "only runs retests of detection gaps"),
    "continuous_validation": (lambda d, g, s: bool(g or s), "only runs scheduled validations and retests"),
}
PAGE = 2000                                   # events read per query
# Hard bound on how many telemetry events ONE validation window evaluation reads before giving up on absence (it never concludes "not observed" from a
# partly-read window - see `truncated` below). Used to be a fixed 5000; that is too easily exhausted by a single noisy control, so it is now configurable.
# The default (200000) was chosen, not just raised, from this platform's own documented performance envelope (PHASE_6_COMPLETION_REPORT.md: "100k events" on
# a single host): twice that many *candidate rows read* per evaluation keeps one validation's memory/CPU bounded to a few seconds even on a busy window,
# while comfortably covering a realistic SIEM/EDR telemetry burst. Raise SIORF_PURPLEOPS_EVENT_CAP for a busier environment; evaluation stays correct (never
# wrong, only "inconclusive, read-limited") at any setting - this is a resource bound, not a correctness one.
MAX_EXAMINED = int(os.getenv("SIORF_PURPLEOPS_EVENT_CAP", "200000"))
KEEP_STRONG, KEEP_CANDIDATES = 200, 50        # stored matches per expectation


class ValidationRunService(PXBase):
    def __init__(self, db: Any, campaigns: Any, controls: Any, telemetry: Any, rules: Any, validation4c: Any = None, engine: Any = None, **kw: Any):
        super().__init__(db, **kw)
        self.cg, self.controls, self.telemetry, self.rules = campaigns, controls, telemetry, rules
        # Phase 4C module registry/runner (siorf.validation.service.ValidationService) and the Phase 6/4D sandboxed execution engine. Both are optional so
        # existing callers that construct this service directly (most unit tests) keep working unchanged; a scenario that declares `module_ref` without
        # either configured is refused with a clear error rather than silently falling back to synthetic behaviour (see create_scenario/start below).
        self.v4c, self.engine = validation4c, engine
        self.on_final: List[Any] = []                       # gap detection and coverage hooks: async (ws, actor, validation) -> None
        self._starting: set = set()                         # validation ids with a start() in progress

    # ------------------------------------------------------------------ scenarios
    def _scenario_out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        return {**{k: v for k, v in r.items() if k not in ("workspace_id", "definition")}, "definition": self.jl(r["definition"], {})}

    async def create_scenario(self, ws: str, actor: Actor, key: str, name: str, category: str, objective: str, definition: Dict[str, Any]) -> Dict[str, Any]:
        """Creates version 1, or the next version of an existing key. Every version starts as a draft."""
        await self.ensure_schema()
        key, name = (key or "").strip().lower(), (name or "").strip()
        if not key or len(key) > 80 or not all(c.isalnum() or c in "-_." for c in key):
            raise _err("key must be 1-80 letters, digits, - _ .", 422)
        if not name or not (objective or "").strip():
            raise _err("name and objective are required", 422)
        if category not in SCENARIO_CATEGORIES:
            raise _err(f"category must be one of {list(SCENARIO_CATEGORIES)}", 422)
        d = clean_definition(definition)
        for det in d["expected"]["detections"]:
            if det["rule_id"]:
                await self.rules.row(ws, det["rule_id"])
        if d.get("module_ref"):
            await self._resolve_module_ref(ws, d["module_ref"])
        prev = await self.db.fetchone("SELECT MAX(version) AS v FROM px_scenarios WHERE workspace_id=? AND scenario_key=?", (ws, key))
        version, sid, body = int(prev["v"] or 0) + 1, str(uuid.uuid4()), self.js(d)
        try:
            await self.db.execute("INSERT INTO px_scenarios (scenario_id,workspace_id,scenario_key,version,name,category,objective,definition,definition_sha256,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (sid, ws, key, version, name[:200], category, objective.strip()[:2000], body, hashlib.sha256(body.encode()).hexdigest(), "draft", actor.user_id, self._now()))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("this version was created concurrently; retry", 409)
            raise
        return await self.get_scenario(ws, sid)

    async def get_scenario(self, ws: str, scenario_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_scenarios WHERE workspace_id=? AND scenario_id=?", (ws, scenario_id))
        if not r:
            raise _err("scenario not found", 404)
        return self._scenario_out(r)

    async def list_scenarios(self, ws: str, status: Optional[str] = None, category: Optional[str] = None, technique: Optional[str] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col, val in (("status", status), ("category", category)):
            if val:
                where += f" AND {col}=?"
                p.append(val)
        if technique:
            where += " AND definition LIKE ?"
            p.append(f'%"{technique[:12]}"%')
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_scenarios WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_scenarios WHERE {where} ORDER BY scenario_key, version DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._scenario_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def decide_scenario(self, ws: str, actor: Actor, scenario_id: str, decision: str, note: str = "") -> Dict[str, Any]:
        s = await self.get_scenario(ws, scenario_id)
        if decision not in ("approve", "retire"):
            raise _err("decision must be approve or retire", 422)
        if decision == "approve":
            if PLACEHOLDER in self.js(s["definition"]):
                raise _err("replace every REPLACE_ value before approval", 422)
            if s["status"] != "draft":
                raise _err("only a draft version can be approved", 409)
            if actor.user_id == s["created_by"]:
                raise _err("the author of a scenario cannot approve it", 403)
        await self.db.execute("UPDATE px_scenarios SET status=?, decided_by=?, decided_at=?, decision_note=? WHERE scenario_id=?",
                              ("approved" if decision == "approve" else "retired", actor.user_id, self._now(), note[:1000], scenario_id))
        return await self.get_scenario(ws, scenario_id)

    # ------------------------------------------------------------------ campaign profile (extends the Phase 4A campaign)
    async def set_campaign_profile(self, ws: str, actor: Actor, campaign_id: str, campaign_type: str, config: Dict[str, Any]) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.cg.get_campaign(ws, campaign_id)
        await self.cg._authorize(ws, campaign_id, actor, "manage")
        if campaign_type not in CAMPAIGN_TYPES:
            raise _err(f"campaign_type must be one of {list(CAMPAIGN_TYPES)}", 422)
        lists = ("asset_ids", "control_ids", "technique_ids", "scenario_ids", "analysts", "reporting_requirements")
        if set(config) - set(lists) - {"objective"}:
            raise _err(f"config may contain objective and {list(lists)}", 422)
        clean: Dict[str, Any] = {"objective": str(config.get("objective") or "")[:2000]}
        for k in lists:
            v = config.get(k) or []
            if not isinstance(v, list) or len(v) > 500:
                raise _err(f"{k} must be a list", 422)
            clean[k] = [str(x)[:200] for x in v]
        for cid in clean["control_ids"]:
            await self.controls.row(ws, cid)
        for sid in clean["scenario_ids"]:
            await self.get_scenario(ws, sid)
        for a in clean["asset_ids"]:
            if not await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, a)):
                raise _err(f"asset {a} does not exist in this workspace", 404)
        now = self._now()
        res = await self.db.execute("UPDATE px_campaign_profiles SET campaign_type=?, config=?, updated_by=?, updated_at=? WHERE workspace_id=? AND campaign_id=?", (campaign_type, self.js(clean), actor.user_id, now, ws, campaign_id))
        if res.rowcount != 1:
            await self.db.execute("INSERT INTO px_campaign_profiles (campaign_id,workspace_id,campaign_type,config,created_by,created_at,updated_by,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                                  (campaign_id, ws, campaign_type, self.js(clean), actor.user_id, now, actor.user_id, now))
        await self.cg._emit(ws, campaign_id, actor, "purple.profile_set", {"campaign_type": campaign_type, "config_sha256": hashlib.sha256(self.js(clean).encode()).hexdigest()}, None)
        return await self.campaign(ws, campaign_id)

    async def campaign(self, ws: str, campaign_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.cg.get_campaign(ws, campaign_id)
        p = await self.db.fetchone("SELECT campaign_type, config, updated_at FROM px_campaign_profiles WHERE workspace_id=? AND campaign_id=?", (ws, campaign_id))
        v = await self.db.fetchall("SELECT validation_id, scenario_id, execution_status, telemetry_status, detection_status, prevention_status, response_status, created_at FROM px_validations WHERE workspace_id=? AND campaign_id=? ORDER BY created_at DESC LIMIT 200", (ws, campaign_id))
        return {"campaign": c, "purple_profile": {"campaign_type": p["campaign_type"], "config": self.jl(p["config"], {}), "updated_at": p["updated_at"]} if p else None, "validations": v}

    async def campaigns(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self.db.fetchall("SELECT p.campaign_id, p.campaign_type, c.name, c.status, c.expires_at FROM px_campaign_profiles p JOIN cg_campaigns c ON c.campaign_id=p.campaign_id AND c.workspace_id=p.workspace_id "
                                      "WHERE p.workspace_id=? ORDER BY c.updated_at DESC LIMIT 500", (ws,))
        return {"items": rows, "total": len(rows)}

    # ------------------------------------------------------------------ validations
    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        for k, d in (("definition", {}), ("control_ids", []), ("context", {}), ("result", None), ("technique_ids", [])):
            out[k] = self.jl(r[k], d)
        return out

    async def row(self, ws: str, validation_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_validations WHERE workspace_id=? AND validation_id=?", (ws, validation_id))
        if not r:
            raise _err("validation not found", 404)
        return r

    async def get(self, ws: str, validation_id: str) -> Dict[str, Any]:
        out = self._out(await self.row(ws, validation_id))
        out["marks"] = await self.db.fetchall("SELECT mark_id, kind, occurred_at, reference, recorded_by, recorded_at FROM px_response_marks WHERE workspace_id=? AND validation_id=? ORDER BY occurred_at", (ws, validation_id))
        return out

    async def list(self, ws: str, filters: Optional[Dict[str, Any]] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        for col in ("campaign_id", "scenario_id", "scenario_key", "execution_status", "detection_status", "prevention_status", "telemetry_status", "asset_id", "gap_id", "schedule_id"):
            if (filters or {}).get(col):
                where += f" AND {col}=?"
                p.append(filters[col])
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_validations WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_validations WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def create(self, ws: str, actor: Actor, campaign_id: str, scenario_id: str, target: str, control_ids: Optional[List[str]] = None, asset_id: Optional[str] = None,
                     context: Optional[Dict[str, str]] = None, clock_uncertainty_s: float = 5.0, gap_id: Optional[str] = None, schedule_id: Optional[str] = None,
                     module_result_id: Optional[str] = None) -> Dict[str, Any]:
        s = await self.get_scenario(ws, scenario_id)
        if s["status"] != "approved":
            raise _err("only an approved scenario version can be validated", 409)
        await self.cg.get_campaign(ws, campaign_id)
        if not actor.admin:
            await self.cg._authorize(ws, campaign_id, actor, "write")
        target = (target or "").strip()
        if not target:
            raise _err("target is required (it is checked against the campaign scope)", 422)
        ids = list(dict.fromkeys(control_ids or []))[:20]
        controls = [await self.controls.row(ws, c) for c in ids]
        missing = sorted(set(s["definition"]["required_control_categories"]) - {c["category"] for c in controls})
        if asset_id and not await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id)):
            raise _err("asset not found", 404)
        ctx = context or {}
        if set(ctx) - {"host", "user_name", "src_ip"} or any(len(str(v)) > 200 for v in ctx.values()):
            raise _err("context may contain host, user_name and src_ip", 422)
        if not 0 <= clock_uncertainty_s <= 3600:
            raise _err("clock_uncertainty_s must be 0-3600", 422)
        await self._check_profile(ws, campaign_id, s, ids, asset_id, gap_id, schedule_id)
        linked = s["definition"].get("module_ref")
        if s["definition"]["method"]["kind"] == "external_module":
            if linked:
                # a linked module is executed for real at start() (siorf.purpleops.execution.engine), not cited after the fact - unless the caller still
                # chooses to supply an existing Phase 4C result explicitly (the pre-4D, unchanged path), in which case it is checked exactly as before.
                if module_result_id:
                    await self._check_module_result(ws, campaign_id, module_result_id, asset_id)
                else:
                    await self._resolve_module_ref(ws, linked)
            else:
                await self._check_module_result(ws, campaign_id, module_result_id, asset_id)
        elif module_result_id:
            raise _err("module_result_id applies only to external_module scenarios", 422)
        vid, now = str(uuid.uuid4()), self._now()
        await self.db.execute("INSERT INTO px_validations (module_result_id,validation_id,workspace_id,campaign_id,scenario_id,scenario_key,scenario_version,definition,definition_sha256,control_ids,missing_control_categories,asset_id,target,context,marker,"
                              "technique_ids,execution_status,telemetry_status,detection_status,prevention_status,response_status,clock_uncertainty_s,gap_id,schedule_id,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (module_result_id, vid, ws, campaign_id, scenario_id, s["scenario_key"], s["version"], self.js(s["definition"]), s["definition_sha256"], self.js(ids), ",".join(missing), asset_id, target[:512], self.js(ctx),
                               "anv-" + secrets.token_hex(8), self.js(s["definition"]["attack_techniques"]), "NOT_STARTED", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE", clock_uncertainty_s, gap_id, schedule_id, actor.user_id, now))
        PMET.inc("validations", "NOT_STARTED")
        return await self.get(ws, vid)

    async def _check_profile(self, ws: str, campaign_id: str, s: Dict[str, Any], control_ids: List[str], asset_id: Optional[str], gap_id: Optional[str], schedule_id: Optional[str]) -> None:
        """A campaign with a purple team profile only runs what the profile allows: its type, and (when listed) its scenarios, controls, assets and techniques. Retests keep the original scenario."""
        p = await self.db.fetchone("SELECT campaign_type, config FROM px_campaign_profiles WHERE workspace_id=? AND campaign_id=?", (ws, campaign_id))
        if not p:
            return
        cfg, d = self.jl(p["config"], {}), s["definition"]
        accepts, why = TYPE_RULES[p["campaign_type"]]
        if not accepts(d, gap_id, schedule_id) and not (gap_id and p["campaign_type"] != "remediation_verification"):
            raise _err(f"a {p['campaign_type'].replace('_', ' ')} campaign {why}", 409)
        if cfg.get("scenario_ids") and not gap_id and s["scenario_id"] not in cfg["scenario_ids"]:
            raise _err("this scenario is not part of the campaign's configuration", 409)
        if cfg.get("control_ids") and set(control_ids) - set(cfg["control_ids"]):
            raise _err("a selected control is not part of the campaign's configuration", 409)
        if cfg.get("asset_ids") and asset_id and asset_id not in cfg["asset_ids"]:
            raise _err("the asset is not part of the campaign's configuration", 409)
        if cfg.get("technique_ids") and not gap_id and not set(d["attack_techniques"]) & set(cfg["technique_ids"]):
            raise _err("the scenario covers none of the campaign's techniques", 409)

    async def _check_module_result(self, ws: str, campaign_id: str, result_id: Optional[str], asset_id: Optional[str]) -> None:
        """external_module cites an execution recorded by the validation framework (Phase 4C): it must exist, belong to this campaign and not have failed."""
        if not result_id:
            raise _err("an external_module validation needs module_result_id", 422)
        try:
            r = await self.db.fetchone("SELECT campaign_id, asset_id, status FROM vm_results WHERE workspace_id=? AND result_id=?", (ws, result_id))
        except Exception:
            r = None
        if not r or r["campaign_id"] != campaign_id:
            raise _err("no module result with this id in this campaign", 404)
        if str(r["status"]).upper() in ("EXECUTION_FAILED", "CANCELLED", "BLOCKED_BY_POLICY", "PRECONDITION_FAILED"):
            raise _err(f"the module execution ended as {r['status']}; it cannot support a validation", 409)
        if asset_id and r["asset_id"] != asset_id:
            raise _err("the module result is about a different asset", 422)

    # ------------------------------------------------------------------ Phase 4D: real execution of a linked Phase 4C module
    async def _resolve_module_ref(self, ws: str, module_ref: Dict[str, Any]) -> Dict[str, Any]:
        """The 4C module version a linked scenario will actually execute: must exist, be ACTIVE, and pass integrity/signature re-verification right now - a module can be
        revoked, or its publisher distrusted, after a scenario linked it (exactly the same re-check Phase 4C's own runner does before every execution)."""
        if not self.v4c:
            raise _err("this platform is not configured with the Phase 4C validation service; module_ref cannot be used", 500)
        v = await self.v4c.resolve_executable(ws, module_ref["module_id"], module_ref.get("module_version"))
        check = await self.v4c.verify_version(ws, module_ref["module_id"], v["version"], "system:purple_validation", record=False)
        if not check["ok"]:
            raise _err("the linked module failed integrity verification: " + "; ".join(check["problems"]), 409)
        return v

    def _module_input(self, manifest: Dict[str, Any], host: str, asset: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Same field-filling rule Phase 4C's own `EngineMixin._input_template` uses for its plan items, adapted to a Purple Team validation (which has a `target`
        string and an optional asset, not a resolved plan-item asset)."""
        out: Dict[str, Any] = {}
        for name, spec in (manifest.get("input_schema", {}).get("properties") or {}).items():
            t = spec.get("x-type")
            if t == "asset_ref":
                if not asset:
                    raise _err(f"the linked module needs an asset (input '{name}'); create the validation with asset_id set", 422)
                out[name] = asset["asset_id"]
            elif t in ("hostname", "ip"):
                out[name] = host
            elif t == "url":
                out[name] = f"https://{host}/"
            elif "default" in spec:
                out[name] = spec["default"]
        return out

    async def _run_linked_module(self, ws: str, actor: Actor, r: Dict[str, Any], d: Dict[str, Any], corr: Optional[str]) -> Any:
        """Executes the scenario's linked Phase 4C module through the Phase 6/4D engine and persists a `px_executions` row regardless of outcome. Permission/configuration
        problems (not holding validation:manage, the engine not being wired up, the module failing re-verification) raise immediately, exactly like every other
        precondition `start()` already checks before touching campaign state; the sandbox/adapter OUTCOME (completed/failed/timeout/policy_blocked) is returned to the
        caller, which decides the validation's own execution_status (see start())."""
        if not (actor.admin or "validation:manage" in actor.perms):
            # real execution needs more than the PURPLE_WRITE a synthetic/recorded validation needs: the same distinct permission Phase 4C already uses to gate
            # "run approved plans" (VALIDATION_MANAGE), reused here rather than inventing a parallel permission.
            raise _err("executing a linked Phase 4C module needs the validation:manage permission", 403)
        if not self.engine:
            raise _err("this platform is not configured with the Phase 6 execution engine; module_ref cannot be used", 500)
        v = await self._resolve_module_ref(ws, d["module_ref"])
        manifest = self.jl(v["manifest"], {})
        ex = manifest.get("execution", {})
        host, port = r["target"], None
        if host.count(":") == 1:
            h, _, p = host.rpartition(":")
            if p.isdigit():
                host, port = h, int(p)
        asset = await self.db.fetchone("SELECT asset_id, asset_type, canonical_key, display_name, attributes FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, r["asset_id"])) if r["asset_id"] else None
        asset_dict = {**asset, "attributes": self.jl(asset["attributes"], {})} if asset else None   # attributes is stored as a JSON TEXT column; the adapters expect it parsed
        input_data = self._module_input(manifest, host, asset_dict)
        result = await self.engine.run(adapter_id=v["adapter_id"], config=manifest.get("adapter", {}).get("config", {}), input_data=input_data, allowed_targets=[(host, port)],
                                       asset=asset_dict, timeout_seconds=int(ex.get("timeout_seconds", 30)), max_requests=int(ex.get("max_requests", 5)),
                                       max_output_bytes=int(ex.get("max_output_bytes", 200_000)))
        eid, now = str(uuid.uuid4()), self._now()
        await self.db.execute("INSERT INTO px_executions (execution_id,workspace_id,campaign_id,validation_id,scenario_id,module_id,module_version,adapter_id,isolation,status,allowed_targets,"
                              "started_at,finished_at,duration_ms,exit_ok,result,error,correlation_id,executed_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (eid, ws, r["campaign_id"], r["validation_id"], r["scenario_id"], v["module_id"], v["version"], result.adapter_id, result.isolation, result.status,
                               self.js([list(t) for t in result.allowed_targets]), result.started_at, result.finished_at, result.duration_ms, 1 if result.status == "completed" else 0,
                               self.js(result.output), result.error, corr, actor.user_id, now))
        await self.db.execute("UPDATE px_validations SET execution_id=? WHERE workspace_id=? AND validation_id=?", (eid, ws, r["validation_id"]))
        return result

    async def _set_status(self, ws: str, r: Dict[str, Any], status: str, expect: tuple, **cols: Any) -> None:
        cols = {"execution_status": status, **cols}
        marks = ",".join("?" * len(expect))
        res = await self.db.execute(f"UPDATE px_validations SET {', '.join(k + '=?' for k in cols)}, row_version=row_version+1 WHERE workspace_id=? AND validation_id=? AND execution_status IN ({marks})",
                                    (*cols.values(), ws, r["validation_id"], *expect))
        if res.rowcount != 1:
            raise _err(f"the validation is not in state {' or '.join(expect)}", 409)
        PMET.inc("validations", status)
        n = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_validations WHERE execution_status='RUNNING'"))["n"]
        PMET.set("queue", n)

    async def start(self, ws: str, actor: Actor, validation_id: str, started_at: Optional[float] = None) -> Dict[str, Any]:
        """Authorization is checked NOW, not at creation. `started_at` may lie in the past only for recorded telemetry."""
        # a linked module runs off the event loop, so a second start request can arrive meanwhile: it must not execute the module again (per API process)
        if validation_id in self._starting:
            raise _err("this validation is already being started", 409)
        self._starting.add(validation_id)
        try:
            return await self._start(ws, actor, validation_id, started_at)
        finally:
            self._starting.discard(validation_id)

    async def _start(self, ws: str, actor: Actor, validation_id: str, started_at: Optional[float]) -> Dict[str, Any]:
        r = await self.row(ws, validation_id)
        if r["execution_status"] not in ("NOT_STARTED", "POLICY_BLOCKED"):
            raise _err("the validation has already been started", 409)
        d = self.jl(r["definition"], {})
        s = await self.get_scenario(ws, r["scenario_id"])
        if s["status"] != "approved":
            raise _err("this scenario version is no longer approved", 409)
        now = self._now()
        if started_at is not None:
            if d["method"]["kind"] != "recorded_telemetry":
                raise _err("only a recorded-telemetry validation may have a past start time", 422)
            if not now - 90 * 86400 <= started_at <= now:
                raise _err("started_at must be within the last 90 days", 422)
        try:
            await self.cg.authorize_execution(ws, actor, r["campaign_id"], r["target"], None, "purple_validation")
        except IntelligenceError as exc:
            await self._set_status(ws, r, "POLICY_BLOCKED", ("NOT_STARTED", "POLICY_BLOCKED"), status_reason=str(exc)[:500])
            raise
        # the campaign gate above already applies to a linked module exactly as it does to every other validation (including emergency suspension: a
        # suspended campaign fails authorize_execution before any module ever runs). Only now, past that gate, does a linked module actually execute.
        if d.get("module_ref") and not r["module_result_id"]:
            exec_result = await self._run_linked_module(ws, actor, r, d, None)
            if exec_result.status == "policy_blocked":
                await self._set_status(ws, r, "POLICY_BLOCKED", ("NOT_STARTED", "POLICY_BLOCKED"), status_reason=f"module execution blocked by policy: {exec_result.error}"[:500])
                raise _err(f"module execution blocked by policy: {exec_result.error}", 403)
            if exec_result.status in ("failed", "timeout"):
                await self._set_status(ws, r, "FAILED", ("NOT_STARTED", "POLICY_BLOCKED"), status_reason=f"module execution {exec_result.status}: {exec_result.error}"[:500], ended_at=self._now())
                raise _err(f"module execution {exec_result.status}: {exec_result.error}", 502)
            r = await self.row(ws, validation_id)                 # refresh: _run_linked_module just set execution_id
        start = started_at or now
        end = start + d["timeout_s"]
        await self._set_status(ws, r, "RUNNING", ("NOT_STARTED", "POLICY_BLOCKED"), started_at=start, window_end=end, executed_by=actor.user_id, status_reason=None)
        await self.cg._emit(ws, r["campaign_id"], actor, "purple.validation_started", {"validation_id": validation_id, "scenario": r["scenario_key"], "version": r["scenario_version"], "marker": r["marker"]}, None)
        return await self.get(ws, validation_id)

    async def finish_early(self, ws: str, actor: Actor, validation_id: str, outcome: str, reason: str) -> Dict[str, Any]:
        r = await self.row(ws, validation_id)
        if outcome not in ("FAILED", "CANCELLED") or not reason.strip():
            raise _err("outcome must be FAILED or CANCELLED and a reason is required", 422)
        if not actor.admin:                                   # no active-campaign requirement: stopping must work while a campaign is suspended
            await self.cg._authorize(ws, r["campaign_id"], actor, "write")
        await self._set_status(ws, r, outcome, ("NOT_STARTED", "RUNNING", "POLICY_BLOCKED"), status_reason=reason[:500], ended_at=self._now())
        return await self.get(ws, validation_id)

    async def add_mark(self, ws: str, actor: Actor, validation_id: str, kind: str, occurred_at: float, reference: str) -> Dict[str, Any]:
        r = await self.row(ws, validation_id)
        if not actor.admin:                                   # response marks decide the response outcome, so they need the campaign role like evaluate/review
            await self.cg._authorize(ws, r["campaign_id"], actor, "write")
        if kind not in MARK_KINDS:
            raise _err(f"kind must be one of {list(MARK_KINDS)}", 422)
        if r["started_at"] is None:
            raise _err("the validation has not started", 409)
        if not (reference or "").strip():
            raise _err("a reference (ticket, case, message id) is required: response records are attestations", 422)
        if not r["started_at"] - r["clock_uncertainty_s"] <= occurred_at <= self._now() + CLOCK_SKEW:
            raise _err("occurred_at must be after the validation start and not in the future", 422)
        await self.db.execute("INSERT INTO px_response_marks (mark_id,workspace_id,validation_id,kind,occurred_at,reference,recorded_by,recorded_at) VALUES (?,?,?,?,?,?,?,?)",
                              (str(uuid.uuid4()), ws, validation_id, kind, occurred_at, reference.strip()[:500], actor.user_id, self._now()))
        return await self.get(ws, validation_id)

    # ------------------------------------------------------------------ correlation
    async def _rule_refs(self, ws: str, definition: Dict[str, Any], control_ids: List[str]) -> Dict[str, List[str]]:
        """Identifiers under which each expected rule can appear in telemetry."""
        out: Dict[str, List[str]] = {}
        for det in definition["expected"]["detections"]:
            refs = [det["external_rule_id"]] if det.get("external_rule_id") else []
            if det.get("rule_id"):
                refs += [d["external_rule_id"] for d in await self.db.fetchall("SELECT external_rule_id FROM px_rule_deployments WHERE workspace_id=? AND rule_id=? AND external_rule_id IS NOT NULL", (ws, det["rule_id"]))]
            out[det["id"]] = [str(x) for x in refs]
        return out

    async def _sources(self, ws: str, control_ids: List[str]) -> List[Dict[str, Any]]:
        if control_ids:
            marks = ",".join("?" * len(control_ids))
            return await self.db.fetchall(f"SELECT * FROM px_telemetry_sources WHERE workspace_id=? AND control_id IN ({marks}) AND enabled=1", (ws, *control_ids))
        return await self.db.fetchall("SELECT * FROM px_telemetry_sources WHERE workspace_id=? AND enabled=1", (ws,))

    async def _available(self, ws: str, sources: List[Dict[str, Any]], control_ids: List[str], start: float, end: float) -> Dict[str, Any]:
        """A source is shown to have been working if it delivered anything since the start, or its connector completed a read after the window closed. With controls selected, EVERY selected control needs one."""
        detail = []
        for s in sources:
            got = await self.db.fetchone("SELECT 1 AS x FROM px_events WHERE workspace_id=? AND source_id=? AND ingested_at>=? LIMIT 1", (ws, s["source_id"], start))
            synced = await self.db.fetchone("SELECT 1 AS x FROM px_connectors WHERE workspace_id=? AND source_id=? AND last_sync_at>=?", (ws, s["source_id"], min(end, self._now())))
            detail.append({"source_id": s["source_id"], "name": s["name"], "control_id": s["control_id"], "available": bool(got or synced)})
        ok = any(d["available"] for d in detail)
        if control_ids:
            ok = all(any(d["available"] and d["control_id"] == c for d in detail) for c in control_ids)
        return {"available": ok, "sources": detail}

    async def evaluate(self, ws: str, actor: Actor, validation_id: str, close_window: bool = False) -> Dict[str, Any]:
        t0 = time.perf_counter()
        r = await self.row(ws, validation_id)
        if r["execution_status"] not in ("RUNNING", "COMPLETED"):
            raise _err("only a running or completed validation can be evaluated", 409)
        if not actor.admin:
            await self.cg._authorize(ws, r["campaign_id"], actor, "write")
        d, control_ids, ctx, now = self.jl(r["definition"], {}), self.jl(r["control_ids"], []), self.jl(r["context"], {}), self._now()
        end = r["window_end"]
        if close_window and now < end:
            end = now
        closed = now >= end
        v = {"validation_id": validation_id, "marker": r["marker"], "asset_id": r["asset_id"], "context": ctx}
        sources = await self._sources(ws, control_ids)
        source_ids = [s["source_id"] for s in sources]
        refs = await self._rule_refs(ws, d, control_ids)
        expectations = [(x, "event") for x in d["expected"]["events"]] + [(x, "detection") for x in d["expected"]["detections"]]
        if d["expected"]["prevention"]:
            expectations.append((d["expected"]["prevention"], "prevention"))
        old = {(c["expected_id"], c["event_id"]): c for c in await self.db.fetchall("SELECT * FROM px_correlations WHERE workspace_id=? AND validation_id=?", (ws, validation_id))}
        # one event cannot prove two runs of the same scenario: if an earlier run already counted it, it needs an analyst's decision here (unless it carries this run's own identifier)
        used = {x["event_id"]: x["validation_id"] for x in await self.db.fetchall(
            "SELECT c.event_id, c.validation_id FROM px_correlations c JOIN px_validations o ON o.validation_id=c.validation_id WHERE c.workspace_id=? AND c.validation_id<>? AND o.scenario_key=? AND o.created_at<? "
            "AND (c.review_status='confirmed' OR (c.review_status='auto' AND c.confidence='confirmed'))", (ws, validation_id, r["scenario_key"], r["created_at"]))}
        # Strong matches and mere look-alikes are limited separately, so thousands of candidates can never push out the event that actually proves something.
        strong: Dict[str, int] = {}
        weak: Dict[str, int] = {}
        for (expected_id, _), c in old.items():
            bucket = weak if c["confidence"] == "candidate" else strong
            bucket[expected_id] = bucket.get(expected_id, 0) + 1
        found: List[tuple] = []
        examined, truncated = 0, False
        if source_ids:
            cats = sorted({x["category"] for x in d["expected"]["events"]} | ({d["expected"]["prevention"]["category"]} if d["expected"]["prevention"] else set()))
            lo, hi = r["started_at"] - max(r["clock_uncertainty_s"], 0), end + r["clock_uncertainty_s"]
            marks = ",".join("?" * len(source_ids))
            sql = f"SELECT * FROM px_events WHERE workspace_id=? AND source_id IN ({marks}) AND event_time>=? AND event_time<=?"
            params: List[Any] = [ws, *source_ids, lo, hi]
            if cats and not d["expected"]["detections"]:
                sql += f" AND category IN ({','.join('?' * len(cats))})"
                params += cats
            after: Optional[tuple] = None
            while True:
                more = "" if after is None else " AND (event_time>? OR (event_time=? AND event_id>?))"
                extra = [] if after is None else [after[0], after[0], after[1]]
                page = await self.db.fetchall(sql + more + f" ORDER BY event_time, event_id LIMIT {PAGE}", tuple(params + extra))
                if page and examined >= MAX_EXAMINED:
                    truncated = True
                    break
                examined += len(page)
                for e in page:
                    for item, kind in expectations:
                        if (item["id"], e["event_id"]) in old:
                            continue
                        m = correlate(e, item, kind, v, refs)
                        if not m:
                            continue
                        if m[0] == "confirmed" and m[1] < 1.0 and e["event_id"] in used:
                            m = ("probable", 0.4, m[2] + [f"already counted for validation {used[e['event_id']]}"])
                        bucket, limit = (weak, KEEP_CANDIDATES) if m[0] == "candidate" else (strong, KEEP_STRONG)
                        if bucket.get(item["id"], 0) >= limit:
                            continue
                        bucket[item["id"]] = bucket.get(item["id"], 0) + 1
                        found.append((str(uuid.uuid4()), ws, validation_id, item["id"], kind, e["event_id"], METHOD_VERSION, m[0], m[1], self.js(m[2]), "auto", now))
                if len(page) < PAGE:
                    break
                after = (page[-1]["event_time"], page[-1]["event_id"])
        await self.bulk_insert("INSERT INTO px_correlations (correlation_id,workspace_id,validation_id,expected_id,expected_kind,event_id,method,confidence,score,basis,review_status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", found)
        correlations = await self.correlations(ws, validation_id)
        availability = await self._available(ws, sources, control_ids, r["started_at"], end)
        marks_rows = await self.db.fetchall("SELECT * FROM px_response_marks WHERE workspace_id=? AND validation_id=?", (ws, validation_id))
        o = outcomes(d, [{"expected_id": c["expected_id"], "kind": c["expected_kind"], "confidence": c["confidence"], "review": c["review_status"], "event": c["event"]} for c in correlations], marks_rows,
                     availability["available"], closed, r["started_at"], partly_read=truncated)
        unc = r["clock_uncertainty_s"]
        for k, val in o["latency"].items():
            if k != "timestamps" and val.get("seconds") is not None and val["seconds"] < -unc:
                o["latency"][k] = {"seconds": None, "unavailable": "negative interval larger than the clock uncertainty: clocks are not synchronized", "formula": val["formula"]}
        limit = d["expected"]["max_detection_latency_s"]
        got = o["latency"]["detection"].get("seconds")
        o["late_detection"] = None if limit is None or got is None else got > limit + unc
        o["clock_uncertainty_s"] = unc
        o["sources"] = availability
        o["events_examined"] = examined
        if truncated:
            o["reasons"].append(f"only the first {examined} events of the window were read; absence cannot be concluded, narrow the controls or window")
        missing = [x for x in (r["missing_control_categories"] or "").split(",") if x]
        if missing:
            o["reasons"].append(f"no selected control of category: {', '.join(missing)}")
        o["expected"] = {k: {**p, "first": p["first"]["event_id"] if p["first"] else None} for k, p in o["expected"].items()}
        cols = {"telemetry_status": o["telemetry_status"], "detection_status": o["detection_status"], "prevention_status": o["prevention_status"], "response_status": o["response_status"], "evaluated_at": now, "window_end": end}
        if closed:
            cols["ended_at"] = r["ended_at"] or now
        await self._set_status(ws, r, "COMPLETED" if closed else "RUNNING", ("RUNNING", "COMPLETED"), result=self.js(o), **cols)
        if closed:
            await self._store_evidence(ws, actor, validation_id)
            out = await self.get(ws, validation_id)
            for hook in self.on_final:
                await hook(ws, actor, out)
            for c in control_ids:
                await self.db.execute("UPDATE px_controls SET last_validation_at=? WHERE workspace_id=? AND control_id=?", (now, ws, c))
        PMET.observe("correlation", time.perf_counter() - t0)
        return await self.get(ws, validation_id)

    async def correlations(self, ws: str, validation_id: str) -> List[Dict[str, Any]]:
        await self.row(ws, validation_id)
        rows = await self.db.fetchall("SELECT * FROM px_correlations WHERE workspace_id=? AND validation_id=? ORDER BY expected_id, score DESC, created_at", (ws, validation_id))
        out = []
        for c in rows:
            e = await self.db.fetchone("SELECT * FROM px_events WHERE workspace_id=? AND event_id=?", (ws, c["event_id"]))
            if e:
                out.append({**{k: v for k, v in c.items() if k != "workspace_id"}, "basis": self.jl(c["basis"], []), "event": e})
        return out

    async def review_correlation(self, ws: str, actor: Actor, validation_id: str, correlation_id: str, decision: str, reason: str) -> Dict[str, Any]:
        r = await self.row(ws, validation_id)
        if decision not in ("confirm", "reject") or not (reason or "").strip():
            raise _err("decision must be confirm or reject, with a reason", 422)
        if not actor.admin:
            await self.cg._authorize(ws, r["campaign_id"], actor, "write")
        res = await self.db.execute("UPDATE px_correlations SET review_status=?, review_reason=?, reviewed_by=?, reviewed_at=? WHERE workspace_id=? AND validation_id=? AND correlation_id=?",
                                    ("confirmed" if decision == "confirm" else "rejected", reason[:500], actor.user_id, self._now(), ws, validation_id, correlation_id))
        if res.rowcount != 1:
            raise _err("correlation not found", 404)
        return {"correlation_id": correlation_id, "review_status": "confirmed" if decision == "confirm" else "rejected", "note": "evaluate the validation again to apply this decision"}

    # ------------------------------------------------------------------ evidence
    async def _store_evidence(self, ws: str, actor: Actor, validation_id: str) -> None:
        v = await self.get(ws, validation_id)
        corr = await self.correlations(ws, validation_id)
        rule_versions = []
        for det in v["definition"]["expected"]["detections"]:
            if det.get("rule_id"):
                x = await self.db.fetchone("SELECT r.rule_id, r.current_version, r.deployed_version, v.content_sha256 FROM px_rules r JOIN px_rule_versions v ON v.rule_id=r.rule_id AND v.version=COALESCE(r.deployed_version, r.current_version) WHERE r.workspace_id=? AND r.rule_id=?", (ws, det["rule_id"]))
                if x:
                    rule_versions.append(x)
        package = {"format": "anaveshak-purple-validation/1", "generated_at": self._now(), "validation": {k: v[k] for k in v if k != "evidence_artifact_id"}, "rule_versions": rule_versions,
                   "correlations": [{k: c[k] for k in ("expected_id", "expected_kind", "confidence", "score", "basis", "review_status", "review_reason", "reviewed_by", "method")} |
                                    {"event": {k: c["event"][k] for k in ("event_id", "source_id", "source_event_id", "raw_sha256", "event_time", "ingested_at", "category", "outcome", "rule_ref", "raw")}} for c in corr]}
        data = json.dumps(package, sort_keys=True, default=str).encode()
        try:
            c = await self.cg.get_campaign(ws, v["campaign_id"])
            art = await self.cg.store_artifact(ws, actor, f"purple-validation-{validation_id}.json", "report", data, "application/json",
                                               campaign_id=v["campaign_id"] if c["status"] == "active" else None, artifact_id=v["evidence_artifact_id"],
                                               collection={"source": "anaveshak purple team", "method": "validation evaluation", "collected_at": self._now()})
            await self.db.execute("UPDATE px_validations SET evidence_artifact_id=?, evidence_error=NULL WHERE validation_id=?", (art["artifact_id"], validation_id))
        except IntelligenceError as exc:                                  # the result stays, but is marked as lacking evidence (and produces an insufficient-evidence gap)
            PMET.inc("evidence_failures")
            await self.db.execute("UPDATE px_validations SET evidence_error=? WHERE validation_id=?", (str(exc)[:500], validation_id))

    async def evidence(self, ws: str, actor: Actor, validation_id: str) -> Dict[str, Any]:
        v = await self.row(ws, validation_id)
        out: Dict[str, Any] = {"validation_id": validation_id, "artifact": None, "error": v["evidence_error"]}
        if v["evidence_artifact_id"]:
            out["artifact"] = await self.cg.get_artifact(ws, v["evidence_artifact_id"], actor)     # campaign-level read access applies
        out["source_events"] = [{k: c["event"][k] for k in ("event_id", "source_id", "source_event_id", "raw_sha256", "event_time")} | {"expected_id": c["expected_id"], "review_status": c["review_status"]} for c in await self.correlations(ws, validation_id)]
        return out
