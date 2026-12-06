"""Compatibility discovery, precondition analysis, validation plans, the isolated-runner contract and result persistence/evidence.

Plans are NOT executed by a scheduler here (Phase 4D). The minimal runner path implemented in 4C executes the items of an APPROVED plan sequentially, in-process, through reviewed
platform adapters only, and revalidates everything at the moment of execution: the module version is `active` and re-verified (signature, digest, publisher), the input is valid, the
campaign is active and the actor holds a campaign role, the target is in scope and allowed by the rules of engagement, the environment is allowed for the module's risk."""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from siorf.campaigns.governance import Actor, TERMINAL, _err, evaluate_scope
from siorf.intelligence.errors import IntelligenceError
from siorf.redteam_ops.base import clean
from siorf.validation import preconditions as pre, states as st
from siorf.validation.adapters import AdapterOutput, Limits, PolicyViolation, RunContext, get_adapter
from siorf.validation.base import VMETRICS
from siorf.validation.inputs import validate_input
from siorf.validation.registry import RegistryMixin, semver_key

# ---------------------------------------------------------------------------------------------------------------- runner contract
@dataclass(frozen=True)
class SandboxSpec:
    """What an isolated runner must guarantee for a module execution. `validate()` refuses a spec that weakens any control; an implementation (Phase 4D container runner) must refuse to start
    unless the spec validates. The in-process runner used in 4C only runs reviewed platform adapters, enforces the logical controls (timeout, request/output budgets, egress allowlist,
    read-only artifact, no secrets in scope) and reports the isolation level honestly as `in_process`."""
    read_only_artifact: bool = True
    privileged: bool = False
    host_network: bool = False
    host_mounts: Tuple[str, ...] = ()
    cpu_millicores: int = 500
    memory_mb: int = 256
    timeout_seconds: int = 30
    egress_allowlist: Tuple[str, ...] = ()
    secrets: Tuple[str, ...] = ()

    def validate(self) -> List[str]:
        p: List[str] = []
        if not self.read_only_artifact: p.append("module artifacts must be mounted read-only")
        if self.privileged: p.append("privileged execution is not allowed")
        if self.host_network: p.append("host network mode is not allowed")
        if self.host_mounts: p.append("host filesystem mounts are not allowed")
        if not self.egress_allowlist: p.append("an explicit egress target allowlist is required (offline modules use an empty allowlist AND network=false)")
        if not 1 <= self.timeout_seconds <= 300: p.append("timeout_seconds must be 1-300")
        if not 1 <= self.cpu_millicores <= 4000 or not 16 <= self.memory_mb <= 4096: p.append("cpu/memory quotas must be set within bounds")
        if self.secrets: p.append("secrets may not be injected into a validation module (modules receive references only)")
        return p


IN_PROCESS_ISOLATION = "in_process"
ENV_RANK = {"production": 0, "staging": 1, "development": 2, "lab": 3, "isolated_lab": 4}


def _redacted(value: Any, names: set) -> Any:
    """The manifest's `redact` names apply to evidence keys too, not only to observation values: the evidence object must not carry what the observation hides."""
    if isinstance(value, dict):
        return {k: "[redacted]" if k in names else _redacted(v, names) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(v, names) for v in value]
    return value


class EngineMixin(RegistryMixin):
    # ---------------------------------------------------------------------------------------------------------------- helpers
    async def _asset(self, ws: str, asset_id: str) -> Dict[str, Any]:
        a = await self.db.fetchone("SELECT asset_id, asset_type, canonical_key, display_name, attributes, criticality FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not a:
            raise _err("asset is not registered in this workspace", 404)
        try:
            attrs = json.loads(a["attributes"]) if a["attributes"] else {}
        except Exception:
            attrs = {}
        return {**a, "attributes": attrs if isinstance(attrs, dict) else {}}

    async def _finding(self, ws: str, fid: str) -> Dict[str, Any]:
        f = await self.db.fetchone("SELECT finding_id, asset_id, title, severity, verification_status, lifecycle_status FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, fid))
        if not f:
            raise _err("finding is not registered in this workspace", 404)
        return f

    async def _scope_items(self, ws: str, cid: str) -> List[Dict[str, Any]]:
        return await self.db.fetchall("SELECT scope_id,kind,target_type,value FROM cg_scope WHERE workspace_id=? AND campaign_id=? AND removed_at IS NULL", (ws, cid))

    async def _roe(self, ws: str, cid: str) -> Dict[str, Any]:
        r = await self.db.fetchone("SELECT rules FROM cg_roe WHERE campaign_id=? AND status='approved' ORDER BY version DESC LIMIT 1", (cid,))
        return self.jl(r["rules"], {}) if r else {}

    async def _scope_verdict(self, ws: str, cid: str, asset: Optional[Dict[str, Any]], targets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Default deny: the asset AND every network target must be in the campaign scope (exclusions win)."""
        items = await self._scope_items(ws, cid)
        checks = []
        for cand in ([asset["asset_id"], asset["canonical_key"], asset["display_name"]] if asset else []):
            checks.append(("asset", cand, evaluate_scope(items, str(cand))))
        asset_ok = (not asset) or (any(c[2]["in_scope"] for c in checks) and not any((not c[2]["in_scope"]) and c[2]["reason"].startswith("excluded") for c in checks))
        bad = [t for t in targets if not evaluate_scope(items, t["host"])["in_scope"]]
        if not asset_ok:
            return {"in_scope": False, "reason": "asset is outside the campaign scope: " + (checks[0][2]["reason"] if checks else "n/a")}
        if bad:
            return {"in_scope": False, "reason": f"target {bad[0]['host']} is outside the campaign scope: {evaluate_scope(items, bad[0]['host'])['reason']}"}
        return {"in_scope": True, "reason": "asset and all network targets are inside the campaign scope"}

    @staticmethod
    def _env_ok(manifest: Dict[str, Any], env: str, risk: str) -> Optional[str]:
        allowed = manifest.get("environments") or list(ENV_RANK)
        if env not in allowed:
            return f"module is not approved for environment '{env}' (allowed: {allowed})"
        if risk in st.ISOLATED_ONLY_RISKS and env not in ("lab", "isolated_lab"):
            return f"{risk}-risk modules run only in lab / isolated_lab environments"
        return None

    def _input_template(self, manifest: Dict[str, Any], asset: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        host = asset["canonical_key"] if asset["asset_type"] in ("host", "hostname", "domain", "ip") else asset["display_name"]
        for name, spec in (manifest.get("input_schema", {}).get("properties") or {}).items():
            t = spec.get("x-type")
            if t == "asset_ref":
                out[name] = asset["asset_id"]
            elif t in ("hostname", "ip"):
                out[name] = host
            elif t == "url":
                out[name] = f"https://{host}/"
            elif "default" in spec:
                out[name] = spec["default"]
        return out

    async def _visible_campaign(self, ws: str, actor: Actor, campaign_id: str) -> None:
        """The campaign's scope and testing windows are only answered about to its members (and admins/auditors), like plans and results."""
        await self.cg._load(ws, campaign_id)
        self.need_visible(await self.visibility(ws, actor), campaign_id, "campaign")

    # ---------------------------------------------------------------------------------------------------------------- discovery
    async def validate_module_input(self, ws: str, module_id: str, version: Optional[str], data: Any) -> Dict[str, Any]:
        v = await self._version(ws, module_id, version) if version else await self.resolve_executable(ws, module_id)
        manifest = self.jl(v["manifest"], {})
        r = await validate_input(self.db, ws, manifest["input_schema"], data)
        return {"module_id": module_id, "version": v["version"], **r}

    async def compatibility(self, ws: str, actor: Actor, asset_id: str, finding_id: Optional[str] = None, environment: str = "lab", campaign_id: Optional[str] = None,
                            category: Optional[str] = None, include_incompatible: bool = False) -> Dict[str, Any]:
        """Which ACTIVE module versions fit this asset (and finding) in this environment, with their prerequisite analysis."""
        await self.ensure_schema()
        asset = await self._asset(ws, asset_id)
        finding = await self._finding(ws, finding_id) if finding_id else None
        if finding and finding["asset_id"] != asset_id:
            raise _err("the finding belongs to a different asset", 409)
        if campaign_id:
            await self._visible_campaign(ws, actor, campaign_id)
        rows = await self.db.fetchall("SELECT * FROM vm_versions WHERE workspace_id=? AND status='active'", (ws,))
        latest: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            if r["module_id"] not in latest or semver_key(r["version"]) > semver_key(latest[r["module_id"]]["version"]):
                latest[r["module_id"]] = r
        out = []
        for mid, v in sorted(latest.items()):
            m = self.jl(v["manifest"], {})
            if category and v["category"] != category:
                continue
            reasons = []
            if asset["asset_type"] not in m["supported_asset_types"]:
                reasons.append(f"asset type '{asset['asset_type']}' is not supported (supports {m['supported_asset_types']})")
            plats = [p.lower() for p in m.get("supported_platforms", [])]
            os_ = str(asset["attributes"].get("os") or asset["attributes"].get("operating_system") or "").lower()
            if plats and os_ and not any(p in os_ for p in plats):
                reasons.append(f"platform '{os_}' is not supported (supports {plats})")
            env_problem = self._env_ok(m, environment, v["risk"])
            if env_problem:
                reasons.append(env_problem)
            ctx = await self._precondition_ctx(ws, actor, asset, finding, campaign_id, environment, m)
            analysis = pre.evaluate(m.get("preconditions", []), ctx)
            if not analysis["can_proceed"]:
                reasons.append("a prerequisite is unsatisfied")
            compatible = not reasons
            if compatible or include_incompatible:
                out.append({"module_id": mid, "version": v["version"], "name": m["name"], "category": v["category"], "risk": v["risk"], "compatible": compatible, "reasons": reasons, "preconditions": analysis,
                            "input_template": self._input_template(m, asset), "expected_observations": m.get("expected_observations", [])})
        return {"asset_id": asset_id, "finding_id": finding_id, "environment": environment, "items": out, "total": len(out)}

    async def _precondition_ctx(self, ws: str, actor: Optional[Actor], asset: Optional[Dict[str, Any]], finding: Optional[Dict[str, Any]], campaign_id: Optional[str], environment: Optional[str],
                                manifest: Optional[Dict[str, Any]], targets: Optional[List[Dict[str, Any]]] = None, external: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {"asset": asset, "environment": environment, "now": self._now(), "target": (asset or {}).get("canonical_key"), "external_preconditions": external or [],
                               "actor_permissions": sorted(actor.perms) + (["system:admin"] if actor.admin else []) if actor else None}
        if campaign_id:
            ctx["scope"] = await self._scope_verdict(ws, campaign_id, asset, targets or [])
            ctx["testing_windows"] = (await self._roe(ws, campaign_id)).get("testing_windows") or []
        return ctx

    async def analyze_preconditions(self, ws: str, actor: Actor, module_id: str, version: Optional[str], asset_id: str, finding_id: Optional[str] = None, campaign_id: Optional[str] = None,
                                    environment: str = "lab", input_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        v = await self._version(ws, module_id, version) if version else await self.resolve_executable(ws, module_id)
        m = self.jl(v["manifest"], {})
        asset = await self._asset(ws, asset_id)
        finding = await self._finding(ws, finding_id) if finding_id else None
        if campaign_id:
            await self._visible_campaign(ws, actor, campaign_id)
        targets: List[Dict[str, Any]] = []
        if input_data:
            vi = await validate_input(self.db, ws, m["input_schema"], input_data)
            targets = vi["targets"]
        ctx = await self._precondition_ctx(ws, actor, asset, finding, campaign_id, environment, m, targets)
        analysis = pre.evaluate(m.get("preconditions", []), ctx)
        problem = self._env_ok(m, environment, v["risk"])
        return {"module_id": module_id, "version": v["version"], "asset_id": asset_id, "environment": environment, "environment_problem": problem, **analysis}

    # ---------------------------------------------------------------------------------------------------------------- plans
    def _plan_out(self, p: Dict[str, Any], items: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        out = {k: p[k] for k in ("plan_id", "workspace_id", "campaign_id", "assessment_id", "name", "status", "plan_version", "risk", "environment", "created_by", "created_at", "updated_at", "submitted_by", "submitted_at",
                                 "decided_by", "decided_at", "decision_comment")}
        out["validation"] = self.jl(p.get("validation"), None)
        if items is not None:
            out["items"] = [{**{k: i[k] for k in ("item_id", "seq", "finding_id", "asset_id", "module_id", "module_version", "risk", "status", "result_id")}, "input": self.jl(i["input"], {}),
                             "preconditions": self.jl(i["preconditions"], None), "expected_evidence": self.jl(i["expected_evidence"], [])} for i in items]
        return out

    async def _plan(self, ws: str, pid: str, vis=None) -> Dict[str, Any]:
        await self.ensure_schema()
        p = await self.db.fetchone("SELECT * FROM vm_plans WHERE workspace_id=? AND plan_id=?", (ws, pid))
        if not p:
            raise _err("plan not found", 404)
        self.need_visible(vis, p["campaign_id"], "plan")
        return p

    async def _set_plan(self, ws: str, p: Dict[str, Any], to: str, **cols: Any) -> None:
        st.check(st.PLAN_TRANSITIONS, "plan", p["status"], to)
        sets = ", ".join(f"{k}=?" for k in cols)
        await self.db.execute(f"UPDATE vm_plans SET status=?, updated_at=?, row_version=row_version+1{', ' + sets if sets else ''} WHERE workspace_id=? AND plan_id=? AND row_version=?",
                              (to, self._now(), *cols.values(), ws, p["plan_id"], p["row_version"]))
        if (await self._plan(ws, p["plan_id"]))["status"] != to:
            raise _err("plan was modified concurrently; reload and retry", 409)

    async def create_plan(self, ws: str, actor: Actor, campaign_id: str, name: str, items: List[Dict[str, Any]], environment: str = "lab", assessment_id: Optional[str] = None,
                          corr: Optional[str] = None, _version: int = 1, _parent: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self.cg._load(ws, campaign_id)
        await self.cg._authorize(ws, campaign_id, actor, "write")
        if c["status"] in TERMINAL:
            raise _err(f"campaign is '{c['status']}'; plans cannot be created", 409)
        if environment not in ("production", "staging", "development", "lab", "isolated_lab"):
            raise _err("invalid environment", 422)
        name = (name or "").strip()
        if not name or len(name) > 150:
            raise _err("name must be 1-150 characters", 422)
        if not items or len(items) > 100:
            raise _err("a plan needs 1-100 items", 422)
        pid, now = str(uuid.uuid4()), self._now()
        built, risk = [], "low"
        for n, it in enumerate(items, 1):
            if not it.get("asset_id") or not it.get("module_id"):
                raise _err(f"item {n}: asset_id and module_id are required", 422)
            await self._asset(ws, it["asset_id"])
            if it.get("finding_id"):
                f = await self._finding(ws, it["finding_id"])
                if f["asset_id"] != it["asset_id"]:
                    raise _err(f"item {n}: the finding belongs to a different asset", 409)
            v = await self.resolve_executable(ws, it["module_id"], it.get("module_version"))
            if not isinstance(it.get("input", {}), dict):
                raise _err(f"item {n}: input must be an object", 422)
            built.append((n, it, v))
            if st.RISK_ORDER[v["risk"]] > st.RISK_ORDER[risk]:
                risk = v["risk"]
        await self.db.execute("INSERT INTO vm_plans (plan_id,workspace_id,campaign_id,assessment_id,name,status,plan_version,risk,environment,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                              (pid, ws, campaign_id, assessment_id, name, "draft", _version, risk, environment, actor.user_id, now, now))
        for n, it, v in built:
            m = self.jl(v["manifest"], {})
            await self.db.execute("INSERT INTO vm_plan_items (item_id,workspace_id,plan_id,seq,finding_id,asset_id,module_id,module_version,input,preconditions,expected_evidence,risk,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, pid, n, it.get("finding_id"), it["asset_id"], it["module_id"], v["version"], self.js(it.get("input", {})),
                                   self.js({"graph": it.get("graph"), "external": it.get("external_preconditions") or [], "update_finding": bool(it.get("update_finding"))}),
                                   self.js(m.get("evidence_requirements", {}).get("capture", [])), v["risk"], "pending"))
        await self._event(ws, campaign_id, actor.user_id, "plan.created", "plan", pid, "success", {"items": len(built), "risk": risk, "environment": environment, "version": _version, "parent": _parent}, corr)
        return await self.get_plan(ws, actor, pid)

    async def list_plans(self, ws: str, actor: Actor, status: Optional[str] = None, campaign_id: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("campaign_id", campaign_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM vm_plans WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM vm_plans WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._plan_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_plan(self, ws: str, actor: Actor, pid: str) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        items = await self.db.fetchall("SELECT * FROM vm_plan_items WHERE workspace_id=? AND plan_id=? ORDER BY seq", (ws, pid))
        return self._plan_out(p, items)

    async def _check_item(self, ws: str, actor: Actor, plan: Dict[str, Any], it: Dict[str, Any]) -> Dict[str, Any]:
        """Everything that must hold for one item, evaluated now. Used by plan validation AND the runner (which re-runs it at execution time)."""
        problems: List[str] = []
        res: Dict[str, Any] = {"item_id": it["item_id"], "seq": it["seq"], "module_id": it["module_id"], "version": it["module_version"]}
        try:
            v = await self._version(ws, it["module_id"], it["module_version"])
        except IntelligenceError as exc:
            return {**res, "ok": False, "problems": [str(exc)]}
        if v["status"] not in st.EXECUTABLE_STATES:
            problems.append(f"module version is '{v['status']}', not active")
        vv = await self.verify_version(ws, it["module_id"], it["module_version"], "system:validation", None, record=False)
        if not vv["ok"]:
            problems += [f"integrity: {p}" for p in vv["problems"]]
        m = self.jl(v["manifest"], {})
        env_problem = self._env_ok(m, plan["environment"], v["risk"])
        if env_problem:
            problems.append(env_problem)
        asset = await self._asset(ws, it["asset_id"])
        data = self.jl(it["input"], {})
        vi = await validate_input(self.db, ws, m["input_schema"], data)
        if not vi["valid"]:
            problems += [f"input: {e}" for e in vi["errors"]]
        if vi["asset_ids"] and any(a != it["asset_id"] for a in vi["asset_ids"]):
            problems.append("input references an asset other than the plan item's asset")
        scope = await self._scope_verdict(ws, plan["campaign_id"], asset, vi["targets"])
        if not scope["in_scope"]:
            problems.append(scope["reason"])
        meta = self.jl(it["preconditions"], {}) or {}
        finding = await self._finding(ws, it["finding_id"]) if it["finding_id"] else None
        ctx = await self._precondition_ctx(ws, actor, asset, finding, plan["campaign_id"], plan["environment"], m, vi["targets"], meta.get("external"))
        analysis = pre.evaluate(m.get("preconditions", []), ctx)
        if not analysis["can_proceed"]:
            problems.append("prerequisites are not satisfied: " + "; ".join(i["explanation"] for i in analysis["items"] if i["outcome"] == "UNSATISFIED" or (i["outcome"] == "UNKNOWN" and i.get("required_known")))[:300])
        return {**res, "ok": not problems, "problems": problems, "preconditions": analysis, "targets": vi["targets"], "scope": scope}

    async def validate_plan(self, ws: str, actor: Actor, pid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        await self.cg._authorize(ws, p["campaign_id"], actor, "write")
        if p["status"] not in ("draft", "validated", "invalid"):
            raise _err(f"plan is '{p['status']}' and cannot be validated", 409)
        c = await self.cg._load(ws, p["campaign_id"])
        items = await self.db.fetchall("SELECT * FROM vm_plan_items WHERE workspace_id=? AND plan_id=? ORDER BY seq", (ws, pid))
        checks = [await self._check_item(ws, actor, p, i) for i in items]
        problems = [] if c["status"] == "active" else [f"campaign is '{c['status']}', not active"]
        report = {"ok": all(x["ok"] for x in checks) and not problems, "campaign_problems": problems, "items": checks, "validated_at": self._now()}
        for i, x in zip(items, checks):
            await self.db.execute("UPDATE vm_plan_items SET preconditions=? WHERE item_id=?", (self.js({**(self.jl(i["preconditions"], {}) or {}), "analysis": x.get("preconditions")}), i["item_id"]))
        target = "validated" if report["ok"] else "draft"
        if p["status"] == "validated" and target == "draft":
            await self._set_plan(ws, p, "draft", validation=self.js(report))
        elif p["status"] == "invalid" and report["ok"]:
            await self.db.execute("UPDATE vm_plans SET validation=? WHERE plan_id=?", (self.js(report), pid))     # an invalid plan stays invalid: revise it
        elif p["status"] == "draft" and target == "validated":
            await self._set_plan(ws, p, "validated", validation=self.js(report))
        else:
            await self.db.execute("UPDATE vm_plans SET validation=?, updated_at=? WHERE plan_id=?", (self.js(report), self._now(), pid))
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.validated", "plan", pid, "success" if report["ok"] else "failure", {"ok": report["ok"], "problems": sum(len(x["problems"]) for x in checks) + len(problems)}, corr)
        return {"plan_id": pid, **report}

    async def submit_plan(self, ws: str, actor: Actor, pid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        await self.cg.require_operational(ws, p["campaign_id"], actor, "write")
        if p["status"] != "validated":
            raise _err(f"plan is '{p['status']}'; validate it first", 409)
        await self._set_plan(ws, p, "submitted", submitted_by=actor.user_id, submitted_at=self._now())
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.submitted", "plan", pid, "success", {"risk": p["risk"]}, corr)
        return await self.get_plan(ws, actor, pid)

    async def decide_plan(self, ws: str, actor: Actor, pid: str, approve: bool, comment: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        await self.cg.require_operational(ws, p["campaign_id"], actor, "approve")        # campaign role 'approver' (platform admins pass but segregation below still applies)
        if p["status"] != "submitted":
            raise _err(f"plan is '{p['status']}'; only submitted plans can be decided", 409)
        if actor.user_id == p["submitted_by"] or actor.user_id == p["created_by"]:
            raise _err("segregation of duties: a plan cannot be approved by the person who created or submitted it", 403)
        if not approve and not (comment or "").strip():
            raise _err("a reason is required to reject", 422)
        if approve:                                                                     # re-validate: modules may have been revoked since submission
            rep = await self.validate_plan_readonly(ws, actor, pid)
            if not rep["ok"]:
                raise _err("plan no longer validates: " + "; ".join(pr for x in rep["items"] for pr in x["problems"])[:300], 409)
        await self._set_plan(ws, p, "approved" if approve else "rejected", decided_by=actor.user_id, decided_at=self._now(), decision_comment=(comment or "")[:1000])
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.approved" if approve else "plan.rejected", "plan", pid, "success", {"comment": (comment or "")[:300]}, corr)
        return await self.get_plan(ws, actor, pid)

    async def validate_plan_readonly(self, ws: str, actor: Actor, pid: str) -> Dict[str, Any]:
        p = await self._plan(ws, pid)
        items = await self.db.fetchall("SELECT * FROM vm_plan_items WHERE workspace_id=? AND plan_id=? ORDER BY seq", (ws, pid))
        checks = [await self._check_item(ws, actor, p, i) for i in items]
        return {"ok": all(x["ok"] for x in checks), "items": checks}

    async def cancel_plan(self, ws: str, actor: Actor, pid: str, reason: str = "", corr: Optional[str] = None) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        await self.cg._authorize(ws, p["campaign_id"], actor, "write")
        await self._set_plan(ws, p, "cancelled", decision_comment=(reason or "")[:1000])
        await self.db.execute("UPDATE vm_plan_items SET status='cancelled' WHERE workspace_id=? AND plan_id=? AND status='pending'", (ws, pid))
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.cancelled", "plan", pid, "success", {"reason": (reason or "")[:300]}, corr)
        return await self.get_plan(ws, actor, pid)

    async def revise_plan(self, ws: str, actor: Actor, pid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        """New version of a plan: copies the items into a fresh draft (plan_version + 1) and supersedes the old plan. History is never edited."""
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        st.check(st.PLAN_TRANSITIONS, "plan", p["status"], "superseded")        # before anything is written: a finished plan must not leave a new draft behind
        old = await self.get_plan(ws, actor, pid)
        items = [{"asset_id": i["asset_id"], "module_id": i["module_id"], "finding_id": i["finding_id"], "input": i["input"], "module_version": None,
                  "graph": (i["preconditions"] or {}).get("graph"), "external_preconditions": (i["preconditions"] or {}).get("external"), "update_finding": (i["preconditions"] or {}).get("update_finding")} for i in old["items"]]
        new = await self.create_plan(ws, actor, p["campaign_id"], p["name"], items, p["environment"], p["assessment_id"], corr, _version=p["plan_version"] + 1, _parent=pid)
        try:
            await self._set_plan(ws, await self._plan(ws, pid), "superseded")
        except IntelligenceError:                                             # someone else moved the old plan meanwhile: withdraw the copy
            await self.cancel_plan(ws, actor, new["plan_id"], "revision abandoned: the original plan changed", corr)
            raise
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.superseded", "plan", pid, "success", {"by": new["plan_id"]}, corr)
        return new

    # ---------------------------------------------------------------------------------------------------------------- execution (minimal 4C runner path)
    async def execute_plan(self, ws: str, actor: Actor, pid: str, corr: Optional[str] = None) -> Dict[str, Any]:
        p = await self._plan(ws, pid, await self.visibility(ws, actor))
        if p["status"] != "approved":
            raise _err(f"plan is '{p['status']}'; only approved plans can be executed", 409)
        await self.cg.require_operational(ws, p["campaign_id"], actor, "write")
        results = []
        for it in await self.db.fetchall("SELECT * FROM vm_plan_items WHERE workspace_id=? AND plan_id=? AND status='pending' ORDER BY seq", (ws, pid)):
            # Atomic claim: only one caller moves an item out of 'pending', so a concurrent execute cannot run it again.
            claim = await self.db.execute("UPDATE vm_plan_items SET status='running' WHERE workspace_id=? AND item_id=? AND status='pending'", (ws, it["item_id"]))
            if claim.rowcount != 1:
                if not results:
                    raise _err("the plan is already being executed (or was cancelled); reload it", 409)
                break                                       # someone else took over: items stay in sequence
            try:
                results.append(await self.run_item(ws, actor, p, it, corr))
            except BaseException:                           # no result was recorded: give the claim back
                await self.db.execute("UPDATE vm_plan_items SET status='pending' WHERE workspace_id=? AND item_id=? AND status='running'", (ws, it["item_id"]))
                raise
        left = await self.db.fetchone("SELECT COUNT(*) AS n FROM vm_plan_items WHERE workspace_id=? AND plan_id=? AND status IN ('pending','running')", (ws, pid))
        p = await self._plan(ws, pid)
        if left["n"] == 0 and p["status"] == "approved":
            await self._set_plan(ws, p, "completed")
        await self._event(ws, p["campaign_id"], actor.user_id, "plan.executed", "plan", pid, "success", {"results": [r["status"] for r in results]}, corr)
        return {"plan_id": pid, "results": results}

    _running: Dict[str, "asyncio.Task[Any]"] = {}

    async def cancel_item(self, ws: str, actor: Actor, item_id: str) -> bool:
        t = EngineMixin._running.get(f"{ws}:{item_id}")
        if t and not t.done():
            t.cancel()
            return True
        return False

    async def run_item(self, ws: str, actor: Actor, plan: Dict[str, Any], it: Dict[str, Any], corr: Optional[str] = None) -> Dict[str, Any]:
        """Authorize -> re-verify module -> validate input -> preconditions -> execute adapter under limits -> normalise -> persist -> evidence. Every refusal becomes a persisted result."""
        started = self._now()
        corr = corr or str(uuid.uuid4())
        cid = plan["campaign_id"]
        check = await self._check_item(ws, actor, plan, it)
        v = await self._version(ws, it["module_id"], it["module_version"])
        m = self.jl(v["manifest"], {})
        asset = await self._asset(ws, it["asset_id"])
        ex = m.get("execution", {})
        precond = check.get("preconditions") or {"overall": "NOT_EVALUATED", "items": []}

        async def finish(status: str, level: str, conf: str, summary: str, obs: List[Any], evidence: Dict[str, Any], cleanup: str = "not_required", error: Optional[str] = None) -> Dict[str, Any]:
            return await self._persist_result(ws, actor, plan, it, v, m, asset, started, status, level, conf, summary, obs, evidence, precond, cleanup, error, corr)

        # 1. integrity/policy/prerequisite failures found by the shared check are classified, never executed
        if not check["ok"]:
            blocked = any(("not active" in x) or x.startswith("integrity") or ("environment" in x) or ("only in lab" in x) for x in check["problems"])
            unsat = any(x.startswith("prerequisites") for x in check["problems"])
            status = "BLOCKED_BY_POLICY" if blocked or any("scope" in x for x in check["problems"]) or any(x.startswith("input") for x in check["problems"]) else ("PRECONDITION_FAILED" if unsat else "BLOCKED_BY_POLICY")
            if unsat and not blocked:
                status = "PRECONDITION_FAILED"
            return await finish(status, "inconclusive", "none", "; ".join(check["problems"])[:500], [], {})
        # 2. campaign authorization, re-checked NOW (state may have changed since the plan was approved)
        ad = get_adapter(v["adapter_id"])
        targets = check["targets"]
        try:
            if ad.network:
                for t in targets:
                    await self.cg.authorize_execution(ws, actor, cid, t["host"], corr, engine="validation")
            else:
                await self.cg.require_operational(ws, cid, actor, "write")
        except IntelligenceError as exc:
            return await finish("BLOCKED_BY_POLICY", "inconclusive", "none", f"campaign authorization refused: {exc}", [], {}, error=str(exc)[:300])
        if ad.network and not targets:
            return await finish("BLOCKED_BY_POLICY", "inconclusive", "none", "a network module needs at least one explicit target", [], {})
        # 3. run under the contract's limits
        limits = Limits(int(ex.get("timeout_seconds", 30)), int(ex.get("max_requests", 5)), int(ex.get("max_output_bytes", 200_000)))
        spec = SandboxSpec(egress_allowlist=tuple(f"{t['host']}:{t['port']}" for t in targets) or ("-",), timeout_seconds=limits.timeout_seconds)
        bad_spec = spec.validate()
        if bad_spec:
            return await finish("BLOCKED_BY_POLICY", "inconclusive", "none", "sandbox contract violated: " + "; ".join(bad_spec), [], {})
        cadata = await self._anchor_bundle(ws)
        rctx = RunContext(asset=asset, input=self.jl(it["input"], {}), config=m["adapter"].get("config", {}), allowed_targets=[(t["host"], t["port"]) for t in targets], limits=limits, cadata=cadata, clock=self._now)
        task = asyncio.ensure_future(ad.run(rctx))
        EngineMixin._running[f"{ws}:{it['item_id']}"] = task
        try:
            out: AdapterOutput = await asyncio.wait_for(asyncio.shield(task), limits.timeout_seconds)
        except asyncio.TimeoutError:
            task.cancel()
            return await finish("EXECUTION_FAILED", "inconclusive", "none", f"timed out after {limits.timeout_seconds}s", [], {}, "not_required", "timeout")
        except asyncio.CancelledError:
            task.cancel()
            return await finish("CANCELLED", "inconclusive", "none", "execution cancelled", [], {}, "verified_clean")
        except PolicyViolation as exc:
            return await finish("BLOCKED_BY_POLICY", "inconclusive", "none", f"blocked: {exc}", [], {}, error=str(exc)[:300])
        except Exception as exc:
            # only the exception TYPE is persisted: the message may carry credentials or target data. The full detail goes to the server log, keyed by the correlation id.
            logging.getLogger(__name__).warning("validation adapter failed corr=%s module=%s: %s", corr, it["module_id"], exc)
            return await finish("EXECUTION_FAILED", "inconclusive", "none", f"adapter error: {type(exc).__name__}", [], {}, "not_required", type(exc).__name__)
        finally:
            EngineMixin._running.pop(f"{ws}:{it['item_id']}", None)
        obs = out.observations
        raw = json.dumps(out.evidence, default=str)
        if len(raw.encode()) > limits.max_output_bytes:
            out.evidence = {"truncated": True, "note": f"evidence exceeded {limits.max_output_bytes} bytes and was dropped"}
        return await finish(out.status, out.verification_level, out.confidence, out.summary, obs, out.evidence, out.cleanup_status, out.error)

    async def _anchor_bundle(self, ws: str) -> Optional[str]:
        rows = await self.db.fetchall("SELECT pem FROM ro_trust_anchors WHERE workspace_id=? AND removed_at IS NULL", (ws,))
        return "\n".join(r["pem"] for r in rows) or None

    # ---------------------------------------------------------------------------------------------------------------- results + evidence
    async def _persist_result(self, ws: str, actor: Actor, plan: Dict[str, Any], it: Dict[str, Any], v: Dict[str, Any], m: Dict[str, Any], asset: Dict[str, Any], started: float, status: str, level: str,
                              conf: str, summary: str, obs: List[Any], evidence: Dict[str, Any], precond: Dict[str, Any], cleanup: str, error: Optional[str], corr: str) -> Dict[str, Any]:
        assert status in st.RESULT_STATUSES and level in st.VERIFICATION_LEVELS and conf in st.CONFIDENCE
        rid, ended = str(uuid.uuid4()), self._now()
        cid = plan["campaign_id"]
        redact = set(m.get("evidence_requirements", {}).get("redact", []))
        red_obs = [{"kind": o.kind, "name": o.name, "value": ("[redacted]" if o.name in redact else o.value), "expected": o.expected} for o in obs]
        art_id = None
        if status in ("VALIDATED", "NOT_REPRODUCED", "INCONCLUSIVE"):
            bundle = {"result_id": rid, "module": {"id": v["module_id"], "version": v["version"], "manifest_sha256": v["manifest_sha256"]}, "campaign_id": cid, "asset_id": it["asset_id"], "finding_id": it["finding_id"],
                      "execution_environment": plan["environment"], "isolation": IN_PROCESS_ISOLATION, "status": status, "verification_level": level, "observations": clean(red_obs), "evidence": clean(_redacted(evidence, redact)),
                      "note": "observed facts are in 'observations' and 'evidence'; 'summary' is an interpretation", "summary": summary}
            try:
                art = await self.cg.store_artifact(ws, actor, f"validation-{v['module_id']}-{rid[:8]}.json", "scan_output", json.dumps(bundle, sort_keys=True, default=str).encode(), "application/json", cid,
                                                   [it["finding_id"]] if it["finding_id"] else None, {"source": f"validation module {v['module_id']} {v['version']}", "method": "non-destructive validation", "collected_at": ended}, corr=corr)
                art_id = art["artifact_id"]
                await self.cg._link(ws, actor, art_id, "validation_result", rid, corr)
            except IntelligenceError as exc:
                error = (error or "") + f" evidence not stored: {exc}"[:200]
        await self.db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,assessment_id,plan_id,item_id,asset_id,finding_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,"
                              "status,verification_level,confidence,preconditions,cleanup_status,error,evidence_artifact_id,executed_by,correlation_id,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (rid, ws, cid, plan["assessment_id"], plan["plan_id"], it["item_id"], it["asset_id"], it["finding_id"], v["module_id"], v["version"], v["manifest_sha256"], plan["environment"], started, ended,
                               status, level, conf, self.js(precond), cleanup, (error or None), art_id, actor.user_id, corr, summary[:1000]))
        for n, o in enumerate(red_obs, 1):
            await self.db.execute("INSERT INTO vm_observations (observation_id,workspace_id,result_id,seq,kind,name,value,expected,observed_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, rid, n, o["kind"], o["name"], self.js(clean(o["value"])), self.js(clean(o["expected"])), ended))
        await self.db.execute("UPDATE vm_plan_items SET status=?, result_id=? WHERE item_id=?", ("completed" if status not in ("CANCELLED",) else "cancelled", rid, it["item_id"]))
        meta = self.jl(it["preconditions"], {}) or {}
        g = meta.get("graph")
        if g:
            outcome = {"VALIDATED": "validated", "NOT_REPRODUCED": "not_reproduced", "INCONCLUSIVE": "inconclusive"}.get(status, "not_validated")
            await self.db.execute("INSERT INTO vm_edge_validations (link_id,workspace_id,analysis_id,path_id,step_index,result_id,outcome,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                  (str(uuid.uuid4()), ws, g["analysis_id"], g["path_id"], int(g["step_index"]), rid, outcome, actor.user_id, ended))
        if meta.get("update_finding") and it["finding_id"] and status == "VALIDATED" and level == "verified_non_destructive":
            f = await self._finding(ws, it["finding_id"])
            if f["verification_status"] not in ("verified", "rejected"):
                await self.db.execute("UPDATE ic_findings SET verification_status='verified', updated_at=?, version=version+1 WHERE workspace_id=? AND finding_id=?", (ended, ws, it["finding_id"]))
        VMETRICS.inc("results", status)
        await self._event(ws, cid, actor.user_id, "result.recorded", "result", rid, "success" if status in ("VALIDATED", "NOT_REPRODUCED") else "failure" if status in ("EXECUTION_FAILED",) else "denied" if status == "BLOCKED_BY_POLICY" else "success",
                          {"module": v["module_id"], "version": v["version"], "status": status, "level": level, "asset_id": it["asset_id"], "finding_id": it["finding_id"]}, corr)
        return await self.get_result(ws, actor, rid)

    def _res_out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: r[k] for k in ("result_id", "workspace_id", "campaign_id", "assessment_id", "plan_id", "item_id", "asset_id", "finding_id", "module_id", "module_version", "manifest_sha256", "execution_environment",
                                 "started_at", "ended_at", "status", "verification_level", "confidence", "cleanup_status", "error", "evidence_artifact_id", "executed_by", "correlation_id", "summary")}
        out["preconditions"] = self.jl(r["preconditions"], {})
        out["isolation"] = IN_PROCESS_ISOLATION
        return out

    async def list_results(self, ws: str, actor: Actor, status: Optional[str] = None, campaign_id: Optional[str] = None, module_id: Optional[str] = None, finding_id: Optional[str] = None,
                           asset_id: Optional[str] = None, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        vsql, vp = self.vis_sql(await self.visibility(ws, actor))
        where, params = "workspace_id=?" + vsql, [ws, *vp]
        for col, val in (("status", status), ("campaign_id", campaign_id), ("module_id", module_id), ("finding_id", finding_id), ("asset_id", asset_id)):
            if val:
                where += f" AND {col}=?"; params.append(val)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM vm_results WHERE {where}", tuple(params)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM vm_results WHERE {where} ORDER BY started_at DESC LIMIT {limit} OFFSET {offset}", tuple(params))
        return {"items": [self._res_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def get_result(self, ws: str, actor: Actor, rid: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM vm_results WHERE workspace_id=? AND result_id=?", (ws, rid))
        if not r:
            raise _err("result not found", 404)
        self.need_visible(await self.visibility(ws, actor), r["campaign_id"], "result")
        out = self._res_out(r)
        out["observations"] = [{**o, "value": self.jl(o["value"]), "expected": self.jl(o["expected"])} for o in await self.db.fetchall(
            "SELECT seq,kind,name,value,expected,observed_at FROM vm_observations WHERE workspace_id=? AND result_id=? ORDER BY seq", (ws, rid))]
        return out

    async def result_evidence(self, ws: str, actor: Actor, rid: str) -> Dict[str, Any]:
        """The evidence record behind a result: reuses the Phase 4A evidence store (content-addressed, custody-tracked, integrity-verified). Content access is subject to the evidence ACL."""
        r = await self.get_result(ws, actor, rid)
        if not r["evidence_artifact_id"]:
            return {"result_id": rid, "artifact": None, "note": "no evidence artifact was stored for this result (policy/precondition/execution failures store none)"}
        art = await self.cg.get_artifact(ws, r["evidence_artifact_id"], actor)
        return {"result_id": rid, "artifact": art, "module_version": r["module_version"], "manifest_sha256": r["manifest_sha256"], "execution_environment": r["execution_environment"],
                "distinction": "observations/evidence are measured facts; the result summary and confidence are conclusions drawn from them"}

    # ---------------------------------------------------------------------------------------------------------------- attack graph (Phase 2/3)
    async def plan_from_path(self, ws: str, actor: Actor, campaign_id: str, analysis_id: str, path_id: str, environment: str = "lab", name: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """For each step of a stored attack path that references a finding, discover compatible modules and (if exactly one fits) add it to a DRAFT plan, carrying the step's Phase 3 preconditions.
        Nothing is executed; steps without a compatible module are listed as uncovered."""
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data FROM rs_paths WHERE workspace_id=? AND analysis_id=? AND path_id=?", (ws, analysis_id, path_id))
        if not r:
            raise _err("attack path not found in this workspace", 404)
        path = json.loads(r["data"])
        items, covered, uncovered = [], [], []
        for s in path["steps"]:
            fid = (s.get("refs") or {}).get("finding_id")
            if not fid:
                uncovered.append({"step": s["index"], "label": s["label"], "reason": "step is not tied to a finding"})
                continue
            f = await self._finding(ws, fid)
            comp = await self.compatibility(ws, actor, f["asset_id"], fid, environment, campaign_id)
            if not comp["items"]:
                uncovered.append({"step": s["index"], "label": s["label"], "finding_id": fid, "reason": "no compatible active module"})
                continue
            pick = comp["items"][0]
            ext = [{"kind": p["kind"], "status": p["status"], "explanation": p.get("explanation")} for p in s.get("preconditions", [])]
            items.append({"asset_id": f["asset_id"], "finding_id": fid, "module_id": pick["module_id"], "input": pick["input_template"], "graph": {"analysis_id": analysis_id, "path_id": path_id, "step_index": s["index"]},
                          "external_preconditions": ext})
            covered.append({"step": s["index"], "module_id": pick["module_id"], "alternatives": [x["module_id"] for x in comp["items"][1:]]})
        if not items:
            raise _err("no step of this path has a compatible validation module", 409)
        plan = await self.create_plan(ws, actor, campaign_id, name or f"Path {path_id[:8]} prerequisite validation", items, environment, None, corr)
        return {"plan": plan, "covered_steps": covered, "uncovered_steps": uncovered,
                "note": "this plan checks individual step prerequisites only; it does not execute the path and cannot prove the chain"}

    async def path_validation(self, ws: str, actor: Actor, analysis_id: str, path_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT data FROM rs_paths WHERE workspace_id=? AND analysis_id=? AND path_id=?", (ws, analysis_id, path_id))
        if not r:
            raise _err("attack path not found in this workspace", 404)
        path = json.loads(r["data"])
        vsql, vp = self.vis_sql(await self.visibility(ws, actor), "r.campaign_id")
        links = await self.db.fetchall("SELECT l.step_index, l.result_id, l.outcome, l.created_at FROM vm_edge_validations l JOIN vm_results r ON r.workspace_id=l.workspace_id AND r.result_id=l.result_id "
                                       f"WHERE l.workspace_id=? AND l.analysis_id=? AND l.path_id=?{vsql} ORDER BY l.created_at", (ws, analysis_id, path_id, *vp))
        steps = []
        for s in path["steps"]:
            mine = [l for l in links if l["step_index"] == s["index"]]
            latest = mine[-1] if mine else None
            steps.append({"step": s["index"], "label": s["label"], "validation": latest["outcome"] if latest else "unvalidated", "result_id": latest["result_id"] if latest else None, "attempts": len(mine)})
        n = len(steps)
        v = sum(1 for s in steps if s["validation"] == "validated")
        return {"analysis_id": analysis_id, "path_id": path_id, "steps": steps, "coverage": {"validated": v, "not_reproduced": sum(1 for s in steps if s["validation"] == "not_reproduced"),
                                                                                       "inconclusive": sum(1 for s in steps if s["validation"] == "inconclusive"), "unvalidated": sum(1 for s in steps if s["validation"] == "unvalidated"), "total": n},
                "chain_proven": False, "note": "individual step prerequisites were checked with non-destructive validation; the path itself has NOT been executed or proven end to end"}
