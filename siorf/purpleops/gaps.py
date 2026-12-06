"""Detection gaps from evaluated validations, their remediation lifecycle and retests.

candidate -> open -> triaged -> assigned -> remediation_in_progress -> ready_for_retest -> retest_running -> verified_fixed -> closed

* Inconclusive results only create `candidate` gaps, which an analyst must confirm or dismiss.
* A gap is verified fixed ONLY by a retest validation whose failing dimension conclusively succeeds and has stored evidence. It can otherwise be closed only through an exception approved by a second person.
* The same failure seen again adds an occurrence; if the gap was fixed or closed it reopens (regression)."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase

CATEGORIES = ("missing_telemetry", "missing_rule", "invalid_rule", "rule_mismatch", "delayed_detection", "alert_routing_failure", "prevention_failure", "response_failure", "unsupported_control",
              "insufficient_evidence", "stale_validation")
OPEN_STATES = ("candidate", "open", "triaged", "assigned", "remediation_in_progress", "ready_for_retest", "retest_running")
TRANSITIONS = {"open": ("candidate",), "triaged": ("open",), "assigned": ("open", "triaged", "assigned"), "remediation_in_progress": ("assigned",), "ready_for_retest": ("remediation_in_progress",),
               "closed": ("verified_fixed",), "dismissed": ("candidate",)}
RECOMMENDATION = {
    "missing_telemetry": "Confirm the data source is collected from the asset and forwarded to a configured telemetry source.",
    "missing_rule": "Write or import a detection rule for the technique, test it with positive and negative cases, approve and deploy it.",
    "invalid_rule": "Correct the rule so it passes validation, then re-test and redeploy it.",
    "rule_mismatch": "Compare the observed events with the rule logic and field mappings; update and re-test the rule.",
    "delayed_detection": "Review collection intervals, pipeline delay and rule schedule.",
    "alert_routing_failure": "Check alert destinations and routing configuration.",
    "prevention_failure": "Review the control policy that was expected to block the action.",
    "response_failure": "Review the response runbook, on-call routing and ownership.",
    "unsupported_control": "Register a control of the required category, or record that this coverage is not available.",
    "insufficient_evidence": "Restore evidence storage or telemetry, then repeat the validation.",
    "stale_validation": "Repeat the validation.",
}
SEVERITY = {"prevention_failure": "high", "missing_telemetry": "high", "missing_rule": "high", "rule_mismatch": "high", "invalid_rule": "medium", "delayed_detection": "medium", "alert_routing_failure": "medium",
            "response_failure": "medium", "unsupported_control": "medium", "insufficient_evidence": "low", "stale_validation": "low"}
DIMENSION = {"missing_telemetry": ("telemetry_status", "OBSERVED"), "missing_rule": ("detection_status", "DETECTED"), "invalid_rule": ("detection_status", "DETECTED"), "rule_mismatch": ("detection_status", "DETECTED"),
             "delayed_detection": ("detection_status", "DETECTED"), "alert_routing_failure": ("detection_status", "DETECTED"), "prevention_failure": ("prevention_status", "PREVENTED"),
             "response_failure": ("response_status", "RESPONDED")}


class GapService(PXBase):
    def __init__(self, db: Any, validations: Any, campaigns: Any, **kw: Any):
        super().__init__(db, **kw)
        self.validations, self.cg = validations, campaigns

    async def candidates(self, ws: str, v: Dict[str, Any]) -> List[Dict[str, Any]]:
        """(category, confirmed?, expected, observed) derived from one completed validation."""
        o = v.get("result") or {}
        exp = v["definition"]["expected"]
        out: List[Dict[str, Any]] = []

        def add(cat: str, sure: bool, expected: str, observed: str):
            out.append({"category": cat, "confirmed": sure, "expected": expected, "observed": observed})
        if v["telemetry_status"] in ("NOT_OBSERVED", "PARTIAL"):
            add("missing_telemetry", True, f"{len(exp['events'])} expected event(s)", v["telemetry_status"])
        det = v["detection_status"]
        if det in ("NOT_DETECTED", "PARTIALLY_DETECTED"):
            cat = "rule_mismatch"
            for d in exp["detections"]:
                if (o.get("expected", {}).get(d["id"]) or {}).get("observed"):
                    continue
                if d.get("rule_id"):
                    r = await self.db.fetchone("SELECT validation_status, deployed_version FROM px_rules WHERE workspace_id=? AND rule_id=?", (ws, d["rule_id"]))
                    cat = "missing_rule" if not r else "invalid_rule" if r["validation_status"] == "invalid" else "missing_rule" if r["deployed_version"] is None else "rule_mismatch"
                    break
            if v["telemetry_status"] == "NOT_OBSERVED":
                cat = "missing_telemetry"                  # without the underlying events the rule cannot be blamed
            if not any(g["category"] == cat for g in out):
                add(cat, True, "detection by the expected rule(s)", det)
        if o.get("late_detection"):
            add("delayed_detection", True, f"detection within {exp['max_detection_latency_s']} s", f"{o['latency']['detection']['seconds']} s")
        if any(m["kind"] == "delivery_failed" for m in v.get("marks", [])):
            add("alert_routing_failure", True, "alert delivered to its destination", "delivery recorded as failed")
        if v["prevention_status"] == "NOT_PREVENTED":
            add("prevention_failure", True, "the control blocks the action", "NOT_PREVENTED")
        if v["response_status"] in ("NOT_RESPONDED", "RESPONSE_DELAYED"):
            add("response_failure", True, f"response within {exp['response']['max_minutes']} min", v["response_status"])
        if v.get("missing_control_categories"):
            add("unsupported_control", True, f"control categories {v['missing_control_categories']}", "none selected/registered")
        unsure = [k for k in ("telemetry_status", "detection_status", "prevention_status") if v[k] in ("INCONCLUSIVE", "SOURCE_UNAVAILABLE")]
        if v.get("evidence_error"):
            add("insufficient_evidence", True, "a stored evidence package", v["evidence_error"])
        elif unsure:
            add("insufficient_evidence", False, "conclusive results", ", ".join(f"{k}={v[k]}" for k in unsure))
        return out

    async def from_validation(self, ws: str, actor: Actor, v: Dict[str, Any]) -> List[str]:
        await self.ensure_schema()
        if v.get("gap_id"):
            await self._finish_retest(ws, actor, v)
        ids = []
        techniques = v["technique_ids"] or [None]
        for g in await self.candidates(ws, v):
            for tech in techniques[:20]:
                ids.append(await self._upsert(ws, actor, v, g, tech))
        return ids

    async def _upsert(self, ws: str, actor: Actor, v: Dict[str, Any], g: Dict[str, Any], tech: Optional[str]) -> str:
        controls = ",".join(sorted(v["control_ids"]))
        key = hashlib.sha256("|".join(str(x) for x in (g["category"], tech, v["asset_id"], controls, v["scenario_key"])).encode()).hexdigest()
        now = self._now()
        r = await self.db.fetchone("SELECT * FROM px_gaps WHERE workspace_id=? AND dedup_key=?", (ws, key))
        if r:
            if r["last_validation_id"] == v["validation_id"]:
                await self.db.execute("UPDATE px_gaps SET observed=?, updated_at=? WHERE gap_id=?", (g["observed"], now, r["gap_id"]))
                return r["gap_id"]
            status = r["status"]
            if status in ("verified_fixed", "closed", "dismissed"):
                status = "open" if g["confirmed"] else "candidate"
                await self._event(ws, r["gap_id"], actor.user_id, "reopened", f"seen again in validation {v['validation_id']}")
            elif status == "candidate" and g["confirmed"]:
                status = "open"
            await self.db.execute("UPDATE px_gaps SET status=?, observed=?, occurrences=occurrences+1, last_validation_id=?, regression=?, updated_at=?, row_version=row_version+1 WHERE gap_id=?",
                                  (status, g["observed"], v["validation_id"], 1 if r["status"] in ("verified_fixed", "closed") else r["regression"], now, r["gap_id"]))
            return r["gap_id"]
        gid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO px_gaps (gap_id,workspace_id,dedup_key,category,campaign_id,asset_id,control_ids,technique_id,scenario_key,expected,observed,severity,confidence,status,recommendation,first_validation_id,last_validation_id,occurrences,regression,created_at,updated_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                              (gid, ws, key, g["category"], v["campaign_id"], v["asset_id"], self.js(v["control_ids"]), tech, v["scenario_key"], g["expected"], g["observed"], SEVERITY[g["category"]],
                               "high" if g["confirmed"] else "low", "open" if g["confirmed"] else "candidate", RECOMMENDATION[g["category"]], v["validation_id"], v["validation_id"], 1, 0, now, now))
        await self._event(ws, gid, actor.user_id, "created", f"validation {v['validation_id']}")
        return gid

    async def _event(self, ws: str, gap_id: str, actor: str, action: str, note: str, artifact_id: Optional[str] = None) -> None:
        await self.db.execute("INSERT INTO px_gap_events (event_id,workspace_id,gap_id,actor,action,note,artifact_id,occurred_at) VALUES (?,?,?,?,?,?,?,?)", (str(uuid.uuid4()), ws, gap_id, actor, action, note[:2000], artifact_id, self._now()))

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k not in ("workspace_id", "dedup_key")}
        out["control_ids"] = self.jl(r["control_ids"], [])
        out["regression"] = bool(r["regression"])
        out["retest_required"] = r["status"] not in ("verified_fixed", "closed", "dismissed")
        return out

    async def row(self, ws: str, gap_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_gaps WHERE workspace_id=? AND gap_id=?", (ws, gap_id))
        if not r:
            raise _err("gap not found", 404)
        return r

    async def get(self, ws: str, gap_id: str) -> Dict[str, Any]:
        out = self._out(await self.row(ws, gap_id))
        out["history"] = await self.db.fetchall("SELECT actor, action, note, artifact_id, occurred_at FROM px_gap_events WHERE workspace_id=? AND gap_id=? ORDER BY occurred_at", (ws, gap_id))
        cols = "validation_id, scenario_version, execution_status, telemetry_status, detection_status, prevention_status, response_status, ended_at, evidence_artifact_id, gap_id, created_at"
        out["before"] = await self.db.fetchone(f"SELECT {cols} FROM px_validations WHERE workspace_id=? AND validation_id=?", (ws, out["first_validation_id"]))
        out["retests"] = await self.db.fetchall(f"SELECT {cols} FROM px_validations WHERE workspace_id=? AND gap_id=? ORDER BY created_at", (ws, gap_id))
        return out

    async def list(self, ws: str, filters: Optional[Dict[str, Any]] = None, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        where, p = "workspace_id=?", [ws]
        f = filters or {}
        for col in ("status", "severity", "category", "technique_id", "asset_id", "campaign_id", "owner"):
            if f.get(col):
                where += f" AND {col}=?"
                p.append(f[col])
        if f.get("control_id"):
            where += " AND control_ids LIKE ?"
            p.append(f'%"{str(f["control_id"])[:40]}"%')
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM px_gaps WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_gaps WHERE {where} ORDER BY updated_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def _move(self, ws: str, r: Dict[str, Any], status: str, **cols: Any) -> None:
        cols = {"status": status, "updated_at": self._now(), **cols}
        res = await self.db.execute(f"UPDATE px_gaps SET {', '.join(k + '=?' for k in cols)}, row_version=row_version+1 WHERE workspace_id=? AND gap_id=? AND row_version=?", (*cols.values(), ws, r["gap_id"], r["row_version"]))
        if res.rowcount != 1:
            raise _err("the gap was changed by someone else; reload it", 409)

    async def _may_change(self, ws: str, actor: Actor, r: Dict[str, Any]) -> None:
        """Changing a gap needs the campaign 'write' role or being the gap's current owner (platform admins pass, as for other campaign actions)."""
        if actor.admin or (r["owner"] and r["owner"] == actor.user_id):
            return
        if not r["campaign_id"]:
            raise _err("only the gap owner or a platform admin may change this gap", 403)
        await self.cg._authorize(ws, r["campaign_id"], actor, "write")

    async def transition(self, ws: str, actor: Actor, gap_id: str, status: str, note: str = "", owner: Optional[str] = None, rule_id: Optional[str] = None, change_reference: Optional[str] = None,
                         artifact_id: Optional[str] = None) -> Dict[str, Any]:
        r = await self.row(ws, gap_id)
        await self._may_change(ws, actor, r)
        if status not in TRANSITIONS or r["status"] not in TRANSITIONS[status]:
            raise _err(f"cannot move a gap from '{r['status']}' to '{status}'", 409)
        cols: Dict[str, Any] = {}
        if status == "assigned":
            if not owner or not await self.db.fetchone("SELECT 1 AS x FROM workspace_members WHERE workspace_id=? AND user_id=?", (ws, owner)):
                raise _err("owner must be a member of this workspace", 422)
            cols["owner"] = owner
        if status in ("ready_for_retest", "dismissed", "closed") and not note.strip():
            raise _err("a note is required", 422)
        if rule_id:
            rule = await self.db.fetchone("SELECT rule_id, current_version FROM px_rules WHERE workspace_id=? AND rule_id=?", (ws, rule_id))
            if not rule:
                raise _err("rule not found", 404)
            cols.update(rule_id=rule_id, rule_version=rule["current_version"])
        if change_reference:
            cols["change_reference"] = change_reference[:200]
        if artifact_id and not await self.db.fetchone("SELECT 1 AS x FROM cg_artifacts WHERE workspace_id=? AND artifact_id=?", (ws, artifact_id)):
            raise _err("evidence artifact not found", 404)
        await self._move(ws, r, status, **cols)
        await self._event(ws, gap_id, actor.user_id, status, note or owner or "", artifact_id)
        return await self.get(ws, gap_id)

    async def retest(self, ws: str, actor: Actor, gap_id: str, campaign_id: Optional[str] = None) -> Dict[str, Any]:
        r = await self.row(ws, gap_id)
        if r["status"] != "ready_for_retest":
            raise _err("the gap must be ready for retest", 409)
        first = await self.validations.get(ws, r["first_validation_id"])
        v = await self.validations.create(ws, actor, campaign_id or first["campaign_id"], first["scenario_id"], first["target"], first["control_ids"], first["asset_id"], first["context"], first["clock_uncertainty_s"], gap_id=gap_id)
        await self._move(ws, r, "retest_running")
        await self._event(ws, gap_id, actor.user_id, "retest_created", v["validation_id"])
        return v

    async def _finish_retest(self, ws: str, actor: Actor, v: Dict[str, Any]) -> None:
        r = await self.row(ws, v["gap_id"])
        if r["status"] != "retest_running":
            return
        col, want = DIMENSION.get(r["category"], (None, None))
        late = r["category"] == "delayed_detection" and (v["result"] or {}).get("late_detection") is not False
        routed = r["category"] == "alert_routing_failure" and not any(m["kind"] == "alert_delivered" for m in v.get("marks", []))
        if col is None:                                                    # unsupported control / evidence / staleness: success = the condition no longer occurs and results are conclusive
            again = any(g["category"] == r["category"] for g in await self.candidates(ws, v))
            status, note = ("ready_for_retest", "the condition is still present") if again else ("verified_fixed", "the condition did not recur")
        elif v["evidence_error"]:
            status, note = "ready_for_retest", "the retest has no stored evidence"
        elif v[col] == want and not late and not routed:
            status, note = "verified_fixed", f"{col}={v[col]}"
        elif v[col] in ("INCONCLUSIVE", "SOURCE_UNAVAILABLE", "NOT_APPLICABLE") or routed:
            status, note = "ready_for_retest", f"retest inconclusive ({col}={v[col]})"
        else:
            status, note = "remediation_in_progress", f"retest failed ({col}={v[col]}{', still late' if late else ''})"
        await self._move(ws, r, status)
        await self._event(ws, r["gap_id"], actor.user_id, status, f"retest {v['validation_id']}: {note}", v.get("evidence_artifact_id"))

    async def abandon_retest(self, ws: str, actor: Actor, validation_id: str) -> None:
        """A cancelled or failed retest returns its gap to ready_for_retest."""
        v = await self.validations.get(ws, validation_id)
        if v.get("gap_id"):
            r = await self.row(ws, v["gap_id"])
            if r["status"] == "retest_running":
                await self._move(ws, r, "ready_for_retest")
                await self._event(ws, r["gap_id"], actor.user_id, "ready_for_retest", f"retest {validation_id} was not completed")

    async def request_exception(self, ws: str, actor: Actor, gap_id: str, justification: str, expires_at: float) -> Dict[str, Any]:
        r = await self.row(ws, gap_id)
        await self._may_change(ws, actor, r)
        if r["status"] not in OPEN_STATES or r["status"] == "retest_running":
            raise _err("an exception can only be requested for an open gap", 409)
        if not justification.strip() or not self._now() < expires_at <= self._now() + 366 * 86400:
            raise _err("a justification and an expiry within one year are required", 422)
        await self._move(ws, r, r["status"], exception_requested_by=actor.user_id, exception_reason=justification[:2000], exception_expires_at=expires_at, exception_approved_by=None)
        await self._event(ws, gap_id, actor.user_id, "exception_requested", justification)
        return await self.get(ws, gap_id)

    async def approve_exception(self, ws: str, actor: Actor, gap_id: str, note: str) -> Dict[str, Any]:
        r = await self.row(ws, gap_id)
        if not r["exception_requested_by"] or r["exception_approved_by"] or r["status"] not in OPEN_STATES:
            raise _err("no pending exception", 409)
        if actor.user_id == r["exception_requested_by"]:
            raise _err("an exception must be approved by someone else", 403)
        await self._move(ws, r, "closed", exception_approved_by=actor.user_id, closed_reason="approved_exception")
        await self._event(ws, gap_id, actor.user_id, "exception_approved", note)
        return await self.get(ws, gap_id)

    async def reopen(self, ws: str, actor: Actor, gap_id: str, reason: str) -> Dict[str, Any]:
        r = await self.row(ws, gap_id)
        await self._may_change(ws, actor, r)
        if r["status"] not in ("verified_fixed", "closed", "dismissed") or not reason.strip():
            raise _err("only a fixed, closed or dismissed gap can be reopened, with a reason", 409)
        await self._move(ws, r, "open", closed_reason=None, exception_requested_by=None, exception_approved_by=None)
        await self._event(ws, gap_id, actor.user_id, "reopened", reason)
        return await self.get(ws, gap_id)

    async def maintenance(self, ws: str, actor: Actor, fresh_days: int = 90) -> Dict[str, int]:
        """Expired exceptions reopen; scenarios whose latest completed validation is older than the freshness window produce stale-validation gaps."""
        await self.ensure_schema()
        now, reopened, stale = self._now(), 0, 0
        for r in await self.db.fetchall("SELECT * FROM px_gaps WHERE workspace_id=? AND status='closed' AND closed_reason='approved_exception' AND exception_expires_at<?", (ws, now)):
            await self._move(ws, r, "open", closed_reason=None, exception_requested_by=None, exception_approved_by=None)
            await self._event(ws, r["gap_id"], actor.user_id, "reopened", "the approved exception expired")
            reopened += 1
        seen: set = set()
        for row in await self.db.fetchall("SELECT validation_id, scenario_key, asset_id, ended_at FROM px_validations WHERE workspace_id=? AND execution_status='COMPLETED' ORDER BY ended_at DESC LIMIT 20000", (ws,)):
            k = (row["scenario_key"], row["asset_id"])
            if k in seen:
                continue
            seen.add(k)
            if now - row["ended_at"] > fresh_days * 86400:
                v = await self.validations.get(ws, row["validation_id"])
                for tech in (v["technique_ids"] or [None])[:20]:
                    await self._upsert(ws, actor, v, {"category": "stale_validation", "confirmed": True, "expected": f"validation within {fresh_days} days", "observed": f"last validation {int((now - row['ended_at']) / 86400)} days ago"}, tech)
                stale += 1
        return {"exceptions_reopened": reopened, "stale_validations": stale}
