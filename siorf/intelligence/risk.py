"""Explainable risk assessment.

Policy v1 (documented in docs/phase1/PHASE_1_RISK_MODEL.md; stored in ic_risk_policies, never edited in place):

  score = 100 * SUM(weight_i * value_i over AVAILABLE factors) / SUM(weight_i over AVAILABLE factors)
  completeness = SUM(weight over available) / SUM(weight over all)

A factor with no evidence is MISSING: it is listed, excluded from both sums, and lowers `completeness`; it is never
silently treated as zero risk (and never as maximum). Incompatible scales are normalised first (CVSS 0-10 -> 0-1) and the
original CVSS value is preserved separately in ic_finding_scores. Resolved findings (closed/false positive/accepted risk/
remediated) are not scored (level 'resolved'). A score with completeness below the policy minimum is flagged provisional.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from siorf.intelligence import normalize as nz
from siorf.intelligence.errors import IntelligenceError

POLICY_V1: Dict[str, Any] = {
    "factors": {
        "severity": {"weight": 0.35, "map": {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.05}, "basis": "scanner-reported severity; 'unknown' is missing"},
        "verification": {"weight": 0.15, "map": {"confirmed": 1.0, "failed_verification": 0.0}, "basis": "confirmed exploit/PoC raises risk; 'unverified' is NOT evidence either way, so it is missing"},
        "confidence": {"weight": 0.10, "map": {"high": 1.0, "medium": 0.6, "low": 0.3}, "basis": "engine confidence; 'unspecified' is missing"},
        "cvss": {"weight": 0.15, "scale": 10.0, "basis": "CVSS base score normalised to 0-1; original value kept separately; missing when the source gave none"},
        "asset_criticality": {"weight": 0.15, "map": {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}, "basis": "analyst-set business criticality of the affected asset; missing until set"},
        "exposure": {"weight": 0.10, "map": {"internet": 1.0, "internal": 0.4, "isolated": 0.1}, "basis": "asset exposure attribute; no engine supplies it today, so it is always missing"},
    },
    "levels": [{"min": 80, "level": "critical"}, {"min": 60, "level": "high"}, {"min": 40, "level": "medium"}, {"min": 20, "level": "low"}, {"min": 0, "level": "info"}],
    "min_completeness_for_final": 0.5,
    "asset": {"method": "max_finding_plus_breadth", "uplift_per_extra_finding": 2, "uplift_cap": 10},
    "not_modelled": ["compensating controls (no evidence source exists)", "business context beyond asset criticality", "exploit-in-the-wild feeds"],
}
INACTIVE = ("closed", "false_positive", "accepted_risk", "remediated")
CRITICALITY = ("critical", "high", "medium", "low")


def validate_policy(p: Dict[str, Any]) -> None:
    try:
        f = p["factors"]
        assert isinstance(f, dict) and f, "factors required"
        for name, d in f.items():
            assert isinstance(d.get("weight"), (int, float)) and 0 < d["weight"] <= 1, f"{name}: weight must be in (0,1]"
            assert d.get("basis"), f"{name}: basis (documentation) required"
            assert ("map" in d) != ("scale" in d), f"{name}: exactly one of map/scale"
            if "map" in d:
                assert all(isinstance(v, (int, float)) and 0 <= v <= 1 for v in d["map"].values()), f"{name}: map values must be in [0,1]"
            else:
                assert d["scale"] > 0, f"{name}: scale must be positive"
        lv = p["levels"]
        assert lv and lv[-1]["min"] == 0 and all(lv[i]["min"] > lv[i + 1]["min"] for i in range(len(lv) - 1)), "levels must descend to min 0"
        assert 0 <= p["min_completeness_for_final"] <= 1, "min_completeness_for_final in [0,1]"
        a = p["asset"]
        assert a["uplift_per_extra_finding"] >= 0 and a["uplift_cap"] >= 0, "asset uplift must be non-negative"
    except (KeyError, AssertionError, TypeError, AttributeError) as exc:
        raise IntelligenceError(f"invalid risk policy: {exc}", 422)


def _level(policy: Dict[str, Any], score: float) -> str:
    for l in policy["levels"]:
        if score >= l["min"]:
            return l["level"]
    return "info"


def score_factors(policy: Dict[str, Any], raw: Dict[str, Any]) -> Dict[str, Any]:
    """Pure function: raw factor inputs -> factor rows, score, completeness. Unit-tested."""
    rows, num, den, total_w = [], 0.0, 0.0, 0.0
    for name, d in policy["factors"].items():
        w = float(d["weight"])
        total_w += w
        v = raw.get(name)
        norm: Optional[float] = None
        if v is not None:
            if "map" in d:
                norm = d["map"].get(str(v))
            else:
                try:
                    norm = max(0.0, min(1.0, float(v) / d["scale"]))
                except (TypeError, ValueError):
                    norm = None
        if norm is None:
            rows.append({"factor": name, "raw_value": None if v is None else str(v), "normalized": None, "weight": w, "contribution": None, "missing": 1, "basis": d["basis"]})
        else:
            num += w * norm
            den += w
            rows.append({"factor": name, "raw_value": str(v), "normalized": norm, "weight": w, "contribution": None, "missing": 0, "basis": d["basis"]})
    if den == 0:
        return {"rows": rows, "score": None, "completeness": 0.0, "level": "unscored"}
    score = round(100.0 * num / den, 2)
    for r in rows:                                    # contribution in score points (they sum to `score`)
        if not r["missing"]:
            r["contribution"] = round(100.0 * r["weight"] * r["normalized"] / den, 2)
    completeness = round(den / total_w, 4)
    return {"rows": rows, "score": score, "completeness": completeness, "level": _level(policy, score)}


class RiskMixin:
    # ---------------------------------------------------------------- policy
    async def _seed_risk_policy(self) -> None:
        await self.db.execute(
            "INSERT INTO ic_risk_policies VALUES (?,?,?,?,?,?) ON CONFLICT (policy_version) DO NOTHING",
            (1, "Default policy v1: weighted, completeness-aware, missing inputs excluded",
             json.dumps(POLICY_V1, sort_keys=True), 1, "system", time.time()),
        )

    async def active_policy(self) -> Tuple[int, Dict[str, Any]]:
        r = await self.db.fetchone("SELECT policy_version, definition FROM ic_risk_policies WHERE active=1 ORDER BY policy_version DESC LIMIT 1", ())
        if not r:
            raise IntelligenceError("No active risk policy", 500)
        return r["policy_version"], json.loads(r["definition"])

    async def list_policies(self) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return [{**r, "definition": json.loads(r["definition"])} for r in await self.db.fetchall("SELECT * FROM ic_risk_policies ORDER BY policy_version DESC", ())]

    async def create_policy(self, definition: Dict[str, Any], description: str, actor: str) -> Dict[str, Any]:
        validate_policy(definition)
        await self.ensure_schema()
        ver = (await self.db.fetchone("SELECT COALESCE(MAX(policy_version),0)+1 AS v FROM ic_risk_policies", ()))["v"]
        await self.db.execute("INSERT INTO ic_risk_policies VALUES (?,?,?,?,?,?)", (ver, description[:500], json.dumps(definition, sort_keys=True), 0, actor, time.time()))
        await self._audit_log(actor, "intelligence.risk.policy.create", {"policy_version": ver})
        return {"policy_version": ver, "active": 0}

    async def activate_policy(self, version: int, actor: str) -> Dict[str, Any]:
        if not await self.db.fetchone("SELECT 1 AS x FROM ic_risk_policies WHERE policy_version=?", (version,)):
            raise IntelligenceError("Policy version not found", 404)
        await self.db.execute("UPDATE ic_risk_policies SET active=0", ())
        await self.db.execute("UPDATE ic_risk_policies SET active=1 WHERE policy_version=?", (version,))
        await self._audit_log(actor, "intelligence.risk.policy.activate", {"policy_version": version})
        return {"policy_version": version, "active": 1, "note": "Run a recalculation to re-score existing records under this policy."}

    # ---------------------------------------------------------------- inputs
    async def set_asset_criticality(self, ws: str, asset_id: str, criticality: Optional[str], actor: str) -> Dict[str, Any]:
        if criticality is not None and criticality not in CRITICALITY:
            raise IntelligenceError(f"criticality must be one of {list(CRITICALITY)} or null", 422)
        a = await self.db.fetchone("SELECT asset_id, criticality FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not a:
            raise IntelligenceError("Asset not found", 404)
        await self.db.execute("UPDATE ic_assets SET criticality=?, updated_at=? WHERE asset_id=?", (criticality, time.time(), asset_id))
        await self._emit(ws, "asset.updated", "asset", asset_id, "analyst", str(uuid.uuid4()), f"asset.criticality:{asset_id}:{criticality}:{time.time()}", {"criticality": criticality})
        await self._audit_log(actor, "intelligence.asset.criticality", {"workspace_id": ws, "asset_id": asset_id, "from": a["criticality"], "to": criticality})
        await self.recalculate_asset(ws, asset_id, "criticality_change")
        return {"asset_id": asset_id, "criticality": criticality}

    async def _finding_inputs(self, ws: str, f: Dict[str, Any]) -> Dict[str, Any]:
        asset = await self.db.fetchone("SELECT criticality, attributes FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, f["asset_id"]))
        cv = await self.db.fetchone("SELECT score FROM ic_finding_scores WHERE finding_id=? AND score_type IN ('cvss3','cvss') AND score IS NOT NULL ORDER BY score DESC LIMIT 1", (f["finding_id"],))
        attrs = json.loads((asset or {}).get("attributes") or "{}")
        raw: Dict[str, Any] = {"severity": f["severity"] if f["severity"] != "unknown" else None,
                               "verification": f["verification_status"] if f["verification_status"] in ("confirmed", "failed_verification") else None,
                               "confidence": f["confidence"] if f["confidence"] in ("high", "medium", "low") else None,
                               "cvss": cv["score"] if cv else None, "asset_criticality": (asset or {}).get("criticality"), "exposure": attrs.get("exposure")}
        return raw

    # ---------------------------------------------------------------- calculation (idempotent, history-preserving)
    async def _store(self, ws: str, kind: str, eid: str, version: int, calc: Dict[str, Any], inputs: Dict[str, Any], trigger: str, summary: str) -> Tuple[str, bool]:
        ih = nz.content_hash({"v": version, "kind": kind, "inputs": inputs})
        cur = await self.db.fetchone("SELECT assessment_id, inputs_hash FROM ic_risk_assessments WHERE workspace_id=? AND entity_kind=? AND entity_id=? AND is_current=1", (ws, kind, eid))
        if cur and cur["inputs_hash"] == ih:
            return cur["assessment_id"], False                     # same inputs, same policy: no new history row
        if cur:
            await self.db.execute("UPDATE ic_risk_assessments SET is_current=0 WHERE assessment_id=?", (cur["assessment_id"],))
        aid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ic_risk_assessments VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (aid, ws, kind, eid, version, calc["score"], calc["level"], calc["completeness"], ih, 1, time.time(), trigger, summary[:1000]))
        for r in calc["rows"]:
            await self.db.execute("INSERT INTO ic_risk_factors VALUES (?,?,?,?,?,?,?,?,?,?)", (str(uuid.uuid4()), aid, ws, r["factor"], r["raw_value"], r["normalized"], r["weight"], r["contribution"], r["missing"], r["basis"]))
        await self._emit(ws, "risk.recalculated", kind, eid, "intelligence", aid, f"risk:{aid}", {"score": calc["score"], "level": calc["level"], "completeness": calc["completeness"]})
        return aid, True

    async def recalculate_finding(self, ws: str, finding_id: str, trigger: str = "manual") -> Dict[str, Any]:
        await self.ensure_schema()
        f = await self.db.fetchone("SELECT * FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, finding_id))
        if not f:
            raise IntelligenceError("Finding not found", 404)
        ver, policy = await self.active_policy()
        if f["lifecycle_status"] in INACTIVE:
            calc = {"rows": [], "score": None, "completeness": 0.0, "level": "resolved"}
            inputs: Dict[str, Any] = {"lifecycle": f["lifecycle_status"]}
            summary = f"Not scored: finding is {f['lifecycle_status'].replace('_', ' ')}."
        else:
            inputs = await self._finding_inputs(ws, f)
            calc = score_factors(policy, inputs)
            miss = [r["factor"] for r in calc["rows"] if r["missing"]]
            summary = (f"{calc['level']} ({calc['score']}) from {len(calc['rows']) - len(miss)} of {len(calc['rows'])} factors"
                       + (f"; missing: {', '.join(miss)}" if miss else "")
                       + ("; PROVISIONAL (completeness below policy minimum)" if calc["score"] is not None and calc["completeness"] < policy["min_completeness_for_final"] else "")) if calc["score"] is not None else "Unscored: no factor has evidence."
        aid, changed = await self._store(ws, "finding", finding_id, ver, calc, inputs, trigger, summary)
        return {"assessment_id": aid, "changed": changed, "score": calc["score"], "level": calc["level"], "completeness": calc["completeness"]}

    async def recalculate_asset(self, ws: str, asset_id: str, trigger: str = "manual", cascade: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        if not await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id)):
            raise IntelligenceError("Asset not found", 404)
        if cascade:
            for r in await self.db.fetchall("SELECT finding_id FROM ic_findings WHERE workspace_id=? AND asset_id=?", (ws, asset_id)):
                await self.recalculate_finding(ws, r["finding_id"], trigger)
        ver, policy = await self.active_policy()
        rows = await self.db.fetchall(
            "SELECT a.score, a.completeness, a.entity_id FROM ic_risk_assessments a JOIN ic_findings f ON f.finding_id=a.entity_id WHERE a.workspace_id=? AND a.entity_kind='finding' AND a.is_current=1 "
            "AND f.asset_id=? AND a.score IS NOT NULL ORDER BY a.score DESC, a.entity_id", (ws, asset_id))
        if not rows:
            calc = {"rows": [], "score": None, "completeness": 0.0, "level": "unscored"}
            inputs = {"findings": []}
            summary = "Unscored: the asset has no scored active findings (no findings is NOT the same as no risk; it may simply not have been assessed)."
        else:
            pol = policy["asset"]
            uplift = min(pol["uplift_cap"], pol["uplift_per_extra_finding"] * (len(rows) - 1))
            score = round(min(100.0, rows[0]["score"] + uplift), 2)
            calc = {"score": score, "level": _level(policy, score), "completeness": rows[0]["completeness"],
                    "rows": [{"factor": "top_finding", "raw_value": rows[0]["entity_id"], "normalized": rows[0]["score"] / 100.0, "weight": 1.0, "contribution": rows[0]["score"], "missing": 0, "basis": "highest current finding score on this asset"},
                             {"factor": "breadth", "raw_value": str(len(rows)), "normalized": uplift / 100.0, "weight": 0.0, "contribution": uplift, "missing": 0, "basis": f"+{pol['uplift_per_extra_finding']} per additional scored finding, capped at {pol['uplift_cap']}"}]}
            inputs = {"findings": [[r["entity_id"], r["score"]] for r in rows]}
            summary = f"{calc['level']} ({score}): top finding {rows[0]['score']} + breadth {uplift} across {len(rows)} scored findings."
        aid, changed = await self._store(ws, "asset", asset_id, ver, calc, inputs, trigger, summary)
        return {"assessment_id": aid, "changed": changed, "score": calc["score"], "level": calc["level"]}

    async def recalculate_workspace(self, ws: str, trigger: str = "manual", limit: int = 20000) -> Dict[str, Any]:
        await self.ensure_schema()
        t0 = time.perf_counter()
        fchanged = achanged = 0
        fs = await self.db.fetchall("SELECT finding_id FROM ic_findings WHERE workspace_id=? ORDER BY finding_id LIMIT ?", (ws, limit))
        for r in fs:
            fchanged += int((await self.recalculate_finding(ws, r["finding_id"], trigger))["changed"])
        for r in await self.db.fetchall("SELECT asset_id FROM ic_assets WHERE workspace_id=? ORDER BY asset_id LIMIT ?", (ws, limit)):
            achanged += int((await self.recalculate_asset(ws, r["asset_id"], trigger, cascade=False))["changed"])
        return {"findings_scored": len(fs), "findings_changed": fchanged, "assets_changed": achanged, "duration_ms": int((time.perf_counter() - t0) * 1000)}

    async def on_risk_event(self, event: Dict[str, Any]) -> None:
        """Idempotent event consumer: finding.created/updated -> its finding + asset; asset.updated -> that asset's findings + asset."""
        ws, et, eid = event["workspace_id"], event["event_type"], event["entity_id"]
        if et in ("finding.created", "finding.updated"):
            f = await self.db.fetchone("SELECT asset_id FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, eid))
            if f:
                await self.recalculate_finding(ws, eid, f"event:{et}")
                await self.recalculate_asset(ws, f["asset_id"], f"event:{et}", cascade=False)
        elif et == "asset.updated" and event["entity_kind"] == "asset":
            if await self.db.fetchone("SELECT 1 AS x FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, eid)):
                await self.recalculate_asset(ws, eid, f"event:{et}")

    # ---------------------------------------------------------------- queries
    async def list_risks(self, ws: str, entity_kind: Optional[str] = None, level: Optional[str] = None, min_score: Optional[float] = None,
                         limit: int = 50, offset: int = 0, sort: str = "score", desc: bool = True) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self._clamp(limit, offset)
        where, p = "a.workspace_id=? AND a.is_current=1", [ws]
        for col, v in (("a.entity_kind", entity_kind), ("a.level", level)):
            if v:
                where += f" AND {col}=?"; p.append(v)
        if min_score is not None:
            where += " AND a.score>=?"; p.append(float(min_score))
        order = {"score": "a.score", "calculated_at": "a.calculated_at", "level": "a.level"}.get(sort, "a.score")
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS c FROM ic_risk_assessments a WHERE {where}", tuple(p)))["c"]
        rows = await self.db.fetchall(f"SELECT a.* FROM ic_risk_assessments a WHERE {where} ORDER BY CASE WHEN a.score IS NULL THEN 1 ELSE 0 END, {order} {'DESC' if desc else 'ASC'}, a.assessment_id LIMIT ? OFFSET ?", tuple(p) + (limit, offset))
        for r in rows:
            r["entity"] = await self._risk_entity(ws, r["entity_kind"], r["entity_id"])
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def _risk_entity(self, ws: str, kind: str, eid: str) -> Optional[Dict[str, Any]]:
        if kind == "asset":
            return await self.db.fetchone("SELECT asset_id AS id, display_name AS label, asset_type AS type, criticality FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, eid))
        return await self.db.fetchone("SELECT finding_id AS id, title AS label, severity, lifecycle_status AS status FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, eid))

    async def get_risk(self, ws: str, assessment_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        a = await self.db.fetchone("SELECT * FROM ic_risk_assessments WHERE workspace_id=? AND assessment_id=?", (ws, assessment_id))
        if not a:
            raise IntelligenceError("Risk assessment not found", 404)
        a["factors"] = await self.db.fetchall("SELECT factor, raw_value, normalized, weight, contribution, missing, basis FROM ic_risk_factors WHERE workspace_id=? AND assessment_id=? ORDER BY missing, weight DESC, factor", (ws, assessment_id))
        a["entity"] = await self._risk_entity(ws, a["entity_kind"], a["entity_id"])
        _, policy = await self.active_policy()
        pol = await self.db.fetchone("SELECT definition FROM ic_risk_policies WHERE policy_version=?", (a["policy_version"],))
        minc = json.loads(pol["definition"])["min_completeness_for_final"] if pol else policy["min_completeness_for_final"]
        a["provisional"] = a["score"] is not None and a["completeness"] < minc
        a["explanation"] = self._explain(a)
        return a

    @staticmethod
    def _explain(a: Dict[str, Any]) -> str:
        if a["score"] is None:
            return a["summary"] or "Not scored."
        parts = [f"Score {a['score']} ({a['level']}) under policy v{a['policy_version']}, completeness {int(a['completeness'] * 100)}%."]
        for f in a["factors"]:
            if f["missing"]:
                parts.append(f"- {f['factor']}: MISSING ({f['basis']}); excluded, not counted as zero.")
            else:
                parts.append(f"- {f['factor']} = {f['raw_value']} → {f['normalized']:.2f} × weight {f['weight']} → {f['contribution']} points.")
        if a.get("provisional"):
            parts.append("Provisional: too many inputs are missing for this to be treated as a final score.")
        return "\n".join(parts)

    async def risk_history(self, ws: str, kind: str, entity_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        await self.ensure_schema()
        return await self.db.fetchall("SELECT assessment_id, policy_version, score, level, completeness, calculated_at, trigger, is_current FROM ic_risk_assessments WHERE workspace_id=? AND entity_kind=? AND entity_id=? ORDER BY calculated_at DESC, assessment_id LIMIT ?",
                                      (ws, kind, entity_id, max(1, min(limit, 500))))

    async def risk_overview(self, ws: str) -> Dict[str, Any]:
        await self.ensure_schema()
        ver, policy = await self.active_policy()
        lv = {r["level"]: r["c"] for r in await self.db.fetchall("SELECT level, COUNT(*) AS c FROM ic_risk_assessments WHERE workspace_id=? AND is_current=1 AND entity_kind='asset' GROUP BY level", (ws,))}
        flv = {r["level"]: r["c"] for r in await self.db.fetchall("SELECT level, COUNT(*) AS c FROM ic_risk_assessments WHERE workspace_id=? AND is_current=1 AND entity_kind='finding' GROUP BY level", (ws,))}
        top = (await self.list_risks(ws, "asset", limit=10))["items"]
        hist = await self.db.fetchall("SELECT calculated_at, score, entity_kind FROM ic_risk_assessments WHERE workspace_id=? AND score IS NOT NULL ORDER BY calculated_at DESC LIMIT 5000", (ws,))
        days: Dict[str, List[float]] = {}
        for h in hist:
            if h["entity_kind"] == "asset":
                days.setdefault(time.strftime("%Y-%m-%d", time.gmtime(h["calculated_at"])), []).append(h["score"])
        return {"policy_version": ver, "min_completeness_for_final": policy["min_completeness_for_final"], "assets_by_level": lv, "findings_by_level": flv,
                "high_risk_assets": lv.get("critical", 0) + lv.get("high", 0), "top_assets": top,
                "trend": [{"day": d, "assessments": len(v), "avg_score": round(sum(v) / len(v), 2)} for d, v in sorted(days.items())][-30:],
                "trend_note": "Daily average of asset assessments calculated that day (each calculation is a history row); not a time series of a fixed asset set."}
