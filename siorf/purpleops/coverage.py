"""ATT&CK coverage and control effectiveness, computed only from stored validations, correlations, rules and telemetry. A rule or mapping NEVER counts as verified coverage.

Technique status (first match): validations exist -> latest conclusive result per (scenario, asset): all failed VALIDATION_FAILED; mixed PARTIALLY_VALIDATED; all succeeded but older than the
freshness window STALE_VALIDATION; succeeded by detection DETECTION_VALIDATED; succeeded by prevention only PREVENTION_VALIDATED; no conclusive result INCONCLUSIVE. Without validations: declared
telemetry never received NO_TELEMETRY; telemetry but no rule NO_DETECTION_RULE; validated rule RULE_AVAILABLE_UNTESTED; otherwise NOT_ASSESSED."""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.base import PXBase
from siorf.purpleops.metrics import PMET

STATUSES = ("NOT_ASSESSED", "NO_TELEMETRY", "NO_DETECTION_RULE", "RULE_AVAILABLE_UNTESTED", "DETECTION_VALIDATED", "PREVENTION_VALIDATED", "PARTIALLY_VALIDATED", "VALIDATION_FAILED", "STALE_VALIDATION", "INCONCLUSIVE")
FRESH_DAYS = 90
TELEMETRY_DAYS = 30
METHODOLOGY = {"version": "effectiveness/1", "weights": {"detection": 0.35, "prevention": 0.25, "telemetry": 0.2, "response": 0.2}, "min_sample": 5, "required_dimensions": ["detection", "telemetry"],
               "missing_data": "a dimension below the minimum sample is excluded and the remaining weights are renormalized; without the required dimensions no composite is produced",
               "formulas": {"detection": "DETECTED / (DETECTED + PARTIALLY_DETECTED + NOT_DETECTED)", "prevention": "PREVENTED / (PREVENTED + NOT_PREVENTED)",
                            "telemetry": "expected events observed / expected events in conclusive tests", "response": "RESPONDED / (RESPONDED + RESPONSE_DELAYED + NOT_RESPONDED)"},
               "evidence": "only completed validations with a stored evidence package are counted",
               "not": "the score is not a probability that the organization is secure"}
RESULT = {"detection_status": {"DETECTED": True, "PARTIALLY_DETECTED": False, "NOT_DETECTED": False}, "prevention_status": {"PREVENTED": True, "NOT_PREVENTED": False},
          "response_status": {"RESPONDED": True, "RESPONSE_DELAYED": False, "NOT_RESPONDED": False}}


def technique_result(v: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """None when the validation says nothing conclusive about detection or prevention."""
    det = RESULT["detection_status"].get(v["detection_status"])
    prev = RESULT["prevention_status"].get(v["prevention_status"])
    if det is None and prev is None:
        return None
    return {"success": bool(det) or bool(prev), "detected": bool(det), "prevented": bool(prev), "partial": v["detection_status"] == "PARTIALLY_DETECTED"}


class CoverageService(PXBase):
    def __init__(self, db: Any, attack: Any, **kw: Any):
        super().__init__(db, **kw)
        self.attack = attack

    async def _validations(self, ws: str, f: Dict[str, Any]) -> List[Dict[str, Any]]:
        where, p = "workspace_id=? AND execution_status='COMPLETED'", [ws]
        for col in ("campaign_id", "asset_id"):
            if f.get(col):
                where += f" AND {col}=?"
                p.append(f[col])
        for key, op in (("since", ">="), ("until", "<=")):
            if f.get(key) is not None:
                where += f" AND ended_at{op}?"
                p.append(float(f[key]))
        rows = await self.db.fetchall(f"SELECT * FROM px_validations WHERE {where} ORDER BY ended_at DESC LIMIT 20000", tuple(p))
        if f.get("control_id"):
            rows = [r for r in rows if f["control_id"] in self.jl(r["control_ids"], [])]
        if f.get("asset_ids") is not None:
            rows = [r for r in rows if r["asset_id"] in set(f["asset_ids"])]
        if f.get("evidence") == "with":
            rows = [r for r in rows if r["evidence_artifact_id"]]
        elif f.get("evidence") == "without":
            rows = [r for r in rows if not r["evidence_artifact_id"]]
        return rows

    async def _context(self, ws: str, f: Dict[str, Any]) -> Dict[str, Any]:
        rules: Dict[str, List[Dict[str, Any]]] = {}
        for r in await self.db.fetchall("SELECT rule_id, name, lifecycle, validation_status, techniques, required_telemetry FROM px_rules WHERE workspace_id=? AND lifecycle NOT IN ('deprecated','archived')", (ws,)):
            for t in self.jl(r["techniques"], []):
                rules.setdefault(t, []).append(r)
        mappings: Dict[str, int] = {}
        for m in await self.db.fetchall("SELECT technique_id, COUNT(*) AS n FROM px_technique_mappings WHERE workspace_id=? AND status IN ('suggested','verified') GROUP BY technique_id", (ws,)):
            mappings[m["technique_id"]] = m["n"]
        required: Dict[str, set] = {}
        for s in await self.db.fetchall("SELECT definition FROM px_scenarios WHERE workspace_id=? AND status='approved'", (ws,)):
            d = self.jl(s["definition"], {})
            cats = {e["category"] for e in d.get("expected", {}).get("events", [])}
            for t in d.get("attack_techniques", []):
                required.setdefault(t, set()).update(cats)
        since = self._now() - TELEMETRY_DAYS * 86400
        seen = {r["category"] for r in await self.db.fetchall("SELECT DISTINCT category FROM px_events WHERE workspace_id=? AND ingested_at>=?", (ws, since))}
        tagged: set = set()
        for r in await self.db.fetchall("SELECT DISTINCT techniques FROM px_events WHERE workspace_id=? AND ingested_at>=? AND techniques<>'[]'", (ws, since)):
            tagged |= set(self.jl(r["techniques"], []))
        by_tech: Dict[str, List[Dict[str, Any]]] = {}
        for v in await self._validations(ws, f):
            for t in self.jl(v["technique_ids"], []):
                by_tech.setdefault(t, []).append(v)
        return {"rules": rules, "mappings": mappings, "required": required, "seen": seen, "tagged": tagged, "validations": by_tech}

    def _technique(self, tid: str, c: Dict[str, Any]) -> Dict[str, Any]:
        rules, vals, need = c["rules"].get(tid, []), c["validations"].get(tid, []), c["required"].get(tid, set())
        telemetry = True if tid in c["tagged"] else (None if not need else bool(need & c["seen"]))
        good_rules = [r for r in rules if r["validation_status"] == "valid"]
        latest: Dict[tuple, Dict[str, Any]] = {}
        for v in vals:                                                     # newest first
            res = technique_result(v)
            key = (v["scenario_key"], v["asset_id"])
            if res and key not in latest:
                latest[key] = {**res, "ended_at": v["ended_at"], "validation_id": v["validation_id"], "evidence": bool(v["evidence_artifact_id"]), "response": v["response_status"]}
        now = self._now()
        if vals:
            if not latest:
                status = "INCONCLUSIVE"
            elif not any(x["success"] or x["partial"] for x in latest.values()):
                status = "VALIDATION_FAILED"
            elif not all(x["success"] for x in latest.values()):
                status = "PARTIALLY_VALIDATED"
            elif any(now - x["ended_at"] > FRESH_DAYS * 86400 for x in latest.values()):
                status = "STALE_VALIDATION"
            elif any(not x["evidence"] for x in latest.values()):
                status = "INCONCLUSIVE"                                    # success without a stored evidence package is not verified coverage
            elif any(x["detected"] for x in latest.values()):
                status = "DETECTION_VALIDATED"
            else:
                status = "PREVENTION_VALIDATED"
        elif telemetry is False:
            status = "NO_TELEMETRY"
        elif good_rules:
            status = "RULE_AVAILABLE_UNTESTED"
        elif telemetry:
            status = "NO_DETECTION_RULE"
        else:
            status = "NOT_ASSESSED"
        newest = max((x["ended_at"] for x in latest.values()), default=None)
        return {"technique_id": tid, "status": status, "dimensions": {
            "mappings": c["mappings"].get(tid, 0), "telemetry_available": telemetry, "rules": len(rules), "validated_rules": len(good_rules), "validations": len(vals), "conclusive": len(latest),
            "detection_validated": any(x["detected"] for x in latest.values()), "prevention_validated": any(x["prevented"] for x in latest.values()),
            "response_validated": any(x["response"] == "RESPONDED" for x in latest.values()), "evidence_complete": bool(latest) and all(x["evidence"] for x in latest.values()),
            "latest_validation_at": newest, "age_days": None if newest is None else round((now - newest) / 86400, 1)}}

    async def matrix(self, ws: str, domain: str = "enterprise-attack", filters: Optional[Dict[str, Any]] = None, tactic: Optional[str] = None, technique_ids: Optional[List[str]] = None,
                     status: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        try:
            tactics = await self.attack.tactics(domain, None)
            listing = await self.attack.techniques(domain, None, None, tactic, None, None, False, 2000, 0)
            c = await self._context(ws, filters or {})
            wanted = set(technique_ids) if technique_ids is not None else None
            cells = []
            for t in listing["items"]:
                tid = t["id"]
                if wanted is not None and tid not in wanted:
                    continue
                cell = {**self._technique(tid, c), "name": t.get("name"), "tactics": t.get("tactics") or [], "is_subtechnique": bool(t.get("is_subtechnique"))}
                if status and cell["status"] != status:
                    continue
                cells.append(cell)
        except Exception:
            PMET.inc("coverage_errors")
            raise
        counts = {s: sum(x["status"] == s for x in cells) for s in STATUSES}
        total = len(cells)
        validated = counts["DETECTION_VALIDATED"] + counts["PREVENTION_VALIDATED"]
        return {"domain": domain, "dataset_version": listing.get("version") or tactics.get("version"), "tactics": tactics["items"], "techniques": cells, "total": total, "counts": counts,
                "summary": {"validated": validated, "validated_percent": round(100 * validated / total, 2) if total else None, "assessed": total - counts["NOT_ASSESSED"],
                            "definition": "validated = latest conclusive evidence-backed validation(s) succeeded within the freshness window; rules and mappings never count"},
                "freshness_days": FRESH_DAYS, "generated_at": self._now()}

    async def technique(self, ws: str, technique_id: str, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        c = await self._context(ws, filters or {})
        out = self._technique(technique_id, c)
        out["rules"] = [{k: r[k] for k in ("rule_id", "name", "lifecycle", "validation_status")} for r in c["rules"].get(technique_id, [])]
        out["validations"] = [{k: v[k] for k in ("validation_id", "campaign_id", "scenario_key", "scenario_version", "asset_id", "ended_at", "telemetry_status", "detection_status", "prevention_status", "response_status", "evidence_artifact_id")}
                              for v in c["validations"].get(technique_id, [])[:200]]
        return out

    async def snapshot(self, ws: str, actor: Actor, domain: str = "enterprise-attack") -> Dict[str, Any]:
        m = await self.matrix(ws, domain)
        sid = str(uuid.uuid4())
        data = {"counts": m["counts"], "summary": m["summary"], "total": m["total"], "statuses": {x["technique_id"]: x["status"] for x in m["techniques"] if x["status"] != "NOT_ASSESSED"}}
        await self.db.execute("INSERT INTO px_coverage_snapshots (snapshot_id,workspace_id,domain,dataset_version,data,taken_by,taken_at) VALUES (?,?,?,?,?,?,?)", (sid, ws, domain, str(m["dataset_version"]), self.js(data), actor.user_id, self._now()))
        return {"snapshot_id": sid, **data}

    async def trends(self, ws: str, domain: str = "enterprise-attack", limit: int = 100) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self.db.fetchall(f"SELECT snapshot_id, dataset_version, data, taken_by, taken_at FROM px_coverage_snapshots WHERE workspace_id=? AND domain=? ORDER BY taken_at DESC LIMIT {self.page(limit, 0)[0]}", (ws, domain))
        return {"items": [{**r, "data": self.jl(r["data"], {})} for r in reversed(rows)], "note": "snapshots are taken after validations and on request; dataset updates change the denominator"}

    async def navigator_layer(self, ws: str, domain: str = "enterprise-attack") -> Dict[str, Any]:
        """ATT&CK Navigator layer format 4.5."""
        m = await self.matrix(ws, domain)
        colors = {"DETECTION_VALIDATED": "#2e7d32", "PREVENTION_VALIDATED": "#00695c", "PARTIALLY_VALIDATED": "#f9a825", "VALIDATION_FAILED": "#c62828", "STALE_VALIDATION": "#8d6e63",
                  "INCONCLUSIVE": "#6a1b9a", "RULE_AVAILABLE_UNTESTED": "#1565c0", "NO_DETECTION_RULE": "#ef6c00", "NO_TELEMETRY": "#546e7a"}
        return {"name": "ANAVESHAK coverage", "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": str(m["dataset_version"]).split(".")[0]}, "domain": domain,
                "description": m["summary"]["definition"],
                "techniques": [{"techniqueID": x["technique_id"], "color": colors[x["status"]], "comment": x["status"], "enabled": True} for x in m["techniques"] if x["status"] != "NOT_ASSESSED"],
                "legendItems": [{"label": k, "color": v} for k, v in colors.items()]}

    # ------------------------------------------------------------------ effectiveness
    def _measure(self, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        now = self._now()
        usable = [r for r in rows if r["evidence_artifact_id"]]
        out: Dict[str, Any] = {"validations_completed": len(rows), "validations_counted": len(usable)}
        for dim, col in (("detection", "detection_status"), ("prevention", "prevention_status"), ("response", "response_status")):
            res = [RESULT[col].get(r[col]) for r in usable]
            conclusive = [x for x in res if x is not None]
            out[dim] = {"rate": round(100 * sum(conclusive) / len(conclusive), 2) if conclusive else None, "succeeded": sum(conclusive), "conclusive": len(conclusive),
                        "inconclusive": sum(r[col] in ("INCONCLUSIVE", "SOURCE_UNAVAILABLE") for r in usable), "not_applicable": sum(r[col] == "NOT_APPLICABLE" for r in usable)}
        seen = expected = 0
        for r in usable:
            if r["telemetry_status"] in ("OBSERVED", "PARTIAL", "NOT_OBSERVED"):
                items = [p for p in (self.jl(r["result"], {}) or {}).get("expected", {}).values() if p["kind"] == "event"]
                seen += sum(p["observed"] for p in items)
                expected += len(items)
        out["telemetry"] = {"rate": round(100 * seen / expected, 2) if expected else None, "succeeded": seen, "conclusive": expected,
                            "inconclusive": sum(r["telemetry_status"] in ("INCONCLUSIVE", "SOURCE_UNAVAILABLE") for r in usable)}
        out["evidence_completeness"] = round(100 * len(usable) / len(rows), 2) if rows else None
        out["freshness"] = round(100 * sum(now - r["ended_at"] <= FRESH_DAYS * 86400 for r in usable) / len(usable), 2) if usable else None
        for name in ("detection", "time_to_acknowledge", "time_to_respond", "time_to_contain"):
            xs = sorted(v["latency"][name]["seconds"] for v in ((self.jl(r["result"], {}) or {}) for r in usable) if v.get("latency", {}).get(name, {}).get("seconds") is not None)
            out.setdefault("latency", {})["mean_" + ("time_to_detect" if name == "detection" else name)] = {
                "seconds": round(sum(xs) / len(xs), 2) if xs else None, "median": xs[len(xs) // 2] if xs else None, "max": xs[-1] if xs else None, "samples": len(xs),
                "formula": "arithmetic mean over validations where both timestamps exist", "limitation": "measured from synchronized-clock timestamps; see each validation's clock uncertainty"}
        weights, n_min = METHODOLOGY["weights"], METHODOLOGY["min_sample"]
        have = {k: out[k] for k in weights if out[k]["conclusive"] >= n_min}
        if all(k in have for k in METHODOLOGY["required_dimensions"]):
            total = sum(weights[k] for k in have)
            smallest = min(x["conclusive"] for x in have.values())
            out["composite"] = {"score": round(sum(weights[k] * have[k]["rate"] for k in have) / total, 2), "dimensions": sorted(have), "excluded": sorted(set(weights) - set(have)),
                                "confidence": "high" if smallest >= 30 and len(have) == len(weights) else "medium" if smallest >= 15 else "low"}
        else:
            out["composite"] = {"score": None, "reason": f"needs at least {n_min} conclusive samples for {METHODOLOGY['required_dimensions']}"}
        return out

    async def effectiveness(self, ws: str, control_id: Optional[str] = None, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        rows = await self._validations(ws, {**(filters or {}), "control_id": control_id})
        out = {"control_id": control_id, **self._measure(rows), "methodology": METHODOLOGY, "generated_at": self._now()}
        targeted: set = set()
        for r in await self.db.fetchall("SELECT definition FROM px_scenarios WHERE workspace_id=? AND status='approved'", (ws,)):
            targeted |= set(self.jl(r["definition"], {}).get("attack_techniques", []))
        done = {t for r in rows if technique_result(r) for t in self.jl(r["technique_ids"], [])}
        out["validation_coverage"] = {"rate": round(100 * len(done & targeted) / len(targeted), 2) if targeted else None, "validated_techniques": len(done & targeted), "techniques_with_approved_scenarios": len(targeted)}
        if control_id:
            hist = await self.db.fetchall("SELECT methodology_version, data, taken_at FROM px_effectiveness WHERE workspace_id=? AND control_id=? ORDER BY taken_at DESC LIMIT 100", (ws, control_id))
            out["history"] = [{**h, "data": self.jl(h["data"], {})} for h in reversed(hist)]
        return out

    async def record_measurement(self, ws: str, control_id: str) -> None:
        e = await self.effectiveness(ws, control_id)
        data = {k: e[k] for k in ("detection", "prevention", "response", "telemetry", "composite", "validations_counted")}
        await self.db.execute("INSERT INTO px_effectiveness (measurement_id,workspace_id,control_id,methodology_version,data,taken_at) VALUES (?,?,?,?,?,?)", (str(uuid.uuid4()), ws, control_id, METHODOLOGY["version"], self.js(data), self._now()))
