"""Attack-path evidence correlation and traceable business impact.

Element states (per node/edge/step): OBSERVED, VALIDATED, INFERRED, HYPOTHETICAL, DISPROVEN, INCONCLUSIVE.
Rules (see docs/phase4e/PHASE_4E_ATTACK_GRAPH_CORRELATION.md):
* a software VERSION match (`potentially_vulnerable`) is INFERRED, never VALIDATED;
* VALIDATED needs a direct non-destructive observation (validation result VALIDATED);
* DISPROVEN needs a direct observation that the condition does not hold (NOT_REPRODUCED with medium/high confidence); "could not reproduce" with low/no confidence is INCONCLUSIVE;
* validating individual elements NEVER marks the path as proven (`chain_proven` is always False): a path is a conjunction of steps and nothing here executes it end to end.
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.evidence_intel.base import EBase

STATES = ("OBSERVED", "VALIDATED", "INFERRED", "HYPOTHETICAL", "DISPROVEN", "INCONCLUSIVE")
KINDS = ("node", "edge", "path")
LEVELS = ("low", "medium", "high", "critical")
SENSITIVE_CLASSES = frozenset({"confidential", "restricted", "secret", "pii", "phi", "pci", "regulated"})
IMPACT_FORMULA = ("impact_level = criticality(asset) raised by one level if classification(asset) is in {confidential, restricted, secret, pii, phi, pci, regulated}, capped at critical. "
                  "UNKNOWN if the asset has no recorded criticality. This is POTENTIAL business impact if the asset were compromised; it is not a loss estimate and no monetary value is computed. "
                  "Evidence strength (validated / inferred / observed findings on the asset) is reported separately and does not change the level.")


def derive_state(result: Dict[str, Any]) -> str:
    st, level, conf = result["status"], result["verification_level"], result["confidence"]
    if st == "VALIDATED":
        return "VALIDATED"
    if st == "NOT_REPRODUCED":
        return "DISPROVEN" if conf in ("medium", "high") else "INCONCLUSIVE"
    if st == "INCONCLUSIVE" and level == "potentially_vulnerable":
        return "INFERRED"
    return "INCONCLUSIVE"


def phase3_state(step: Dict[str, Any]) -> str:
    """The state Phase 3 itself supports for a step, before any 4C validation."""
    ev = (step.get("evidence_verification") or {}).get("state")
    sc = step.get("state_class")
    if sc == "INVALIDATED" or ev in ("CONTRADICTED", "REJECTED"):
        return "DISPROVEN"
    if ev in ("VERIFIED", "PARTIALLY_VERIFIED"):
        return "OBSERVED"
    if ev == "INFERRED":
        return "INFERRED"
    return "HYPOTHETICAL"


class GraphMixin(EBase):
    async def _path(self, ws: str, path_id: str, analysis_id: Optional[str] = None) -> Dict[str, Any]:
        await self.ensure_schema()
        if analysis_id:
            r = await self.db.fetchone("SELECT analysis_id, path_id, data FROM rs_paths WHERE workspace_id=? AND analysis_id=? AND path_id=?", (ws, analysis_id, path_id))
        else:
            rows = await self.db.fetchall("SELECT analysis_id, path_id, data FROM rs_paths WHERE workspace_id=? AND path_id=?", (ws, path_id))
            if len(rows) > 1:
                raise _err("path id is ambiguous across analyses; pass analysis_id", 409)
            r = rows[0] if rows else None
        if not r:
            raise _err("attack path not found in this workspace", 404)
        return {"analysis_id": r["analysis_id"], "path_id": r["path_id"], "data": json.loads(r["data"])}

    @staticmethod
    def _nodes(path: Dict[str, Any]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for s in path["steps"]:
            for end in ("from", "to"):
                st = s[end]["state"]
                out[f"{st[0]}:{st[1]}"] = s[end].get("name") or str(st[1])
        return out

    async def _result(self, ws: str, actor: Actor, result_id: str) -> Dict[str, Any]:
        try:
            r = await self.db.fetchone("SELECT * FROM vm_results WHERE workspace_id=? AND result_id=?", (ws, result_id))
        except Exception:
            r = None
        if not r:
            raise _err("validation result not found in this workspace", 404)
        vis = await self.visibility(ws, actor)
        if vis is not None and r["campaign_id"] not in vis:
            raise _err("validation result not found in this workspace", 404)
        return r

    # ------------------------------------------------------------------ linking
    async def link_result(self, ws: str, actor: Actor, analysis_id: str, path_id: str, element_kind: str, element_id: str, result_id: str, step_index: Optional[int] = None,
                          note: Optional[str] = None, corr: Optional[str] = None) -> Dict[str, Any]:
        """Attach a validation result (and, through it, its evidence artifact and finding) to a graph node, edge (step) or path. The state is DERIVED from the result, never chosen."""
        if element_kind not in KINDS:
            raise _err(f"element_kind must be one of {list(KINDS)}", 422)
        p = await self._path(ws, path_id, analysis_id)
        steps = p["data"]["steps"]
        if element_kind == "edge":
            if step_index is None or not any(s["index"] == step_index for s in steps):
                raise _err("edge links need a valid step_index of this path", 422)
            element_id = f"{path_id}#{step_index}"
        elif element_kind == "node":
            if element_id not in self._nodes(p["data"]):
                raise _err("node is not part of this path", 422)
        else:
            element_id = path_id
        r = await self._result(ws, actor, result_id)
        dup = await self.db.fetchone("SELECT link_id FROM ei_graph_links WHERE workspace_id=? AND analysis_id=? AND path_id=? AND element_kind=? AND element_id=? AND result_id=?",
                                     (ws, analysis_id, path_id, element_kind, element_id, result_id))
        if dup:
            return await self.db.fetchone("SELECT * FROM ei_graph_links WHERE link_id=?", (dup["link_id"],))
        lid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO ei_graph_links (link_id,workspace_id,analysis_id,path_id,element_kind,element_id,step_index,result_id,artifact_id,finding_id,asset_id,state,confidence,methodology,module_ref,observed_at,note,linked_by,created_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (lid, ws, analysis_id, path_id, element_kind, element_id, step_index if element_kind == "edge" else None, result_id, r["evidence_artifact_id"], r["finding_id"], r["asset_id"], derive_state(r),
                               r["confidence"], r["verification_level"], f"{r['module_id']}@{r['module_version']}", r["ended_at"], (note or "")[:500] or None, actor.user_id, self._now()))
        return await self.db.fetchone("SELECT * FROM ei_graph_links WHERE link_id=?", (lid,))

    async def sync_from_validation(self, ws: str, actor: Actor, analysis_id: str, path_id: str) -> Dict[str, Any]:
        """Create edge links for every 4C step validation recorded for this path (idempotent)."""
        await self._path(ws, path_id, analysis_id)
        try:
            rows = await self.db.fetchall("SELECT step_index, result_id FROM vm_edge_validations WHERE workspace_id=? AND analysis_id=? AND path_id=? ORDER BY created_at", (ws, analysis_id, path_id))
        except Exception:
            rows = []
        made = skipped = 0
        for r in rows:
            try:
                before = await self.db.fetchone("SELECT 1 AS x FROM ei_graph_links WHERE workspace_id=? AND analysis_id=? AND path_id=? AND element_kind='edge' AND step_index=? AND result_id=?", (ws, analysis_id, path_id, r["step_index"], r["result_id"]))
                await self.link_result(ws, actor, analysis_id, path_id, "edge", "", r["result_id"], r["step_index"])
                made, skipped = (made, skipped + 1) if before else (made + 1, skipped)
            except Exception as exc:
                if getattr(exc, "status_code", None) in (403, 404):
                    skipped += 1
                    continue
                raise
        return {"linked": made, "already_linked": skipped}

    # ------------------------------------------------------------------ evidence views
    async def _element_bundle(self, ws: str, links: List[Dict[str, Any]]) -> Dict[str, Any]:
        results, artifacts, findings = [], [], []
        for l in links:
            if l["result_id"]:
                r = await self.db.fetchone("SELECT result_id,module_id,module_version,status,verification_level,confidence,summary,ended_at,finding_id,evidence_artifact_id FROM vm_results WHERE workspace_id=? AND result_id=?", (ws, l["result_id"]))
                if r and r not in results:
                    results.append(r)
            if l["artifact_id"] and l["artifact_id"] not in [a["artifact_id"] for a in artifacts]:
                a = await self.db.fetchone("SELECT artifact_id,name,kind,campaign_id FROM cg_artifacts WHERE workspace_id=? AND artifact_id=?", (ws, l["artifact_id"]))
                if a:
                    latest = await self.db.fetchone("SELECT sha256,size_bytes FROM cg_artifact_versions WHERE artifact_id=? ORDER BY version DESC LIMIT 1", (l["artifact_id"],))
                    ver = await self.db.fetchone("SELECT status FROM ei_verifications WHERE artifact_id=? ORDER BY created_at DESC LIMIT 1", (l["artifact_id"],))
                    artifacts.append({**a, **(latest or {}), "last_verification": ver["status"] if ver else None})
            if l["finding_id"] and l["finding_id"] not in [f["finding_id"] for f in findings]:
                f = await self.db.fetchone("SELECT finding_id,title,severity,verification_status,lifecycle_status,asset_id FROM ic_findings WHERE workspace_id=? AND finding_id=?", (ws, l["finding_id"]))
                if f:
                    findings.append(f)
        return {"results": results, "artifacts": artifacts, "findings": findings}

    @staticmethod
    def _element_state(base: str, link_states: List[str]) -> str:
        if "DISPROVEN" in link_states:
            return "DISPROVEN"
        if "VALIDATED" in link_states:
            return "VALIDATED"
        if "INFERRED" in link_states:
            return "INFERRED"
        if link_states:
            return "INCONCLUSIVE"
        return base

    async def path_evidence(self, ws: str, actor: Actor, path_id: str, analysis_id: Optional[str] = None) -> Dict[str, Any]:
        p = await self._path(ws, path_id, analysis_id)
        data, aid = p["data"], p["analysis_id"]
        all_links = await self.db.fetchall("SELECT * FROM ei_graph_links WHERE workspace_id=? AND analysis_id=? AND path_id=? ORDER BY created_at", (ws, aid, path_id))
        vis = await self.visibility(ws, actor)
        links = []
        for l in all_links:                                              # hide links whose underlying result belongs to a campaign the viewer is not in
            if vis is not None and l["result_id"]:
                r = await self.db.fetchone("SELECT campaign_id FROM vm_results WHERE result_id=?", (l["result_id"],))
                if r and r["campaign_id"] not in vis:
                    continue
            links.append(l)
        steps_out, counts, missing_all = [], {s: 0 for s in STATES}, []
        for s in data["steps"]:
            mine = [l for l in links if l["element_kind"] == "edge" and l["step_index"] == s["index"]]
            base = phase3_state(s)
            state = self._element_state(base, [l["state"] for l in mine])
            bundle = await self._element_bundle(ws, mine)
            missing = []
            if not mine:
                missing.append("no validation result is linked to this step")
            elif not bundle["artifacts"]:
                missing.append("linked results have no stored evidence artifact")
            pre = [q for q in s.get("preconditions", []) if q.get("status") in ("UNKNOWN", "CONDITIONAL")]
            missing += [f"unestablished prerequisite: {q.get('explanation') or q.get('kind')}" for q in pre][:5]
            ev = (s.get("evidence_verification") or {})
            if ev.get("state") not in ("VERIFIED",) and s.get("kind") != "goal":
                missing.append(f"source evidence is {ev.get('state') or 'absent'}: " + "; ".join(ev.get("details", [])[:2]))
            assumptions = list(s.get("assumptions") or [])
            counts[state] += 1
            steps_out.append({"index": s["index"], "label": s["label"], "kind": s["kind"], "from": s["from"], "to": s["to"], "state": state, "phase3_state": base, "evidence_verification": ev.get("state"),
                              "confidence": max((l["confidence"] for l in mine), key=lambda c: ["none", "low", "medium", "high"].index(c or "none"), default=None),
                              "links": [{k: l[k] for k in ("link_id", "state", "result_id", "artifact_id", "finding_id", "confidence", "methodology", "module_ref", "observed_at", "linked_by")} for l in mine],
                              "evidence": bundle, "missing_evidence": missing, "unverified_assumptions": assumptions})
            missing_all += [{"step": s["index"], "gap": m} for m in missing]
        goal = data.get("goal") or {}
        impact = await self.path_impact(ws, data)
        return {"analysis_id": aid, "path_id": path_id, "entry": {k: v for k, v in (data.get("entry") or {}).items() if k in ("kind", "label", "applicability")},
                "objective": goal.get("label"), "steps": steps_out, "summary": {"by_state": counts, "total_steps": len(steps_out), "steps_with_validation": sum(1 for s in steps_out if s["links"]),
                                                                              "has_disproven_step": counts["DISPROVEN"] > 0},
                "chain_proven": False,
                "note": "Each state describes ONE step. A path is a conjunction of steps; checking individual steps (even all of them) does not prove the path, because the chain was never executed end to end.",
                "missing_evidence": missing_all[:100], "business_impact": impact}

    async def element_evidence(self, ws: str, actor: Actor, element_kind: str, element_id: str, analysis_id: Optional[str] = None) -> Dict[str, Any]:
        if element_kind not in KINDS:
            raise _err(f"element_kind must be one of {list(KINDS)}", 422)
        q, params = "SELECT * FROM ei_graph_links WHERE workspace_id=? AND element_kind=? AND element_id=?", [ws, element_kind, element_id]
        if analysis_id:
            q, params = q + " AND analysis_id=?", params + [analysis_id]
        links = await self.db.fetchall(q + " ORDER BY created_at", tuple(params))
        vis = await self.visibility(ws, actor)
        if vis is not None:
            keep = []
            for l in links:
                r = await self.db.fetchone("SELECT campaign_id FROM vm_results WHERE result_id=?", (l["result_id"],)) if l["result_id"] else None
                if not r or r["campaign_id"] in vis:
                    keep.append(l)
            links = keep
        if not links:
            return {"element_kind": element_kind, "element_id": element_id, "state": "HYPOTHETICAL", "links": [], "evidence": {"results": [], "artifacts": [], "findings": []},
                    "missing_evidence": ["nothing is linked to this element yet"]}
        return {"element_kind": element_kind, "element_id": element_id, "state": self._element_state("HYPOTHETICAL", [l["state"] for l in links]), "links": links,
                "evidence": await self._element_bundle(ws, links), "missing_evidence": []}

    # ------------------------------------------------------------------ business impact (inputs and formula always shown)
    async def asset_impact(self, ws: str, asset_id: str) -> Dict[str, Any]:
        a = await self.db.fetchone("SELECT asset_id, display_name, asset_type, criticality, classification FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, asset_id))
        if not a:
            raise _err("asset not found in this workspace", 404)
        crit = (a["criticality"] or "").lower() or None
        cls = (a["classification"] or "").lower() or None
        fnd = await self.db.fetchall("SELECT finding_id, severity, verification_status FROM ic_findings WHERE workspace_id=? AND asset_id=? AND lifecycle_status NOT IN ('closed','resolved','false_positive')", (ws, asset_id))
        ids = [f["finding_id"] for f in fnd]
        try:
            vl = await self.db.fetchall("SELECT DISTINCT finding_id, state FROM ei_graph_links WHERE workspace_id=? AND asset_id=? AND finding_id IS NOT NULL", (ws, asset_id))
        except Exception:
            vl = []
        by_f = {}
        for l in vl:
            by_f.setdefault(l["finding_id"], set()).add(l["state"])
        inputs = {"criticality": crit, "classification": cls, "open_findings": len(fnd),
                  "highest_finding_severity": max((f["severity"] for f in fnd), key=lambda s: ["info", "low", "medium", "high", "critical"].index(s) if s in ("info", "low", "medium", "high", "critical") else -1, default=None),
                  "exposure": "UNKNOWN", "business_service_dependency": "UNKNOWN"}
        evidence = {"findings_with_validated_result": sum(1 for f in ids if "VALIDATED" in by_f.get(f, set())), "findings_with_inferred_result": sum(1 for f in ids if "INFERRED" in by_f.get(f, set()) and "VALIDATED" not in by_f.get(f, set())),
                    "findings_disproven": sum(1 for f in ids if "DISPROVEN" in by_f.get(f, set())), "findings_confirmed_by_scanner": sum(1 for f in fnd if f["verification_status"] == "confirmed")}
        missing = [k for k in ("criticality",) if not inputs[k]] + ["exposure", "business_service_dependency"]
        if crit not in LEVELS:
            return {"asset_id": asset_id, "asset": a["display_name"], "level": "UNKNOWN", "reason": "the asset has no recorded criticality", "inputs": inputs, "evidence_strength": evidence, "formula": IMPACT_FORMULA, "missing_inputs": missing}
        idx = LEVELS.index(crit)
        steps = [f"criticality = {crit} (index {idx})"]
        if cls in SENSITIVE_CLASSES and idx < len(LEVELS) - 1:
            idx += 1
            steps.append(f"classification '{cls}' is sensitive: raised one level to {LEVELS[idx]}")
        elif cls in SENSITIVE_CLASSES:
            steps.append(f"classification '{cls}' is sensitive: already at the cap")
        else:
            steps.append(f"classification '{cls}' does not raise the level")
        return {"asset_id": asset_id, "asset": a["display_name"], "level": LEVELS[idx], "kind": "potential business impact if compromised (not a loss estimate)", "inputs": inputs, "evidence_strength": evidence,
                "formula": IMPACT_FORMULA, "calculation": steps, "missing_inputs": [m for m in missing if m not in ("criticality",)]}

    async def path_impact(self, ws: str, path: Dict[str, Any]) -> Dict[str, Any]:
        goal = path.get("goal") or {}
        aid = goal.get("asset_id")
        if not aid:
            return {"level": "UNKNOWN", "reason": "the path objective is not tied to a business asset", "formula": IMPACT_FORMULA, "inputs": {}, "missing_inputs": ["goal asset"]}
        try:
            return await self.asset_impact(ws, aid)
        except Exception:
            return {"level": "UNKNOWN", "reason": "the goal asset is not in this workspace's inventory", "formula": IMPACT_FORMULA, "inputs": {}, "missing_inputs": ["asset record"]}
