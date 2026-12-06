"""Evidence-backed exposure analysis (migration 056, `dt_exposures`). Spec section 16.

`analyze()` is a REAL analysis over the twin's in-scope graph (`siorf.digital_twin.graph_scope`,
reusing Stage 1's scope resolution -- scope is never re-derived here). It persists `dt_exposures` rows
for categories genuinely backed by data that exists in this repository today:

  - vulnerable_asset: an in-scope asset carries an active (not closed/false_positive/accepted_risk/
    remediated) `ic_findings` row at or above `DT_EXPOSURE_MIN_SEVERITY` (env var, default 'high').
    Evidence ref = that finding's own `finding_id`.
  - missing_control: an in-scope asset has zero rows in `px_control_assets` joined to an active
    `px_controls` row -- the exact join `ModelQualityService._control_coverage` already implements
    (reused, not reinvented). If the `px_controls` table itself has never been created in this
    deployment, this category is honestly skipped (reported in `control_table_available`), never
    reported as "0 findings" which would misrepresent "unknown" as "clean".
  - stale_assessment: an in-scope asset's most recent `ic_findings.last_seen` / `ic_asset_observations
    .observed_at` is older than `DT_STALE_ASSESSMENT_DAYS` (env var, default 90). An asset with zero
    findings/observations at all has no baseline to call stale -- it is skipped, not fabricated as
    stale or fresh either way.
  - excessive_privilege / unnecessary_trust: wired into a REAL, already-existing rule engine --
    `siorf.identity.analysis.privilege_findings()` over the collected identity graph
    (`siorf.identity.engine.PermissionEngine`) -- rather than inventing a new heuristic. A
    privilege-findings principal is only turned into an exposure when
    `UnifiedGraph.key_to_asset` maps it to an `ic_assets` row that is actually in this twin's scope;
    principals this twin never imported as an asset (e.g. an external AWS account root) are left out
    because there is no scope signal for them. Rule-id to category:
      privileged_identity / shadow_admin / service_identity_privilege / stale_privilege /
      toxic_combination / broad_group_binding / default_serviceaccount_privileged /
      privileged_workload_privileged_sa  -> excessive_privilege
      public_trust / cross_account_trust  -> unnecessary_trust
    Evidence ref = the privilege finding's own `finding_key` (a stable hash of rule/principal/resource
    already computed by `privilege_findings`), carried in `business_context` with its rule_id/title/
    explanation so an analyst can see exactly what was found.

SKIPPED categories, and why (per docs/phase7/PHASE_7_READINESS.md's own audit -- not fabricated):
  - public_service: no internet-facing / public-exposure classification signal exists anywhere in this
    repo; `network_discovery_service` does host/port/service discovery, not that classification.
  - weak_segmentation: no network segment/VLAN/firewall-rule topology model exists in this repo.
  - missing_telemetry: `px_telemetry_sources` models configured telemetry sources, not per-asset
    telemetry coverage; no asset-to-telemetry-coverage join exists to build this on.
  - unverified_control: `px_control_health` is control-level, not per-asset, and Phase 6's own
    completion report documents commercial SIEM/EDR validation as unverified in this environment --
    building a per-asset "unverified" signal on top of that would be fabricated, not real.
  - critical_dependency: this needs the risk-propagation service another Stage 7 agent is building in
    parallel on this same platform; not duplicated here.
  - configuration_drift: no configuration-baseline / drift-detection model exists anywhere in this repo.
"""
from __future__ import annotations

import os
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.digital_twin import business_schema as bsch
from siorf.digital_twin.base import DigitalTwinBase
from siorf.digital_twin.graph_scope import scoped_assets
from siorf.identity.analysis import GraphView, privilege_findings
from siorf.intelligence.normalize import SEVERITIES
from siorf.reasoning.graph import load_graph

MIN_SEVERITY = os.getenv("DT_EXPOSURE_MIN_SEVERITY", "high")
STALE_DAYS = float(os.getenv("DT_STALE_ASSESSMENT_DAYS", "90"))
INACTIVE_FINDING = ("closed", "false_positive", "accepted_risk", "remediated")

CATEGORIES = ("public_service", "vulnerable_asset", "excessive_privilege", "unnecessary_trust", "weak_segmentation",
              "missing_control", "missing_telemetry", "unverified_control", "critical_dependency",
              "configuration_drift", "stale_assessment")
STATUSES = ("open", "acknowledged", "resolved")
SEVERITY_LEVELS = ("low", "medium", "high", "critical")
CONFIDENCE_LEVELS = ("low", "medium", "high")

_PRIV_RULE_TO_CATEGORY = {
    "privileged_identity": "excessive_privilege", "shadow_admin": "excessive_privilege",
    "service_identity_privilege": "excessive_privilege", "stale_privilege": "excessive_privilege",
    "toxic_combination": "excessive_privilege", "broad_group_binding": "excessive_privilege",
    "default_serviceaccount_privileged": "excessive_privilege", "privileged_workload_privileged_sa": "excessive_privilege",
    "public_trust": "unnecessary_trust", "cross_account_trust": "unnecessary_trust",
}

SKIPPED_CATEGORY_NOTES = {
    "public_service": "no internet-facing/public-exposure classification signal exists in this repo "
                       "(network_discovery_service does host/port/service discovery, not that classification)",
    "weak_segmentation": "no network segment/VLAN/firewall-rule topology model exists in this repo",
    "missing_telemetry": "px_telemetry_sources models configured sources, not per-asset telemetry coverage; no join exists for this",
    "unverified_control": "px_control_health is control-level, not per-asset, and commercial SIEM/EDR validation is "
                           "documented as unverified in this environment (Phase 6 completion report)",
    "critical_dependency": "requires the risk-propagation service another Stage 7 agent is building in parallel on this platform",
    "configuration_drift": "no configuration-baseline/drift-detection model exists anywhere in this repo",
}


def _chunks(items: List[str], size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


class ExposureAnalysisService(DigitalTwinBase):
    def __init__(self, db: Any, registry: Any, reasoning: Any, quality: Any, clock: Any = None):
        kw = {"clock": clock} if clock else {}
        super().__init__(db, **kw)
        self.registry = registry
        self.reasoning = reasoning     # ReasoningService: owns load_model()/graph loading, reused for load_graph()
        self.quality = quality         # ModelQualityService: reused for the control-coverage join

    async def ensure_schema(self) -> None:
        if self._ready:
            return
        for stmt in bsch.TABLES:
            await self.db.execute(stmt)
        self._ready = True

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: v for k, v in r.items() if k != "workspace_id"}
        out["evidence_refs"] = self.jl(r["evidence_refs"], [])
        out["business_context"] = self.jl(r["business_context"], None) if r["business_context"] is not None else None
        return out

    async def _insert(self, ws: str, twin_id: str, category: str, affected_entity_kind: str, affected_entity_id: str,
                       severity: str, confidence: str, evidence_refs: List[str], recommended_mitigation: Optional[str],
                       business_context: Optional[Dict[str, Any]]) -> str:
        if category not in CATEGORIES:
            raise _err(f"category must be one of {list(CATEGORIES)}", 422)
        if severity not in SEVERITY_LEVELS:
            raise _err(f"severity must be one of {list(SEVERITY_LEVELS)}", 422)
        if confidence not in CONFIDENCE_LEVELS:
            raise _err(f"confidence must be one of {list(CONFIDENCE_LEVELS)}", 422)
        refs = [str(e).strip() for e in (evidence_refs or []) if str(e).strip()]
        if not refs:
            raise _err("an exposure must carry at least one real evidence reference", 422)
        eid, now = str(uuid.uuid4()), self._now()
        await self.db.execute(
            "INSERT INTO dt_exposures (exposure_id,workspace_id,twin_id,category,affected_entity_kind,affected_entity_id,severity,confidence,"
            "evidence_refs,business_context,recommended_mitigation,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, ws, twin_id, category, affected_entity_kind, affected_entity_id, severity, confidence,
             self.js(refs), self.js(business_context) if business_context is not None else None,
             (recommended_mitigation or "").strip()[:2000] or None, "open", now, now))
        return eid

    async def create_exposure(self, ws: str, actor: Actor, twin_id: str, category: str, affected_entity_kind: str,
                               affected_entity_id: str, severity: str, confidence: str, evidence_refs: List[str],
                               recommended_mitigation: Optional[str] = None, business_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Direct creation path (used by `analyze()` internally, and available to callers who already
        have real, evidence-backed findings from somewhere else)."""
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        eid = await self._insert(ws, twin_id, category, affected_entity_kind, affected_entity_id, severity, confidence,
                                  evidence_refs, recommended_mitigation, business_context)
        return await self.get_exposure(ws, eid)

    async def get_exposure(self, ws: str, exposure_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM dt_exposures WHERE workspace_id=? AND exposure_id=?", (ws, exposure_id))
        if not r:
            raise _err("exposure not found", 404)
        return self._out(r)

    async def list_exposures(self, ws: str, twin_id: str, category: Optional[str] = None, status: Optional[str] = None,
                              limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        await self.registry.get_twin(ws, twin_id)
        where, p = "workspace_id=? AND twin_id=?", [ws, twin_id]
        if category:
            if category not in CATEGORIES:
                raise _err(f"category must be one of {list(CATEGORIES)}", 422)
            where += " AND category=?"
            p.append(category)
        if status:
            if status not in STATUSES:
                raise _err(f"status must be one of {list(STATUSES)}", 422)
            where += " AND status=?"
            p.append(status)
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone(f"SELECT COUNT(*) AS n FROM dt_exposures WHERE {where}", tuple(p)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM dt_exposures WHERE {where} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", tuple(p))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    # ---------------------------------------------------------------- real analysis
    async def analyze(self, ws: str, actor: Actor, twin_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        twin = await self.registry.get_twin(ws, twin_id)
        g = await load_graph(self.db, ws, self.reasoning)
        in_scope = scoped_assets(g, twin["asset_scope"])
        ids = list(in_scope)
        created = {"vulnerable_asset": 0, "missing_control": 0, "stale_assessment": 0, "excessive_privilege": 0, "unnecessary_trust": 0}

        # ---- vulnerable_asset ----------------------------------------------------------------------
        sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
        threshold = sev_rank.get(MIN_SEVERITY, sev_rank["high"])
        for f in g.findings.values():
            if f["asset_id"] not in in_scope:
                continue
            if f.get("lifecycle_status") in INACTIVE_FINDING:
                continue
            if sev_rank.get(f["severity"], 99) > threshold:
                continue
            await self._insert(ws, twin_id, "vulnerable_asset", "asset", f["asset_id"], f["severity"],
                                "high" if f.get("verification_status") == "verified" else "medium",
                                [f"ic_findings:{f['finding_id']}"],
                                f"Remediate or formally verify '{f['title']}' (severity={f['severity']}) on this asset.",
                                {"finding_id": f["finding_id"], "title": f["title"], "lifecycle_status": f["lifecycle_status"]})
            created["vulnerable_asset"] += 1

        # ---- missing_control -------------------------------------------------------------------------
        control_table_available = True
        covered = set()
        try:
            for chunk in _chunks(ids, 500):
                marks = ",".join("?" for _ in chunk)
                rows = await self.db.fetchall(
                    f"SELECT DISTINCT a.asset_id FROM px_control_assets a JOIN px_controls c ON c.control_id=a.control_id "
                    f"WHERE a.workspace_id=? AND c.active=1 AND a.asset_id IN ({marks})", (ws, *chunk))
                covered |= {r["asset_id"] for r in rows}
        except Exception:
            control_table_available = False
        if control_table_available:
            for aid in ids:
                if aid in covered:
                    continue
                a = in_scope[aid]
                await self._insert(ws, twin_id, "missing_control", "asset", aid, "medium", "high",
                                    [f"ic_assets:{aid}#px_control_assets=0"],
                                    "Attach at least one active security control (EDR/firewall/etc.) to this asset.",
                                    {"display_name": a.get("display_name"), "criticality": a.get("criticality")})
                created["missing_control"] += 1

        # ---- stale_assessment -------------------------------------------------------------------------
        now = self._now()
        for aid in ids:
            latest = None
            for f in g.findings_of(aid):
                latest = max(latest or 0, f.get("last_seen") or 0)
            obs = await self.db.fetchone("SELECT MAX(observed_at) AS m FROM ic_asset_observations WHERE workspace_id=? AND asset_id=?", (ws, aid))
            if obs and obs["m"]:
                latest = max(latest or 0, obs["m"])
            if latest is None:
                continue   # no observation/finding at all: no baseline to call this stale or fresh
            age_days = (now - latest) / 86400.0
            if age_days <= STALE_DAYS:
                continue
            a = in_scope[aid]
            await self._insert(ws, twin_id, "stale_assessment", "asset", aid, "medium", "high",
                                [f"ic_assets:{aid}#last_observed_at={latest}"],
                                f"Re-assess this asset; the most recent observation/finding is {age_days:.0f} day(s) old (threshold {STALE_DAYS:.0f}).",
                                {"display_name": a.get("display_name"), "age_days": round(age_days, 1)})
            created["stale_assessment"] += 1

        # ---- excessive_privilege / unnecessary_trust (siorf.identity.analysis.privilege_findings) ------
        view = GraphView(g.identity)
        for pf in privilege_findings(view):
            category = _PRIV_RULE_TO_CATEGORY.get(pf["rule_id"])
            if not category:
                continue
            asset_id = g.key_to_asset.get(pf["principal"])
            if asset_id is None or asset_id not in in_scope:
                continue   # no in-scope ic_assets row backs this identity principal -- no scope signal for it
            sev = pf["severity"] if pf["severity"] in SEVERITY_LEVELS else "medium"
            await self._insert(ws, twin_id, category, "identity", asset_id, sev, "high",
                                [f"identity_privilege_finding:{pf['finding_key']}"], pf["remediation"],
                                {"rule_id": pf["rule_id"], "title": pf["title"], "explanation": pf["explanation"], "principal": pf["principal"]})
            created[category] += 1

        return {"twin_id": twin_id, "scope_asset_count": len(ids), "created": created,
                "control_table_available": control_table_available,
                "skipped_categories": SKIPPED_CATEGORY_NOTES}
