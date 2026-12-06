"""Unified analysis graph: the Phase 1 canonical data (assets, relationships, findings, evidence) plus the Phase 2 identity model, frozen as one snapshot.

Nothing is invented here: every object is read from the existing tables. The snapshot is serialisable and content-addressed, so an analysis can be reproduced
later against exactly the same inputs, and what-if simulation works on a deep copy."""
from __future__ import annotations

import copy
import hashlib
import json
import time
import zlib
import base64
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from siorf.identity.engine import IdentityModel
from siorf.intelligence.errors import IntelligenceError

MAX_ASSETS, MAX_RELS, MAX_FINDINGS = 60000, 250000, 120000
INACTIVE_FINDING = ("closed", "false_positive", "accepted_risk", "remediated")
GRAPH_VERSION = 1


def _j(o: Any) -> str:
    return json.dumps(o, sort_keys=True, default=str)


@dataclass
class UnifiedGraph:
    assets: Dict[str, Dict[str, Any]] = field(default_factory=dict)           # asset_id -> row
    rels: List[Dict[str, Any]] = field(default_factory=list)                  # ic_relationships rows (non-rejected)
    findings: Dict[str, Dict[str, Any]] = field(default_factory=dict)         # finding_id -> row + cves/cwes/cvss/evidence
    identity: IdentityModel = field(default_factory=IdentityModel)
    intel: Dict[str, Any] = field(default_factory=lambda: {"cves": [], "sources": {}})
    captured_at: float = field(default_factory=time.time)
    truncated: List[str] = field(default_factory=list)
    key_to_asset: Dict[str, str] = field(default_factory=dict)

    # ---------------------------------------------------------------- derived indexes
    def reindex(self) -> None:
        self.key_to_asset = {a["canonical_key"]: i for i, a in self.assets.items() if a["asset_type"] in ("identity", "service_account", "group", "role")}

    def findings_of(self, asset_id: str) -> List[Dict[str, Any]]:
        return [f for f in self.findings.values() if f["asset_id"] == asset_id]

    # ---------------------------------------------------------------- snapshot
    def to_json(self) -> Dict[str, Any]:
        from siorf.identity.service import model_to_json
        return {"v": GRAPH_VERSION, "captured_at": self.captured_at, "assets": list(self.assets.values()), "rels": self.rels, "findings": list(self.findings.values()),
                "identity": model_to_json(self.identity), "intel": self.intel, "truncated": self.truncated}

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "UnifiedGraph":
        from siorf.identity.service import model_from_json
        g = cls(assets={a["asset_id"]: a for a in d["assets"]}, rels=d["rels"], findings={f["finding_id"]: f for f in d["findings"]}, identity=model_from_json(d["identity"]),
                intel=d.get("intel") or {"cves": [], "sources": {}}, captured_at=d.get("captured_at", 0.0), truncated=d.get("truncated", []))
        g.reindex()
        return g

    def digest(self) -> str:
        """Content digest of the analysis-relevant facts (not capture time, not evidence timestamps)."""
        from siorf.identity.service import model_digest
        core = {"assets": sorted((a["asset_id"], a["asset_type"], a["canonical_key"], a.get("criticality"), a["lifecycle_status"]) for a in self.assets.values()),
                "rels": sorted((r["rel_type"], r["source_id"], r["target_id"], r["status"]) for r in self.rels),
                "findings": sorted((f["finding_id"], f["asset_id"], f["severity"], f["verification_status"], f["lifecycle_status"], tuple(f["cves"]), tuple(f["cwes"])) for f in self.findings.values()),
                "identity": model_digest(self.identity), "intel": sorted(self.intel.get("cves", []))}
        return hashlib.sha256(_j(core).encode()).hexdigest()

    def pack(self) -> str:
        return base64.b64encode(zlib.compress(_j(self.to_json()).encode(), 6)).decode("ascii")

    @classmethod
    def unpack(cls, blob: str) -> "UnifiedGraph":
        return cls.from_json(json.loads(zlib.decompress(base64.b64decode(blob.encode("ascii")))))

    def clone(self) -> "UnifiedGraph":
        g = UnifiedGraph(assets=copy.deepcopy(self.assets), rels=copy.deepcopy(self.rels), findings=copy.deepcopy(self.findings), identity=self.identity.clone(),
                         intel=copy.deepcopy(self.intel), captured_at=self.captured_at, truncated=list(self.truncated))
        g.identity.policies = {k: copy.deepcopy(v) for k, v in g.identity.policies.items()}
        g.reindex()
        return g

    def stats(self) -> Dict[str, int]:
        return {"assets": len(self.assets), "relationships": len(self.rels), "findings": len(self.findings), "identity_nodes": len(self.identity.nodes), "identity_edges": len(self.identity.edges)}


async def load_graph(db: Any, ws: str, identity_service: Any) -> UnifiedGraph:
    """Read the workspace's current canonical data. Bounded: anything beyond the caps is reported in `truncated`, never silently dropped."""
    g = UnifiedGraph()
    rows = await db.fetchall("SELECT asset_id, asset_type, canonical_key, display_name, lifecycle_status, criticality, attributes FROM ic_assets WHERE workspace_id=? LIMIT ?", (ws, MAX_ASSETS + 1))
    if len(rows) > MAX_ASSETS:
        g.truncated.append("assets")
        rows = rows[:MAX_ASSETS]
    for r in rows:
        g.assets[r["asset_id"]] = {**r, "attributes": json.loads(r["attributes"] or "{}")}
    rels = await db.fetchall("SELECT rel_id, rel_type, source_kind, source_id, target_kind, target_id, status, confidence, first_observed, last_observed FROM ic_relationships WHERE workspace_id=? AND status<>'rejected' LIMIT ?", (ws, MAX_RELS + 1))
    if len(rels) > MAX_RELS:
        g.truncated.append("relationships")
        rels = rels[:MAX_RELS]
    g.rels = rels
    frows = await db.fetchall("SELECT finding_id, asset_id, category, title, severity, confidence, verification_status, lifecycle_status, source_engine, first_seen, last_seen FROM ic_findings WHERE workspace_id=? LIMIT ?", (ws, MAX_FINDINGS + 1))
    if len(frows) > MAX_FINDINGS:
        g.truncated.append("findings")
        frows = frows[:MAX_FINDINGS]
    for f in frows:
        g.findings[f["finding_id"]] = {**f, "cves": [], "cwes": [], "cvss": None, "evidence": []}
    for r in await db.fetchall("SELECT finding_id, ref_type, ref_value FROM ic_finding_refs WHERE workspace_id=?", (ws,)):
        f = g.findings.get(r["finding_id"])
        if f is not None and r["ref_type"] in ("CVE", "CWE"):
            if r["ref_type"] == "CVE":
                f["cves"].append(r["ref_value"].upper())
            else:
                digits = "".join(c for c in r["ref_value"] if c.isdigit())
                if digits:
                    f["cwes"].append(int(digits))
    for r in await db.fetchall("SELECT finding_id, MAX(score) AS s FROM ic_finding_scores WHERE workspace_id=? AND score IS NOT NULL GROUP BY finding_id", (ws,)):
        if r["finding_id"] in g.findings:
            g.findings[r["finding_id"]]["cvss"] = r["s"]
    for r in await db.fetchall("SELECT l.entity_id AS fid, e.evidence_id, e.evidence_type, e.integrity_status, e.collected_at FROM ic_evidence_links l JOIN ic_evidence e ON e.evidence_id=l.evidence_id WHERE l.workspace_id=? AND l.entity_kind='finding'", (ws,)):
        f = g.findings.get(r["fid"])
        if f is not None:
            f["evidence"].append({"evidence_id": r["evidence_id"], "type": r["evidence_type"], "integrity": r["integrity_status"], "collected_at": r["collected_at"]})
    for f in g.findings.values():
        f["cves"], f["cwes"] = sorted(set(f["cves"])), sorted(set(f["cwes"]))
    g.identity = await identity_service.load_model(ws)
    g.intel = await _load_intel(db)
    g.reindex()
    return g


async def _load_intel(db: Any) -> Dict[str, Any]:
    """Exploit intelligence available locally. Each source is reported as present/absent: an absent source is 'unknown', never 'no exploit'."""
    cves: Set[str] = set()
    sources: Dict[str, Any] = {}
    try:
        rows = await db.fetchall("SELECT cve_id FROM cve_templates WHERE LOWER(source) LIKE '%kev%'", ())
        sources["kev"] = {"available": True, "records": len(rows)}
        cves |= {r["cve_id"].upper() for r in rows}
    except Exception:
        sources["kev"] = {"available": False, "records": 0}
    try:
        rows = await db.fetchall("SELECT DISTINCT cve_id FROM exploitdb_cve_map", ())
        sources["exploitdb"] = {"available": True, "records": len(rows)}
        cves |= {r["cve_id"].upper() for r in rows}
    except Exception:
        sources["exploitdb"] = {"available": False, "records": 0}
    sources["epss"] = {"available": False, "records": 0, "note": "no EPSS data source exists in this platform"}
    return {"cves": sorted(cves), "sources": sources}


# ------------------------------------------------------------------------------------------------ what-if on the unified graph
ASSET_OPS = ("remove_relationship", "patch_finding", "remove_asset")
IDENTITY_OPS = ("remove_membership", "detach_policy", "remove_trust", "disable_principal", "remove_edge", "scope_policy")


def apply_changes(g: UnifiedGraph, changes: List[Dict[str, Any]]) -> Tuple[UnifiedGraph, List[str]]:
    """Apply proposed changes to a COPY. The live data and the stored snapshot are never touched."""
    from siorf.identity.analysis import apply_changes as id_apply
    sim = g.clone()
    applied: List[str] = []
    id_changes: List[Dict[str, Any]] = []
    for ch in changes:
        op = ch.get("op")
        if op == "remove_relationship":
            n = len(sim.rels)
            sim.rels = [r for r in sim.rels if not (r["rel_type"] == ch["rel_type"] and r["source_id"] == ch["src"] and r["target_id"] == ch["dst"])]
            applied.append(f"remove relationship {ch['rel_type']} {ch['src'][:8]}->{ch['dst'][:8]}" + ("" if len(sim.rels) < n else " (no such relationship: no effect)"))
        elif op == "patch_finding":
            f = sim.findings.get(ch["finding_id"])
            if f is None:
                applied.append(f"finding {ch['finding_id'][:8]} not found: no effect")
            else:
                f["lifecycle_status"] = "remediated"
                applied.append(f"patch finding {f['title'][:50]}")
        elif op == "remove_asset":
            if ch["asset_id"] in sim.assets:
                del sim.assets[ch["asset_id"]]
                sim.rels = [r for r in sim.rels if ch["asset_id"] not in (r["source_id"], r["target_id"])]
                sim.findings = {k: f for k, f in sim.findings.items() if f["asset_id"] != ch["asset_id"]}
                applied.append(f"remove asset {ch['asset_id'][:8]}")
            else:
                applied.append("asset not found: no effect")
        elif op in IDENTITY_OPS:
            id_changes.append(ch)
        else:
            raise IntelligenceError(f"unknown change op {op!r}; allowed: {list(ASSET_OPS + IDENTITY_OPS)}", 422)
    if id_changes:
        sim.identity, ids_applied = id_apply(g.identity, id_changes)
        sim.identity.policies = {k: copy.deepcopy(v) for k, v in sim.identity.policies.items()}
        applied += ids_applied
    sim.reindex()
    return sim, applied
