"""Threat-informed defensive assessment: a profile selects documented ATT&CK groups/campaigns (and analyst-added techniques with a reference); the assessment lists exactly the documented technique
relationships with their sources, the published mitigations and detection guidance, and what this workspace has MAPPED to each technique. Mapped is not validated: no coverage is claimed here.
It never produces an executable sequence of attack steps."""
from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.base import PXBase

NAME_RE = re.compile(r"^[\w .,()&/-]{1,120}$")
MAX_TECHNIQUES = 400


class ThreatProfileService(PXBase):
    def __init__(self, db: Any, attack: AttackIntelligenceService, **kw: Any):
        super().__init__(db, **kw)
        self.attack = attack

    def _out(self, r: Dict[str, Any]) -> Dict[str, Any]:
        out = {k: r[k] for k in ("profile_id", "name", "description", "domain", "industry", "created_by", "created_at", "updated_at", "row_version")}
        for k in ("technology_categories", "group_ids", "campaign_ids", "manual_techniques"):
            out[k] = self.jl(r[k], [])
        out["references"] = self.jl(r["reference_data"], [])
        return out

    async def _validate(self, body: Dict[str, Any]) -> Dict[str, Any]:
        name = (body.get("name") or "").strip()
        if not NAME_RE.match(name):
            raise _err("name must be 1-120 characters (letters, digits, space and .,()&/-)", 422)
        domain = body.get("domain") or "enterprise-attack"
        dataset = await self.attack.resolve_dataset(domain)
        groups, camps = list(dict.fromkeys(body.get("group_ids") or [])), list(dict.fromkeys(body.get("campaign_ids") or []))
        if len(groups) > 20 or len(camps) > 20:
            raise _err("at most 20 groups and 20 campaigns per profile", 422)
        for ext, kind in [(g, "intrusion-set") for g in groups] + [(c, "campaign") for c in camps]:
            if not await self.db.fetchone("SELECT 1 AS x FROM px_attack_objects WHERE dataset_id=? AND external_id=? AND obj_type=? AND revoked=0 AND deprecated=0", (dataset["dataset_id"], str(ext), kind)):
                raise _err(f"{ext} is not an active {kind} in {domain} {dataset['version']}", 422)
        manual = body.get("manual_techniques") or []
        if len(manual) > 100:
            raise _err("at most 100 manually added techniques", 422)
        clean_manual = []
        for m in manual:
            if not isinstance(m, dict) or not m.get("technique_id") or not str(m.get("reference") or "").startswith(("https://", "http://")):
                raise _err("each manual technique needs technique_id and an http(s) reference documenting why it is relevant", 422)
            st = await self.attack.technique_status(domain, str(m["technique_id"]))
            if st["status"] != "active":
                raise _err(f"technique {m['technique_id']} is {st['status']}", 422)
            clean_manual.append({"technique_id": str(m["technique_id"]), "reference": str(m["reference"])[:1000], "note": str(m.get("note") or "")[:1000]})
        if not (groups or camps or clean_manual):
            raise _err("select at least one group, campaign or documented technique", 422)
        refs = [str(r)[:1000] for r in (body.get("references") or [])[:50] if str(r).startswith(("https://", "http://"))]
        return {"name": name, "description": str(body.get("description") or "")[:4000], "domain": domain, "industry": str(body.get("industry") or "")[:120],
                "technology_categories": [str(c)[:80] for c in (body.get("technology_categories") or [])[:30]], "group_ids": groups, "campaign_ids": camps, "manual_techniques": clean_manual, "references": refs}

    async def create(self, ws: str, actor: Actor, body: Dict[str, Any]) -> Dict[str, Any]:
        await self.ensure_schema()
        v = await self._validate(body)
        pid, now = str(uuid.uuid4()), self._now()
        try:
            await self.db.execute("INSERT INTO px_threat_profiles (profile_id,workspace_id,name,description,domain,industry,technology_categories,group_ids,campaign_ids,manual_techniques,reference_data,created_by,created_at,updated_at) "
                                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (pid, ws, v["name"], v["description"], v["domain"], v["industry"], self.js(v["technology_categories"]), self.js(v["group_ids"]), self.js(v["campaign_ids"]),
                                                                         self.js(v["manual_techniques"]), self.js(v["references"]), actor.user_id, now, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise _err("a threat profile with this name already exists", 409)
            raise
        return await self.get(ws, pid)

    async def get(self, ws: str, profile_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_threat_profiles WHERE workspace_id=? AND profile_id=?", (ws, profile_id))
        if not r:
            raise _err("threat profile not found", 404)
        return self._out(r)

    async def list(self, ws: str, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_threat_profiles WHERE workspace_id=?", (ws,)))["n"]
        rows = await self.db.fetchall(f"SELECT * FROM px_threat_profiles WHERE workspace_id=? ORDER BY name LIMIT {limit} OFFSET {offset}", (ws,))
        return {"items": [self._out(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    async def assessment(self, ws: str, profile_id: str) -> Dict[str, Any]:
        p = await self.get(ws, profile_id)
        dataset = await self.attack.resolve_dataset(p["domain"])
        did = dataset["dataset_id"]
        techniques: Dict[str, Dict[str, Any]] = {}
        missing: List[str] = []

        def add(t: Dict[str, Any], why: Dict[str, Any]) -> None:
            e = techniques.setdefault(t["id"], {"technique_id": t["id"], "name": t["name"], "tactics": t["tactics"], "stix_id": t["stix_id"], "documented_by": []})
            e["documented_by"].append(why)

        for ext in p["group_ids"] + p["campaign_ids"]:
            try:
                ent = await self.attack.entity(ext, p["domain"])
            except Exception:
                missing.append(ext)
                continue
            for t in ent["techniques"]:
                add(t, {"source": ext, "source_name": ent["object"]["name"], "description": t["relationship_description"], "references": t["references"][:5]})
        for m in p["manual_techniques"]:
            r = await self.attack.technique_row(did, m["technique_id"])
            if not r or r["revoked"] or r["deprecated"]:
                missing.append(m["technique_id"])
                continue
            add(self.attack._obj_out(r), {"source": "analyst", "source_name": "analyst-added", "description": m["note"], "references": [{"url": m["reference"]}]})

        mapped: Dict[str, Dict[str, Dict[str, int]]] = {}
        for row in await self.db.fetchall("SELECT technique_id, subject_kind, status, COUNT(*) AS n FROM px_technique_mappings WHERE workspace_id=? AND domain=? AND status IN ('suggested','verified') GROUP BY technique_id, subject_kind, status",
                                          (ws, p["domain"])):
            mapped.setdefault(row["technique_id"], {}).setdefault(row["subject_kind"], {})[row["status"]] = row["n"]
        items = []
        for tid in sorted(techniques)[:MAX_TECHNIQUES]:
            e = techniques[tid]
            sid = e.pop("stix_id")
            m = mapped.get(tid, {})
            guidance = await self.attack.detection_guidance(did, sid)
            e["mitigations"] = [{"id": x["object"]["id"], "name": x["object"]["name"], "guidance": x["description"]} for x in await self.attack._related(did, sid, "mitigates", outgoing=False, obj_types=("course-of-action",))]
            e["detection_strategies"] = [{"id": g["id"], "name": g["name"], "analytics": len(g["analytics"]),
                                          "log_sources": sorted({ls["name"] for a in g["analytics"] for ls in a["log_sources"] if ls["name"]})[:40]} for g in guidance]
            e["workspace_mappings"] = m
            e["has_verified_rule_mapping"] = bool(m.get("detection_rule", {}).get("verified"))
            e["has_verified_control_mapping"] = bool(m.get("security_control", {}).get("verified"))
            items.append(e)
        return {"profile": p, "dataset_version": dataset["version"], "techniques": items, "technique_total": len(techniques), "truncated": len(techniques) > MAX_TECHNIQUES,
                "unresolved_references": missing,
                "summary": {"techniques": len(items), "without_verified_detection_rule_mapping": sum(1 for e in items if not e["has_verified_rule_mapping"]),
                            "without_verified_control_mapping": sum(1 for e in items if not e["has_verified_control_mapping"])},
                "limitations": "Documented intelligence only: absence of a relationship is not evidence a group does not use a technique. A mapping is not a validated detection or prevention; coverage requires "
                               "executed validations with evidence."}
