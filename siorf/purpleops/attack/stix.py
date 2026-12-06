"""Parser and validator for official ATT&CK STIX 2.1 bundles. Nothing is invented: every stored name, description, relationship and reference comes from the bundle; problems found in the bundle are
reported in the dataset statistics, structural problems reject the import."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

DOMAINS = ("enterprise-attack", "mobile-attack", "ics-attack")
SOURCE_NAMES = ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack")
KEPT_TYPES = ("x-mitre-matrix", "x-mitre-tactic", "attack-pattern", "intrusion-set", "malware", "tool", "campaign", "course-of-action", "x-mitre-data-source", "x-mitre-data-component",
              "x-mitre-detection-strategy", "x-mitre-analytic", "x-mitre-asset")
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
STIX_ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-fA-F-]{36}$")
MAX_OBJECTS = 200_000
MAX_TEXT = 20_000


class AttackFormatError(ValueError):
    pass


@dataclass
class ParsedDataset:
    domain: str
    version: str
    objects: List[Dict[str, Any]] = field(default_factory=list)
    relationships: List[Dict[str, Any]] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)


def _text(v: Any, limit: int = MAX_TEXT) -> Optional[str]:
    return v[:limit] if isinstance(v, str) else None


def _external(o: Dict[str, Any]) -> tuple:
    for r in o.get("external_references") or []:
        if isinstance(r, dict) and r.get("source_name") in SOURCE_NAMES and r.get("external_id"):
            return str(r["external_id"]), r.get("url")
    return None, None


def _references(o: Dict[str, Any], limit: int = 40) -> List[Dict[str, str]]:
    out = []
    for r in o.get("external_references") or []:
        if not isinstance(r, dict) or r.get("source_name") in SOURCE_NAMES:
            continue
        url = r.get("url")
        out.append({k: v for k, v in (("source_name", _text(r.get("source_name"), 300)), ("url", url if isinstance(url, str) and url.startswith(("https://", "http://")) else None),
                                      ("description", _text(r.get("description"), 600))) if v})
        if len(out) >= limit:
            break
    return out


def parse_bundle(raw: bytes, domain: str, expected_version: Optional[str] = None) -> ParsedDataset:
    if domain not in DOMAINS:
        raise AttackFormatError(f"unknown ATT&CK domain '{domain}'")
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AttackFormatError(f"not valid JSON: {type(exc).__name__}")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise AttackFormatError("not a STIX bundle")
    objs = bundle["objects"]
    if not objs or len(objs) > MAX_OBJECTS:
        raise AttackFormatError("bundle is empty or implausibly large")
    ids: Dict[str, str] = {}
    version = None
    for o in objs:
        if not isinstance(o, dict) or not isinstance(o.get("id"), str) or not isinstance(o.get("type"), str) or not STIX_ID_RE.match(o["id"]):
            raise AttackFormatError("an object lacks a well-formed id or type")
        if o["id"] in ids:
            raise AttackFormatError(f"duplicate object id {o['id']}")
        ids[o["id"]] = o["type"]
        if o["type"] == "x-mitre-collection":
            version = str(o.get("x_mitre_version") or "") or None
    if not version:
        raise AttackFormatError("the bundle declares no ATT&CK collection version")
    if expected_version and version != expected_version:
        raise AttackFormatError(f"bundle declares version {version}, expected {expected_version}")

    parents: Dict[str, str] = {}
    external: Dict[str, str] = {}
    for o in objs:
        if o["type"] == "relationship" and o.get("relationship_type") == "subtechnique-of" and not o.get("revoked"):
            parents[o.get("source_ref")] = o.get("target_ref")
        elif o["type"] == "attack-pattern":
            ext, _ = _external(o)
            if ext:
                external[o["id"]] = ext

    out = ParsedDataset(domain, version)
    problems: Dict[str, List[str]] = {"technique_without_id": [], "technique_without_tactic": [], "dangling_relationship": [], "parent_mismatch": []}
    counts: Dict[str, int] = {}
    tactic_names: set = set()
    for o in objs:
        t = o["type"]
        if t == "relationship":
            src, tgt, kind = o.get("source_ref"), o.get("target_ref"), o.get("relationship_type")
            if not (isinstance(src, str) and isinstance(tgt, str) and isinstance(kind, str)):
                raise AttackFormatError("a relationship lacks source, target or type")
            if src not in ids or tgt not in ids:
                problems["dangling_relationship"].append(o["id"])
                continue
            out.relationships.append({"stix_id": o["id"], "relationship_type": kind[:60], "source_ref": src, "target_ref": tgt, "description": _text(o.get("description"), 8000),
                                      "references": _references(o, 15), "revoked": bool(o.get("revoked") or o.get("x_mitre_deprecated"))})
            continue
        if t not in KEPT_TYPES:
            continue
        ext, url = _external(o)
        revoked, deprecated = bool(o.get("revoked")), bool(o.get("x_mitre_deprecated"))
        row: Dict[str, Any] = {"stix_id": o["id"], "obj_type": t, "external_id": ext, "name": _text(o.get("name"), 500), "description": _text(o.get("description")), "url": url, "revoked": revoked,
                               "deprecated": deprecated, "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")), "parent_external_id": None, "tactics": [],
                               "platforms": [str(p)[:60] for p in (o.get("x_mitre_platforms") or [])][:50], "created": o.get("created"), "modified": o.get("modified")}
        data: Dict[str, Any] = {"references": _references(o)}
        if t == "x-mitre-tactic":
            data["shortname"] = o.get("x_mitre_shortname")
            tactic_names.add(o.get("x_mitre_shortname"))
        elif t == "x-mitre-matrix":
            data["tactic_refs"] = o.get("tactic_refs") or []
        elif t == "attack-pattern":
            row["tactics"] = [str(p.get("phase_name")) for p in (o.get("kill_chain_phases") or []) if isinstance(p, dict) and p.get("kill_chain_name") in SOURCE_NAMES]
            if ext and not TECHNIQUE_RE.match(ext):
                raise AttackFormatError(f"technique {o['id']} has a malformed id {ext!r}")
            if not (revoked or deprecated):
                if not ext:
                    problems["technique_without_id"].append(o["id"])
                if not row["tactics"]:
                    problems["technique_without_tactic"].append(ext or o["id"])
            if row["is_subtechnique"]:
                parent = external.get(parents.get(o["id"], ""))
                row["parent_external_id"] = parent or (ext.split(".")[0] if ext and "." in ext else None)
                if parent and ext and not ext.startswith(parent + "."):
                    problems["parent_mismatch"].append(f"{ext}->{parent}")
            for k in ("x_mitre_detection", "x_mitre_data_sources", "x_mitre_permissions_required"):
                if o.get(k):
                    data[k[8:]] = o[k] if not isinstance(o[k], str) else o[k][:8000]
        elif t in ("intrusion-set", "malware", "tool", "campaign"):
            data["aliases"] = [str(a)[:200] for a in (o.get("aliases") or o.get("x_mitre_aliases") or [])][:60]
            for k in ("first_seen", "last_seen"):
                if o.get(k):
                    data[k] = o[k]
        elif t == "x-mitre-detection-strategy":
            data["analytic_refs"] = o.get("x_mitre_analytic_refs") or []
        elif t == "x-mitre-analytic":
            data["log_sources"] = [{"name": _text(x.get("name"), 200), "channel": _text(x.get("channel"), 500), "data_component_ref": x.get("x_mitre_data_component_ref")}
                                   for x in (o.get("x_mitre_log_source_references") or []) if isinstance(x, dict)][:60]
            data["mutable_elements"] = [{"field": _text(x.get("field"), 200), "description": _text(x.get("description"), 600)} for x in (o.get("x_mitre_mutable_elements") or []) if isinstance(x, dict)][:60]
        elif t == "x-mitre-data-component":
            data["data_source_ref"] = o.get("x_mitre_data_source_ref")
            data["log_sources"] = [{"name": _text(x.get("name"), 200), "channel": _text(x.get("channel"), 500)} for x in (o.get("x_mitre_log_sources") or []) if isinstance(x, dict)][:200]
        row["data"] = data
        counts[t] = counts.get(t, 0) + 1
        out.objects.append(row)
    if not counts.get("x-mitre-tactic") or not counts.get("attack-pattern"):
        raise AttackFormatError("the bundle has no tactics or no techniques")
    unknown = sorted({tac for r in out.objects for tac in r["tactics"] if tac not in tactic_names})
    if unknown:
        raise AttackFormatError(f"techniques reference tactics the bundle does not define: {unknown[:5]}")
    ap = [r for r in out.objects if r["obj_type"] == "attack-pattern"]
    live = [r for r in ap if not (r["revoked"] or r["deprecated"])]
    out.stats = {"objects_by_type": counts, "relationships": len(out.relationships),
                 "techniques": sum(1 for r in live if not r["is_subtechnique"]), "subtechniques": sum(1 for r in live if r["is_subtechnique"]),
                 "revoked_techniques": sum(1 for r in ap if r["revoked"]), "deprecated_techniques": sum(1 for r in ap if r["deprecated"] and not r["revoked"]),
                 "problems": {k: {"count": len(v), "examples": v[:10]} for k, v in problems.items() if v}}
    return out
