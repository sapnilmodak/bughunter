"""Sync the real MITRE ATT&CK Enterprise *groups* (intrusion-sets) and their
technique relationships from the official STIX feed, so red-team emulation can
build a runnable scenario from any documented threat actor.

Companion to siorf.threat_intel.attack_sync (which syncs technique definitions).
This module adds the group -> technique "uses" relationships that attack_sync
deliberately leaves out, and tags each technique with the purple-team
execution_kind it maps to on this platform.

Same fetch/cache/graceful-degrade contract as attack_sync: disabled unless
explicitly synced, safe offline (callers get an empty catalog and fall back to
the hand-written scenario templates), never fabricates a group, alias or
technique ID - every value comes straight from the feed.
"""
from __future__ import annotations

import json
import os
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiohttp

from siorf.utils.logger import Logger

ENTERPRISE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
DEFAULT_CACHE_PATH = "storage/intel_feeds/mitre_attack/attack_groups_catalog.json"

# ATT&CK technique_id (or its base) -> this platform's purple-team
# execution_kind. Only web/network/binary exploit-shaped techniques have an
# automated executor in siorf/purple_team/phase_executors.py; everything else
# is operator-driven ("manual"). A sub-technique inherits its base's mapping
# unless listed explicitly. No fabrication: unmapped == manual.
AUTO_TECHNIQUE_KIND: Dict[str, str] = {
    "T1595": "recon",            # Active Scanning
    "T1590": "recon",            # Gather Victim Network Information
    "T1046": "recon",            # Network Service Discovery
    "T1018": "recon",            # Remote System Discovery
    "T1190": "exposed_service",  # Exploit Public-Facing Application
    "T1133": "exposed_service",  # External Remote Services
    "T1210": "exploit_poc",      # Exploitation of Remote Services
    "T1212": "exploit_poc",      # Exploitation for Credential Access
    "T1211": "exploit_poc",      # Exploitation for Defense Evasion
    "T1068": "exploit_poc",      # Exploitation for Privilege Escalation
    "T1203": "binary_exploit_dev",  # Exploitation for Client Execution
    "T1055": "binary_exploit_dev",  # Process Injection (shellcode injection)
    "T1620": "binary_exploit_dev",  # Reflective Code Loading
}


def classify_execution_kind(technique_id: str) -> str:
    """Map a technique ID (full or sub-technique) to a purple-team execution_kind."""
    if technique_id in AUTO_TECHNIQUE_KIND:
        return AUTO_TECHNIQUE_KIND[technique_id]
    base = technique_id.split(".")[0]
    return AUTO_TECHNIQUE_KIND.get(base, "manual")


def _external_id(obj: Dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def parse_group_bundle(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pure parser: a STIX 2.1 bundle dict -> our per-group catalog records.

    No I/O, so this is unit-testable against a small fixture bundle. Only
    non-revoked, non-deprecated intrusion-sets and attack-patterns are kept;
    a group with zero mapped techniques is dropped.
    """
    objs = bundle.get("objects") or []

    groups: Dict[str, Dict[str, Any]] = {}
    tech_by_stix: Dict[str, Dict[str, Any]] = {}
    coa_by_stix: Dict[str, Dict[str, str]] = {}
    software_by_stix: Dict[str, Dict[str, str]] = {}
    strategy_by_stix: Dict[str, str] = {}
    for o in objs:
        t = o.get("type")
        if t == "intrusion-set" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            name = o.get("name")
            groups[o["id"]] = {
                "group_id": _external_id(o),
                "name": name,
                "aliases": [a for a in (o.get("aliases") or []) if a != name],
            }
        elif t == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            tid = _external_id(o)
            if not tid:
                continue
            tactics = [
                p.get("phase_name")
                for p in (o.get("kill_chain_phases") or [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            tech_by_stix[o["id"]] = {
                "technique_id": tid,
                "name": o.get("name") or tid,
                "tactics": [tc for tc in tactics if tc],
            }
        elif t == "course-of-action" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            mid = _external_id(o)
            if mid:
                coa_by_stix[o["id"]] = {"mitigation_id": mid, "name": o.get("name") or mid}
        elif t in ("tool", "malware") and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            sid = _external_id(o)
            if sid:
                software_by_stix[o["id"]] = {"software_id": sid, "name": o.get("name") or sid, "type": t}
        elif t == "x-mitre-detection-strategy" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            strategy_by_stix[o["id"]] = o.get("name") or ""

    uses: Dict[str, set] = defaultdict(set)
    # attack-pattern stix id -> list of mitigation dicts (course-of-action --mitigates--> technique)
    mitigations: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    # intrusion-set stix id -> set of software stix ids it uses
    group_software: Dict[str, set] = defaultdict(set)
    # attack-pattern stix id -> set of detection-strategy names that detect it
    detections: Dict[str, set] = defaultdict(set)
    for o in objs:
        if o.get("type") != "relationship":
            continue
        rtype = o.get("relationship_type")
        src, tgt = o.get("source_ref", ""), o.get("target_ref", "")
        if rtype == "uses" and src.startswith("intrusion-set--"):
            if tgt.startswith("attack-pattern--"):
                uses[src].add(tgt)
            elif tgt in software_by_stix:
                group_software[src].add(tgt)
        elif rtype == "mitigates" and src in coa_by_stix and tgt.startswith("attack-pattern--"):
            mitigations[tgt].append(coa_by_stix[src])
        elif rtype == "detects" and src in strategy_by_stix and tgt.startswith("attack-pattern--"):
            if strategy_by_stix[src]:
                detections[tgt].add(strategy_by_stix[src])

    catalog: List[Dict[str, Any]] = []
    for sid, g in groups.items():
        if not g["group_id"]:
            continue
        techs: List[Dict[str, Any]] = []
        for ap in uses.get(sid, ()):
            meta = tech_by_stix.get(ap)
            if not meta:
                continue
            # Deduplicate mitigations by mitigation_id, keep stable order.
            seen_mit: set = set()
            mits: List[Dict[str, str]] = []
            for m in mitigations.get(ap, []):
                if m["mitigation_id"] not in seen_mit:
                    seen_mit.add(m["mitigation_id"])
                    mits.append(m)
            techs.append({
                "technique_id": meta["technique_id"],
                "name": meta["name"],
                "tactics": meta["tactics"],
                "execution_kind": classify_execution_kind(meta["technique_id"]),
                "mitigations": mits,
                "detection_strategies": sorted(detections.get(ap, ())),
            })
        if not techs:
            continue
        techs.sort(key=lambda x: x["technique_id"])
        auto = sum(1 for x in techs if x["execution_kind"] != "manual")
        tactics_cov = sorted({tc for x in techs for tc in x["tactics"]})
        software = sorted(
            (software_by_stix[s] for s in group_software.get(sid, ())),
            key=lambda sw: sw["software_id"],
        )
        catalog.append({
            "group_id": g["group_id"],
            "name": g["name"],
            "aliases": g["aliases"],
            "technique_count": len(techs),
            "auto_executable": auto,
            "manual_only": len(techs) - auto,
            "tactics_covered": tactics_cov,
            "software": software,
            "techniques": techs,
        })

    catalog.sort(key=lambda c: (-c["technique_count"], c["name"]))
    return catalog


class GroupSyncManager:
    """Fetches, parses, and caches the official ATT&CK group -> technique set."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.cache_path = Path(
            self.config.get("cache_path")
            or os.getenv("SIORF_MITRE_GROUPS_CACHE_PATH", DEFAULT_CACHE_PATH)
        )
        self.source_url = self.config.get("source_url") or os.getenv(
            "SIORF_MITRE_ATTACK_SOURCE_URL", ENTERPRISE_ATTACK_URL
        )
        self.timeout_seconds = float(
            self.config.get("timeout_seconds", os.getenv("SIORF_MITRE_ATTACK_TIMEOUT_SECONDS", "180"))
        )

    async def sync(self) -> Dict[str, Any]:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        started = time.time()
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(self.source_url) as response:
                    response.raise_for_status()
                    bundle = await response.json(content_type=None)
        except Exception as exc:
            self.logger.warning(f"MITRE ATT&CK group sync failed, keeping existing cache: {exc}")
            return {"status": "failed", "error": str(exc), "duration_seconds": time.time() - started}

        catalog = parse_group_bundle(bundle)
        if not catalog:
            return {"status": "failed", "error": "parsed zero groups from feed", "duration_seconds": time.time() - started}

        payload = {
            "synced_at": time.time(),
            "source_url": self.source_url,
            "group_count": len(catalog),
            "groups": catalog,
        }
        self.cache_path.write_text(json.dumps(payload), encoding="utf-8")
        return {
            "status": "ok",
            "group_count": len(catalog),
            "cache_path": str(self.cache_path),
            "duration_seconds": time.time() - started,
        }
