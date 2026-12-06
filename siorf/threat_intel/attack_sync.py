"""Sync the real MITRE ATT&CK Enterprise technique set from the official
STIX data feed, so threat modeling can select from the full ~600-technique
corpus instead of only the small curated fallback in mitre_catalog.py.

Mirrors the fetch/cache/graceful-degrade pattern already used by
siorf.intel.feed_manager for CVE feeds: disabled unless explicitly synced,
safe to run offline (mitre_catalog.py falls back to its curated static set
when no cache exists or a sync fails), and never blocks threat-model
generation on network availability.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiohttp

from siorf.utils.logger import Logger

ENTERPRISE_ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
DEFAULT_CACHE_PATH = "storage/intel_feeds/mitre_attack/enterprise_attack_catalog.json"

# STIX x_mitre_platforms -> our capability-tag vocabulary. Platforms with no
# entry here fall back to a slugified copy of the platform name itself, so
# nothing is silently dropped.
PLATFORM_TAG_MAP: Dict[str, List[str]] = {
    "saas": ["saas"],
    "office 365": ["saas", "oauth2", "oidc"],
    "google workspace": ["saas", "oauth2"],
    "iaas": ["cloud"],
    "azure ad": ["identity", "saml_sso", "oidc"],
    "identity provider": ["identity"],
    "containers": ["containers", "kubernetes"],
    "network": ["network"],
    "windows": ["windows"],
    "linux": ["linux"],
    "macos": ["macos"],
}

# STIX kill-chain-phase shortname -> our STRIDE vocabulary. This mapping is
# our own heuristic layer on top of authentic ATT&CK tactic data (the
# technique IDs/names/tactics themselves come straight from the official
# feed - only this STRIDE grouping is a judgment call, same as the curated
# fallback list already made one-by-one). Tactics with no entry (e.g.
# reconnaissance/resource-development - largely pre-compromise, OSINT-style
# activity that doesn't map cleanly onto an application-level STRIDE
# category) are intentionally excluded from the synced catalog.
TACTIC_STRIDE_MAP: Dict[str, List[str]] = {
    "initial-access": ["Spoofing", "Tampering"],
    "execution": ["Tampering", "Elevation of Privilege"],
    "persistence": ["Elevation of Privilege", "Tampering"],
    "privilege-escalation": ["Elevation of Privilege"],
    "defense-evasion": ["Tampering", "Repudiation"],
    "credential-access": ["Spoofing", "Information Disclosure"],
    "discovery": ["Information Disclosure"],
    "lateral-movement": ["Elevation of Privilege", "Tampering"],
    "collection": ["Information Disclosure"],
    "command-and-control": ["Tampering"],
    "exfiltration": ["Information Disclosure"],
    "impact": ["Tampering", "Denial of Service"],
}


def _platform_tags(platforms: List[str]) -> List[str]:
    tags: List[str] = []
    for platform in platforms or []:
        key = str(platform).strip().lower()
        mapped = PLATFORM_TAG_MAP.get(key)
        tags.extend(mapped if mapped else [key.replace(" ", "_")])
    return sorted(set(tags)) or ["general"]


def _external_id(obj: Dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def parse_enterprise_attack_bundle(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pure parser: a STIX 2.1 bundle dict -> our catalog record list.

    No I/O here, so this is directly unit-testable against a small fixture
    bundle without hitting the network. A technique that legitimately spans
    multiple ATT&CK tactics (e.g. Valid Accounts under both Initial Access
    and Persistence) yields one record per tactic, matching how ATT&CK's
    own site lists it - not a duplication bug.
    """
    objects = bundle.get("objects") or []
    tactics: Dict[str, Dict[str, str]] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic":
            continue
        shortname = obj.get("x_mitre_shortname")
        external_id = _external_id(obj)
        if shortname and external_id:
            tactics[shortname] = {"tactic_id": external_id, "tactic_name": obj.get("name") or shortname}

    records: List[Dict[str, Any]] = []
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        technique_id = _external_id(obj)
        if not technique_id:
            continue
        name = obj.get("name") or technique_id
        description = (obj.get("description") or "").strip().split("\n")[0][:400]
        platform_tags = _platform_tags(obj.get("x_mitre_platforms") or [])
        for phase in obj.get("kill_chain_phases") or []:
            if phase.get("kill_chain_name") != "mitre-attack":
                continue
            shortname = phase.get("phase_name")
            tactic = tactics.get(shortname)
            stride = TACTIC_STRIDE_MAP.get(shortname)
            if not tactic or not stride:
                continue
            records.append(
                {
                    "technique_id": technique_id,
                    "name": name,
                    "description": description,
                    "tactic_id": tactic["tactic_id"],
                    "tactic_name": tactic["tactic_name"],
                    "capability_tags": platform_tags,
                    "stride_categories": stride,
                    "contexts": [],
                }
            )
    return records


class AttackSyncManager:
    """Fetches, parses, and caches the official ATT&CK Enterprise technique set."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.cache_path = Path(self.config.get("cache_path") or os.getenv("SIORF_MITRE_ATTACK_CACHE_PATH", DEFAULT_CACHE_PATH))
        self.source_url = self.config.get("source_url") or os.getenv("SIORF_MITRE_ATTACK_SOURCE_URL", ENTERPRISE_ATTACK_URL)
        self.timeout_seconds = float(self.config.get("timeout_seconds", os.getenv("SIORF_MITRE_ATTACK_TIMEOUT_SECONDS", "180")))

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
            self.logger.warning(f"MITRE ATT&CK sync failed, keeping existing cache/curated fallback: {exc}")
            return {"status": "failed", "error": str(exc), "duration_seconds": time.time() - started}

        records = parse_enterprise_attack_bundle(bundle)
        if not records:
            return {"status": "failed", "error": "parsed zero techniques from feed", "duration_seconds": time.time() - started}

        payload = {
            "synced_at": time.time(),
            "source_url": self.source_url,
            "technique_count": len(records),
            "techniques": records,
        }
        self.cache_path.write_text(json.dumps(payload), encoding="utf-8")
        return {
            "status": "ok",
            "technique_count": len(records),
            "cache_path": str(self.cache_path),
            "duration_seconds": time.time() - started,
        }
