"""Small, auditable ATT&CK subset for SaaS/cloud threat modeling, with an
optional upgrade path to the full official technique corpus.

Two coexisting layers:
  1. `TECHNIQUES` below - a hand-curated fallback (real Enterprise ATT&CK
     IDs/names, ~20 entries), always available offline with zero setup.
  2. A synced cache written by `siorf.threat_intel.attack_sync` from the
     official MITRE ATT&CK STIX feed (~600 techniques). When present and
     readable, it supersedes the curated list automatically; when absent or
     stale-unreadable, this module transparently falls back to (1). Nothing
     here ever fabricates a technique ID that doesn't exist in one of these
     two real sources.

Selection ranks candidates by capability/context tag overlap plus an
optional local-embedding semantic-similarity score (see semantic_match.py)
against the calling threat's scenario text - never by tag overlap alone
unless the embedding model is unavailable, in which case it degrades
gracefully to tag/context overlap only.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from siorf.threat_intel.semantic_match import get_semantic_matcher

CATALOG_VERSION = "2026.08"
SYNCED_CACHE_PATH = Path(os.getenv("SIORF_MITRE_ATTACK_CACHE_PATH", "storage/intel_feeds/mitre_attack/enterprise_attack_catalog.json"))

# Weight given to semantic cosine similarity relative to a single tag match
# (worth 3 points below). Typical cosine similarity for a genuinely related
# short technique description vs. threat scenario lands ~0.3-0.7 with the
# bge-small model, so this keeps semantic signal meaningful without letting
# it dominate an explicit tag/platform match.
SEMANTIC_SCORE_WEIGHT = 6.0


def _t(technique_id: str, name: str, tactic_id: str, tactic_name: str, tags: Iterable[str], stride: Iterable[str], contexts: Iterable[str] = (), description: str = "") -> Dict[str, Any]:
    return {"technique_id": technique_id, "name": name, "tactic_id": tactic_id, "tactic_name": tactic_name, "capability_tags": list(tags), "stride_categories": list(stride), "contexts": list(contexts), "description": description}

# SaaS, identity, cloud, API and delivery-chain focused subset. Extend here as
# coverage grows; catalog selection deliberately never fabricates ATT&CK IDs.
TECHNIQUES = [
    _t("T1078", "Valid Accounts", "TA0001", "Initial Access", ["oauth2", "oidc", "saml_sso", "password", "identity", "tenant"], ["Spoofing", "Elevation of Privilege"], ["identity", "public"], "Adversary obtains and uses legitimate credentials (default, local, domain, or cloud) to gain initial access, maintain persistence, or escalate privileges."),
    _t("T1528", "Steal Application Access Token", "TA0006", "Credential Access", ["oauth2", "oidc", "api", "identity"], ["Spoofing", "Information Disclosure"], description="Adversary steals OAuth or application access tokens to reach protected resources without needing the user's actual password."),
    _t("T1550", "Use Alternate Authentication Material", "TA0001", "Initial Access", ["oauth2", "saml_sso", "oidc", "identity"], ["Spoofing"], description="Adversary uses stolen session cookies, tokens, or tickets to bypass normal authentication without needing plaintext credentials."),
    _t("T1190", "Exploit Public-Facing Application", "TA0001", "Initial Access", ["rest", "graphql", "webhook", "public_api", "api"], ["Tampering", "Elevation of Privilege"], ["public"], "Adversary exploits a software vulnerability in an internet-facing application, API, or service to gain initial access."),
    _t("T1210", "Exploitation of Remote Services", "TA0008", "Lateral Movement", ["api", "kubernetes", "containers"], ["Elevation of Privilege"], description="Adversary exploits a vulnerability in a remote service to gain unauthorized access or execute code on another system in the network."),
    _t("T1562", "Impair Defenses", "TA0005", "Defense Evasion", ["cloud", "aws", "kubernetes", "logging", "ci_cd"], ["Tampering", "Repudiation"], description="Adversary disables or modifies security tooling, logging, or monitoring controls to avoid detection of their activity."),
    _t("T1070", "Indicator Removal", "TA0005", "Defense Evasion", ["logging", "cloud", "aws", "kubernetes"], ["Repudiation"], description="Adversary deletes or modifies logs, files, or other artifacts to remove evidence of their activity."),
    _t("T1578", "Modify Cloud Compute Infrastructure", "TA0040", "Impact", ["aws", "azure", "gcp", "cloud", "kubernetes", "serverless"], ["Tampering", "Denial of Service"], description="Adversary creates, deletes, or modifies cloud compute resources to evade defenses, establish persistence, or disrupt operations."),
    _t("T1485", "Data Destruction", "TA0040", "Impact", ["postgresql", "mysql", "mongodb", "s3", "object_storage", "database"], ["Tampering", "Impact"], description="Adversary destroys data or files on a system or in a data store to render them unrecoverable."),
    _t("T1496", "Resource Hijacking", "TA0040", "Impact", ["aws", "kubernetes", "containers", "serverless", "cloud"], ["Denial of Service"], description="Adversary uses compromised compute resources for unauthorized purposes such as cryptomining, degrading availability for legitimate workloads."),
    _t("T1499", "Endpoint Denial of Service", "TA0040", "Impact", ["rest", "graphql", "api", "webhook", "public_api"], ["Denial of Service"], ["public"], "Adversary exhausts system, network, or application resources to deny availability of a service to legitimate users."),
    _t("T1530", "Data from Cloud Storage", "TA0009", "Collection", ["s3", "object_storage", "aws", "azure", "gcp"], ["Information Disclosure"], description="Adversary accesses data stored in cloud object storage, often due to misconfigured permissions or stolen credentials."),
    _t("T1213", "Data from Information Repositories", "TA0009", "Collection", ["postgresql", "mysql", "mongodb", "database", "tenant"], ["Information Disclosure"], description="Adversary collects sensitive data from internal repositories such as databases, wikis, or ticketing systems."),
    _t("T1005", "Data from Local System", "TA0009", "Collection", ["containers", "kubernetes", "vm", "ci_cd"], ["Information Disclosure"], description="Adversary searches and collects data from a local system's file system, often as a precursor to exfiltration."),
    _t("T1567", "Exfiltration Over Web Service", "TA0010", "Exfiltration", ["api", "rest", "graphql", "webhook", "third_party"], ["Information Disclosure"], description="Adversary exfiltrates data using an existing, legitimate web service or API to blend in with normal traffic."),
    _t("T1552", "Unsecured Credentials", "TA0006", "Credential Access", ["ci_cd", "github_actions", "kubernetes", "containers", "serverless"], ["Spoofing", "Information Disclosure"], description="Adversary searches for credentials stored insecurely, such as in configuration files, source code, or CI/CD variables."),
    _t("T1059", "Command and Scripting Interpreter", "TA0002", "Execution", ["ci_cd", "github_actions", "containers", "kubernetes", "vm"], ["Tampering", "Elevation of Privilege"], description="Adversary abuses a command or script interpreter to execute commands, scripts, or binaries during post-exploitation."),
    _t("T1610", "Deploy Container", "TA0002", "Execution", ["containers", "kubernetes", "ci_cd"], ["Tampering", "Elevation of Privilege"], description="Adversary deploys a new container in an environment to facilitate execution or evade detection."),
    _t("T1611", "Escape to Host", "TA0004", "Privilege Escalation", ["containers", "kubernetes"], ["Elevation of Privilege"], description="Adversary breaks out of a container's isolation boundary to gain access to the underlying host system."),
    _t("T1098", "Account Manipulation", "TA0003", "Persistence", ["identity", "oauth2", "saml_sso", "tenant", "api"], ["Elevation of Privilege", "Tampering"], description="Adversary modifies account permissions, credentials, or roles to maintain access or escalate privileges."),
    _t("T1580", "Cloud Infrastructure Discovery", "TA0007", "Discovery", ["aws", "azure", "gcp", "cloud", "kubernetes"], ["Information Disclosure"], description="Adversary enumerates cloud infrastructure resources such as instances, storage buckets, and services to plan follow-on actions."),
    _t("T1553", "Subvert Trust Controls", "TA0005", "Defense Evasion", ["ci_cd", "github_actions", "identity", "saml_sso"], ["Tampering", "Spoofing"], description="Adversary bypasses mechanisms designed to establish trust, such as code signing or certificate validation, to evade defenses."),
]


def _load_synced_techniques() -> Optional[List[Dict[str, Any]]]:
    if not SYNCED_CACHE_PATH.exists():
        return None
    try:
        data = json.loads(SYNCED_CACHE_PATH.read_text(encoding="utf-8"))
        techniques = data.get("techniques")
        if isinstance(techniques, list) and techniques:
            return techniques
    except Exception:
        pass
    return None


class TechniqueCatalog:
    version = CATALOG_VERSION

    def __init__(self, techniques: Optional[List[Dict[str, Any]]] = None):
        if techniques is not None:
            self.techniques, self.source = techniques, "explicit"
        else:
            synced = _load_synced_techniques()
            self.techniques, self.source = (synced, "synced_attack_feed") if synced else (TECHNIQUES, "curated_fallback")

    def select(
        self,
        capability_tags: Set[str],
        *,
        stride_category: Optional[str] = None,
        context_tags: Optional[Set[str]] = None,
        tactic_filter: Optional[Set[str]] = None,
        limit: int = 5,
        query_text: str = "",
    ) -> List[Dict[str, Any]]:
        tags, contexts = {x.lower() for x in capability_tags}, {x.lower() for x in (context_tags or set())}
        candidates = [
            item
            for item in self.techniques
            if not (stride_category and stride_category not in item["stride_categories"])
            and not (tactic_filter and item["tactic_id"] not in tactic_filter and item["tactic_name"] not in tactic_filter)
        ]

        semantic_scores: Dict[str, float] = {}
        if query_text.strip():
            matcher = get_semantic_matcher()
            try:
                matcher.index_techniques(candidates)
                semantic_scores = matcher.rank(query_text, [c["technique_id"] for c in candidates])
            except Exception:
                semantic_scores = {}

        ranked = []
        for item in candidates:
            matched = sorted(tags.intersection(item["capability_tags"]))
            context_matches = sorted(contexts.intersection(item["contexts"]))
            tag_score = len(matched) * 3 + len(context_matches) * 2 + (2 if stride_category in item["stride_categories"] else 0)
            semantic_similarity = semantic_scores.get(item["technique_id"], 0.0)
            combined = tag_score + semantic_similarity * SEMANTIC_SCORE_WEIGHT
            if combined > 0.05:
                ranked.append(
                    (
                        combined,
                        item["technique_id"],
                        {
                            **item,
                            "selection_score": round(combined, 2),
                            "tag_score": tag_score,
                            "semantic_score": round(semantic_similarity, 3),
                            "matched_tags": matched + context_matches,
                        },
                    )
                )
        return [value for _, _, value in sorted(ranked, key=lambda row: (-row[0], row[1]))[: max(1, min(limit, 5))]]

_catalog: Optional[TechniqueCatalog] = None
_catalog_stamp: Optional[float] = None


def _synced_cache_stamp() -> Optional[float]:
    try:
        return SYNCED_CACHE_PATH.stat().st_mtime
    except OSError:
        return None


def get_technique_catalog() -> TechniqueCatalog:
    """Shared catalog, reloaded when a sync (in any worker) rewrites the cache file."""
    global _catalog, _catalog_stamp
    stamp = _synced_cache_stamp()
    if _catalog is None or stamp != _catalog_stamp:
        _catalog, _catalog_stamp = TechniqueCatalog(), stamp
    return _catalog
