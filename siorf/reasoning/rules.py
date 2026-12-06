"""Versioned technique knowledge layer.

A rule says: "from state X, with these prerequisites, a finding/relationship of this kind can lead to state Y". Rules are DATA (JSON), never code: a rule can only
reference the fixed vocabulary below (states, prerequisite kinds, weakness classes), so no rule input can execute anything. Only APPROVED rules take part in
analysis. A rule that an AI proposed can never approve itself: it needs a human reviewer who is not its proposer. The set of rules used by an analysis is
recorded by digest, so an analysis is reproducible against the exact rule versions it used."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from siorf.intelligence.errors import IntelligenceError

STATES = ("reach", "exec", "data_access", "identity_context")
PREREQ_KINDS = ("finding_active", "finding_verified", "asset_reachable", "exploit_applicability", "metadata_service_reachable", "workload_credentials_accessible", "connectivity_observed", "identity_edge_authorised")
SEVERITIES = ("info", "low", "medium", "high", "critical")
RULE_STATUSES = ("draft", "approved", "rejected", "retired")
AUTHOR_TYPES = ("human", "ai", "import")
ID_MAX = 64
PACK_PATH = Path(__file__).with_name("rules") / "base_rules.json"


@dataclass
class Rule:
    rule_id: str
    version: int
    name: str
    technique_ids: List[str]
    cwe_classes: List[str]
    from_state: str
    to_state: str
    applies: Dict[str, Any]
    prerequisites: List[str]
    description: str = ""
    evidence_requirements: List[str] = field(default_factory=list)
    mitigation: List[str] = field(default_factory=list)
    sources: List[Dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in ("rule_id", "version", "name", "technique_ids", "cwe_classes", "from_state", "to_state", "applies", "prerequisites", "description", "evidence_requirements", "mitigation", "sources")}

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True).encode()).hexdigest()


def validate_rule(d: Dict[str, Any], classes: Optional[Dict[str, List[int]]] = None) -> Rule:
    """Strict schema validation. Unknown states/prerequisites/classes/keys are rejected: a rule cannot introduce new behaviour."""
    classes = classes or load_pack()["weakness_classes"]
    try:
        allowed = {"rule_id", "version", "name", "technique_ids", "cwe_classes", "from_state", "to_state", "applies", "prerequisites", "description", "evidence_requirements", "mitigation", "sources"}
        extra = set(d) - allowed
        assert not extra, f"unknown field(s) {sorted(extra)}"
        rid = str(d["rule_id"])
        assert 0 < len(rid) <= ID_MAX and all(c.isalnum() or c in "-_." for c in rid), "rule_id must be 1-64 chars of letters, digits, - _ ."
        assert isinstance(d["version"], int) and d["version"] >= 1, "version must be an integer >= 1"
        assert d["from_state"] in STATES and d["to_state"] in STATES, f"states must be among {STATES}"
        assert isinstance(d["prerequisites"], list) and all(p in PREREQ_KINDS for p in d["prerequisites"]), f"prerequisites must be among {PREREQ_KINDS}"
        assert isinstance(d["cwe_classes"], list) and all(c in classes for c in d["cwe_classes"]), f"cwe_classes must be among {sorted(classes)}"
        ap = d.get("applies") or {}
        assert isinstance(ap, dict) and set(ap) <= {"min_severity", "finding_categories", "requires_exploit_intel", "relationship", "relationships"}, "applies has unsupported keys"
        assert ap.get("min_severity", "info") in SEVERITIES, "min_severity invalid"
        assert all(isinstance(t, str) and len(t) <= 16 for t in d.get("technique_ids", [])), "technique_ids must be short strings"
        assert str(d["name"]).strip(), "name required"
        for s in d.get("sources", []):
            assert isinstance(s, dict) and s.get("name") and s.get("ref"), "every source needs name and ref"
        assert d.get("sources"), "at least one source reference is required (provenance)"
    except (KeyError, AssertionError, TypeError) as exc:
        raise IntelligenceError(f"invalid rule: {exc}", 422)
    return Rule(rid, d["version"], str(d["name"])[:200], list(d.get("technique_ids", [])), list(d["cwe_classes"]), d["from_state"], d["to_state"], ap, list(d["prerequisites"]),
                str(d.get("description", ""))[:2000], list(d.get("evidence_requirements", [])), list(d.get("mitigation", [])), list(d.get("sources", [])))


_PACK: Optional[Dict[str, Any]] = None


def load_pack() -> Dict[str, Any]:
    global _PACK
    if _PACK is None:
        _PACK = json.loads(PACK_PATH.read_text(encoding="utf-8"))
    return _PACK


def baseline_rules() -> List[Rule]:
    p = load_pack()
    return [validate_rule(r, p["weakness_classes"]) for r in p["rules"]]


def can_review(rule_author_type: str, proposer: str, reviewer: str, decision: str, comment: Optional[str], requesters: Tuple[str, ...] = ()) -> None:
    """Review policy: a comment is mandatory; nobody approves their own proposal; an AI-proposed rule needs a human reviewer (reviewers are authenticated users, never the AI)."""
    if decision not in ("approve", "reject", "retire"):
        raise IntelligenceError("decision must be approve, reject or retire", 422)
    if not (comment or "").strip():
        raise IntelligenceError("A review comment is required", 422)
    if decision == "approve" and (reviewer == proposer or reviewer in requesters):       # asking the AI to draft it is proposing it
        raise IntelligenceError("A rule cannot be approved by the person (or system) that proposed it", 403)
    if decision == "approve" and rule_author_type == "ai" and reviewer.startswith("ai:"):
        raise IntelligenceError("An AI-proposed rule must be approved by a human reviewer", 403)


def ruleset_digest(rules: List[Rule]) -> str:
    return hashlib.sha256(json.dumps(sorted((r.rule_id, r.version, r.digest) for r in rules)).encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ matching
def weakness_class(cwes: List[int], classes: Dict[str, List[int]]) -> List[str]:
    return sorted(k for k, v in classes.items() if set(v) & set(cwes))


def severity_at_least(sev: str, minimum: str) -> bool:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return order.get(sev, -1) >= order.get(minimum, 0)             # 'unknown' severity (-1) never satisfies a minimum


def rule_matches_finding(rule: Rule, finding: Dict[str, Any], cwes: List[int], cves: List[str], intel: set, classes: Dict[str, List[int]]) -> Tuple[bool, str]:
    """Does the rule apply to this finding? Second value: why/why not (for the explanation)."""
    ap = rule.applies
    if rule.from_state != "reach":
        return False, "rule does not start from network reach"
    if finding["category"] not in ap.get("finding_categories", []):
        return False, f"category {finding['category']} not covered"
    if not severity_at_least(finding["severity"], ap.get("min_severity", "info")):
        return False, f"severity {finding['severity']} below {ap.get('min_severity')}"
    if rule.cwe_classes:
        got = set(weakness_class(cwes, classes))
        if not got & set(rule.cwe_classes):
            return False, "no CWE in the rule's weakness class"
        return True, f"weakness class {sorted(got & set(rule.cwe_classes))}"
    if ap.get("requires_exploit_intel"):
        hit = sorted(set(cves) & intel)
        return (True, f"CVE with exploit intelligence {hit}") if hit else (False, "no CVE with exploit intelligence")
    return False, "rule has no matching condition"
