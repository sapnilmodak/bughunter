"""
Confidence tiers for SAST findings - same vocabulary as code_audit
(confirmed / needs_review / suppressed), decided by what the engine proved:

* CodeQL path-problem result with a codeFlow  -> a concrete source->sink path
  through the program was found: confirmed.
* CodeQL problem query marked precision "very-high" -> confirmed.
* Semgrep taint-mode result with a dataflow trace -> confirmed, except rules
  measured as imprecise (``_UNPROVEN_TRACE_RULES``) -> needs_review.
* Anaveshak data-flow (engine "taint") with a fully resolved trace -> confirmed;
  a trace with an unresolved hop, and call-only checks (weak hash, weak random,
  cookie flag) -> needs_review.
* Other CodeQL / Semgrep results -> needs_review (the API is used; whether
  attacker data reaches it was not shown).
* Built-in regex rules -> needs_review when the rule is high-confidence,
  otherwise suppressed.

Then: a test/example path moves the finding down one tier. A file that no
entrypoint or module imports moves a confirmed finding to needs_review; this
reachability check never hides a finding, and an "unknown" status changes
nothing. Nothing is ever promoted by these checks.

Semgrep "audit" rules are not tiered here: the engine lists them separately as
"advisory" (see SASTEngine). The exception is ``is_counted_audit_rule``: Java
rules where the call itself is the weakness, so no data flow is needed. Those
are tiered like any other Semgrep match (needs_review, never confirmed).
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Dict, Tuple

_DEMOTE = {"confirmed": "needs_review", "needs_review": "suppressed", "suppressed": "suppressed"}
_TEST_PARTS = {"test", "tests", "__tests__", "spec", "fixtures", "fixture", "examples", "example", "demo", "samples"}
_DEMOTED_ORPHAN = "; demoted from confirmed: no entrypoint or module imports this file"
_STRENGTH = {"confirmed": "proof", "needs_review": "strong", "suppressed": "weak"}


# Semgrep taint rules whose trace measured too imprecise to confirm
# (docs/benchmarks/sast-accuracy.md).
_UNPROVEN_TRACE_RULES = frozenset({"httpservlet-path-traversal"})

_COUNTED_JAVA_AUDIT_RULES = frozenset({
    # weak hash
    "use-of-md5", "use-of-md5-digest-utils", "use-of-sha1",
    # broken or unauthenticated cipher
    "des-is-deprecated", "desede-is-deprecated", "no-null-cipher", "ecb-cipher", "use-of-aes-ecb",
    "use-of-default-aes", "use-of-blowfish", "use-of-rc2", "use-of-rc4",
    # predictable random numbers, cookie sent over plain HTTP
    "weak-random", "cookie-missing-secure-flag",
})


def is_counted_audit_rule(rule_id: Any) -> bool:
    """True for a Semgrep Java audit rule that is counted. The id may carry a
    prefix taken from the rule file's path."""
    dotted = "." + str(rule_id or "")
    return ".java.lang.security." in dotted and dotted.rsplit(".", 1)[-1] in _COUNTED_JAVA_AUDIT_RULES


def sast_tier(finding: Dict[str, Any]) -> Tuple[str, str]:
    """Return (tier, reason)."""
    engine = str(finding.get("engine") or "pattern")
    if engine == "codeql":
        if finding.get("has_dataflow_path"):
            tier, reason = "confirmed", "CodeQL found a source-to-sink dataflow path"
        elif str(finding.get("precision") or "").lower() == "very-high":
            tier, reason = "confirmed", "CodeQL very-high-precision query"
        else:
            tier, reason = "needs_review", "CodeQL match without a dataflow path"
    elif engine == "taint":
        if finding.get("has_dataflow_trace") and finding.get("unresolved_hop"):
            tier, reason = "needs_review", ("Anaveshak traced untrusted input to the sink, but part of the path "
                                            "(an unknown call, a possible check or the sink's type) is unresolved")
        elif finding.get("has_dataflow_trace"):
            tier, reason = "confirmed", "Anaveshak traced untrusted input from source to sink"
        elif str(finding.get("confidence") or "").lower() == "low":
            tier, reason = "suppressed", "risky call with nothing nearby suggesting a security use"
        else:
            tier, reason = "needs_review", "risky call found in the syntax tree; whether it matters needs review"
    elif engine == "semgrep":
        rule = str(finding.get("rule_id") or "").rsplit(".", 1)[-1]
        if finding.get("has_dataflow_trace") and rule in _UNPROVEN_TRACE_RULES:
            tier, reason = "needs_review", ("Semgrep taint trace, but this rule also flagged many safe cases "
                                            "when measured, so its trace is not treated as proof")
        elif finding.get("has_dataflow_trace"):
            tier, reason = "confirmed", "Semgrep taint trace from source to sink"
        else:
            tier, reason = "needs_review", "Semgrep pattern match without taint trace"
    else:
        if str(finding.get("confidence") or "").lower() == "high":
            tier, reason = "needs_review", "high-confidence pattern rule"
        else:
            tier, reason = "suppressed", "low/medium-confidence pattern rule"

    reach = finding.get("reachability") if isinstance(finding.get("reachability"), dict) else {}
    if reach.get("supported") and reach.get("status") == "not_imported":
        if tier == "confirmed":
            tier = "needs_review"
            reason += _DEMOTED_ORPHAN
        else:
            reason += "; no entrypoint or module imports this file"
    parts = {p.lower() for p in PurePosixPath(str(finding.get("file") or "")).parts}
    if parts & _TEST_PARTS:
        tier = _DEMOTE[tier]
        reason += "; test/example path"
    return tier, reason


_CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)

# CWE number -> vulnerability class, so the same bug reported by different
# engines/rules (with differing CWE metadata) collapses to one finding.
_CWE_CLASS = {
    "89": "sqli", "564": "sqli", "943": "nosqli",
    "77": "cmdi", "78": "cmdi", "88": "cmdi",
    "79": "xss", "80": "xss", "116": "xss",
    "22": "path", "23": "path", "36": "path", "73": "path",
    "918": "ssrf", "502": "deser", "611": "xxe", "601": "redirect",
    "94": "code", "95": "code", "1336": "ssti",
    "798": "secret", "259": "secret", "321": "secret",
    "327": "crypto", "328": "crypto", "326": "crypto", "916": "crypto",
    "295": "tls", "352": "csrf", "1004": "cookie", "614": "cookie",
}
_RULE_CLASS = [
    ("sqli", ("sql",)), ("nosqli", ("nosql", "mongo")), ("cmdi", ("subprocess", "command", "shell", "os-system", "exec-")),
    ("xss", ("xss", "html-", "jinja", "mark-safe")), ("path", ("path-traversal", "path-injection", "tainted-path")),
    ("ssrf", ("ssrf", "request-forgery")), ("deser", ("pickle", "deserializ", "yaml-load", "marshal")),
    ("xxe", ("xxe", "xml-")), ("redirect", ("redirect",)), ("code", ("eval", "code-injection")),
    ("secret", ("secret", "credential", "password", "api-key", "token")),
]


def normalize_cwe(value: Any) -> str:
    m = _CWE_RE.search(str(value or ""))
    return f"CWE-{m.group(1)}" if m else ""


def vuln_class(finding: Dict[str, Any]) -> str:
    rule = str(finding.get("rule_id") or "").lower()
    for cls, words in _RULE_CLASS:
        if any(w in rule for w in words):
            return cls
    m = _CWE_RE.search(str(finding.get("cwe") or ""))
    if m and m.group(1) in _CWE_CLASS:
        return _CWE_CLASS[m.group(1)]
    return rule or "other"


def merge_duplicates(findings: list) -> int:
    """
    One bug, one finding: shown findings with the same (file, line, class)
    are merged into the strongest one (tier, then severity, then dataflow
    evidence); the others are kept as suppressed `duplicate_of` entries and
    listed on the primary as `corroborated_by`. Returns the number merged.
    """
    tier_rank = {"confirmed": 0, "needs_review": 1, "suppressed": 2}
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    groups: Dict[tuple, list] = {}
    for f in findings:
        if f.get("confidence_tier") == "suppressed":
            continue
        groups.setdefault((f.get("file"), int(f.get("line") or 0), vuln_class(f)), []).append(f)
    merged = 0
    for (_file, _line, cls), items in groups.items():
        if len(items) < 2:
            continue

        def cwe_fits(x: Dict[str, Any]) -> int:
            # Prefer a finding whose CWE matches the bug class (e.g. CWE-89 for
            # SQL injection over a rule whose metadata says CWE-704).
            m = _CWE_RE.search(str(x.get("cwe") or ""))
            return 0 if m and _CWE_CLASS.get(m.group(1)) == cls else 1

        items.sort(key=lambda x: (
            tier_rank.get(x.get("confidence_tier"), 3),
            sev_rank.get(str(x.get("severity")), 5),
            0 if (x.get("has_dataflow_path") or x.get("has_dataflow_trace")) else 1,
            cwe_fits(x),
        ))
        primary, rest = items[0], items[1:]
        primary["corroborated_by"] = [f"{r.get('engine')}:{r.get('rule_id')}" for r in rest]
        if not primary.get("dataflow_steps"):
            donor = next((r for r in rest if r.get("dataflow_steps")), None)
            if donor:
                primary["dataflow_steps"] = donor["dataflow_steps"]
        for r in rest:
            r["confidence_tier"] = "suppressed"
            r["evidence_strength"] = "weak"
            r["duplicate_of"] = f"{primary.get('engine')}:{primary.get('rule_id')}"
            r["confidence_reason"] = f"same issue already reported by {r['duplicate_of']}"
            merged += 1
    return merged


def apply_sast_tiers(findings: list) -> Dict[str, int]:
    for f in findings:
        f["cwe"] = normalize_cwe(f.get("cwe")) or str(f.get("cwe") or "")
        tier, reason = sast_tier(f)
        f["confidence_tier"] = tier
        f["evidence_strength"] = _STRENGTH[tier]
        f["confidence_reason"] = reason
        if _DEMOTED_ORPHAN in reason:
            f["reachability_demoted"] = True
    merge_duplicates(findings)
    counts = {"confirmed": 0, "needs_review": 0, "suppressed": 0}
    for f in findings:
        f["confidence_score"] = {"confirmed": 95, "needs_review": 60, "suppressed": 15}[f["confidence_tier"]]
        counts[f["confidence_tier"]] += 1
    return counts
