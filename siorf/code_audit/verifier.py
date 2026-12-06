"""
Verification gate: the layer that makes "confirmed" mean something.

Detectors propose, the verifier disposes. It runs independent checks against
the whole-project index and may only *demote* a finding (never promote one).
A finding stays "confirmed" only if

  1. its detector declared `proof` evidence, AND
  2. it lives in production code, AND
  3. no check below contradicted it,

and every confirmed finding carries `evidence["verification"]` listing the
checks that passed, so the verdict can be audited line by line. This is a hard
invariant enforced at the end of `verify_findings`: a confirmed finding without
a `verified` verdict is demoted, whatever produced it.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from siorf.code_audit.ast_detectors import name_tokens
from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.paths import PRODUCTION, VENDOR, path_kind
from siorf.code_audit.project_index import ProjectIndex

TIER_SCORE = {"confirmed": 95, "needs_review": 60, "suppressed": 15}
_DEMOTE = {"confirmed": "needs_review", "needs_review": "suppressed", "suppressed": "suppressed"}

# Rules whose claim is about whole-tree reachability: static analysis cannot prove them
# when modules are loaded dynamically from the same package.
_REACHABILITY_RULES = {"unimported_file", "transitively_unreachable_file", "unreferenced_function"}
# Class names that mark a deliberately permissive/no-op implementation (a null object, a test double).
_BENIGN_CLASS_TOKENS = {"noop", "null", "dummy", "fake", "mock", "stub", "default", "allow", "permissive",
                        "base", "abstract", "test", "passthrough", "anonymous", "open"}


def set_tier(finding: CodeAuditFinding, tier: str, reason: str = "", tags: List[str] | None = None) -> None:
    """Single place that writes a tier, so score/bucket/evidence never disagree."""
    finding.confidence_tier = tier
    finding.review_bucket = tier
    finding.confidence_score = TIER_SCORE[tier]
    if reason and reason not in finding.noise_reasons:
        finding.noise_reasons = sorted({*finding.noise_reasons, reason})
    if tags:
        finding.validation_tags = sorted({*finding.validation_tags, *tags})
    finding.evidence = {
        **finding.evidence,
        "confidence": {
            "score": finding.confidence_score, "tier": tier, "bucket": tier,
            "validation_tags": finding.validation_tags, "noise_reasons": finding.noise_reasons,
        },
    }


# `# audit-ignore: <reason>` / `// audit-ignore: <reason>` on the finding's line or the line above.
# A reason is mandatory: a bare `audit-ignore` is not honoured, so it cannot become a blanket mute.
_INLINE_IGNORE_RE = re.compile(r"(?:#|//|/\*)\s*audit-ignore\s*:\s*(?P<reason>\S[^*]*?)\s*(?:\*/)?\s*$")


def _inline_ignore_reason(index: ProjectIndex, f: CodeAuditFinding) -> str:
    lines = index.files.get(f.file, "").splitlines()
    for ln in (f.line, f.line - 1):
        if 1 <= ln <= len(lines):
            m = _INLINE_IGNORE_RE.search(lines[ln - 1])
            if m:
                return m.group("reason")
    return ""


def _check(name: str, passed: bool, detail: str = "") -> Dict[str, Any]:
    return {"name": name, "passed": passed, "detail": detail}


def verify_findings(index: ProjectIndex, findings: List[CodeAuditFinding]) -> None:
    for f in findings:
        checks: List[Dict[str, Any]] = []
        kind = index.kinds.get(f.file)
        if kind is None:  # synthetic locations such as "repository layout"
            kind = path_kind(f.file) if "/" in f.file or "." in f.file else PRODUCTION
        is_secret = f.category == "possible_hardcoded_secret"
        tier = f.confidence_tier

        # 1. Where does it live?
        if kind == PRODUCTION:
            checks.append(_check("production_path", True, "file is production code"))
        else:
            checks.append(_check("production_path", False, f"file is classified as {kind}"))
            if kind == VENDOR:
                tier = "suppressed"
            elif is_secret and f.evidence_strength == "proof":
                # A real provider key committed in tests/docs is still a leak - never silently drop it.
                tier = "needs_review" if tier == "confirmed" else tier
            else:
                # Logic findings and generic credential guesses in tests/docs/examples are not defects.
                tier = "suppressed"
            f.noise_reasons = sorted({*f.noise_reasons, "test_example_or_fixture_path"})

        # 2. Reachability claims need a closed world.
        if f.rule_id in _REACHABILITY_RULES:
            dynamic = index.dynamic_load_near(f.file)
            checks.append(_check("no_dynamic_loading_nearby", not dynamic,
                                 "a dynamic import exists in the same top-level package" if dynamic
                                 else "no dynamic import in the same top-level package"))
            if dynamic:
                tier = "suppressed"
                f.noise_reasons = sorted({*f.noise_reasons, "dynamic_import_in_package"})

        # 3. A validator that always returns True is only a defect if it is the real thing, not a null object.
        if f.rule_id == "always_true_validator":
            cls = str(f.evidence.get("class") or "")
            benign = bool(set(name_tokens(cls)) & _BENIGN_CLASS_TOKENS) if cls else False
            checks.append(_check("not_a_null_object", not benign,
                                 f"enclosing class '{cls}' looks like a default/no-op/test implementation" if benign
                                 else "module-level function or ordinary class"))
            if benign:
                tier = _DEMOTE[tier] if tier != "suppressed" else tier

        # 3b. A human already reviewed this line and recorded why it is fine, in the code itself.
        ignore_reason = _inline_ignore_reason(index, f)
        if ignore_reason:
            checks.append(_check("inline_audit_ignore", False, f"reviewed and accepted in source: {ignore_reason}"))
            tier = "suppressed"
            f.noise_reasons = sorted({*f.noise_reasons, "inline_audit_ignore"})
            f.evidence = {**f.evidence, "suppression": {"kind": "inline", "reason": ignore_reason}}

        # 4. Weak evidence can never be shown, regardless of path or rule.
        if f.evidence_strength == "weak":
            tier = "suppressed"
        elif f.evidence_strength == "strong" and tier == "confirmed":
            tier = "needs_review"

        set_tier(f, tier)
        verdict = "verified" if tier == "confirmed" and all(c["passed"] for c in checks) else (
            "rejected" if tier == "suppressed" else "unverified")
        f.evidence = {**f.evidence, "verification": {"verdict": verdict, "checks": checks}}

        # Hard invariant: confirmed <=> verified proof.
        if f.confidence_tier == "confirmed" and verdict != "verified":
            set_tier(f, "needs_review", "failed_verification")
            f.evidence["verification"]["verdict"] = "unverified"
