"""Fail-closed evidence citation guardrails for LLM summarization.

Summaries and AI reviews must cite finding IDs / evidence refs present in the
provided evidence bundle. Missing citations → available=False (never invent).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set

# Common evidence / finding id shapes used across SIORF modules.
_ID_TOKEN_RE = re.compile(
    r"\b(?:evidence_id|finding_id|endpoint_id)\b|"
    r"\b(?:F|E|POCX|EV|FINDING)[-_]?\d{1,6}\b|"
    r"\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b",
    re.IGNORECASE,
)


def collect_evidence_ids(*bundles: Any) -> Set[str]:
    """Gather evidence/finding/endpoint id strings from nested dict/list structures."""
    found: Set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                key_l = str(key).lower()
                if key_l in {
                    "evidence_id",
                    "finding_id",
                    "endpoint_id",
                    "pocx_id",
                    "rule_id",
                } and value not in (None, ""):
                    found.add(str(value))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for bundle in bundles:
        walk(bundle)
    return {x for x in found if str(x).strip()}


def text_cites_ids(text: str, allowed_ids: Iterable[str]) -> bool:
    """True if ``text`` mentions at least one allowed id token."""
    if not text or not allowed_ids:
        return False
    lowered = text.lower()
    for evidence_id in allowed_ids:
        token = str(evidence_id).strip()
        if token and token.lower() in lowered:
            return True
    # Also accept structured tokens that match the allowed set via regex scan
    for match in _ID_TOKEN_RE.findall(text):
        if match.lower() in {str(a).lower() for a in allowed_ids}:
            return True
    return False


def require_evidence_ids(
    *bundles: Any,
    minimum: int = 1,
) -> Optional[Dict[str, Any]]:
    """Return a refusal payload when fewer than ``minimum`` evidence ids exist.

    Callers should short-circuit LLM summarization when this returns a dict.
    """
    ids = collect_evidence_ids(*bundles)
    if len(ids) >= minimum:
        return None
    return {
        "available": False,
        "refused": True,
        "provider": "guardrail",
        "message": (
            "Refused: summarization requires finding IDs / evidence refs. "
            "Provide evidence_id or finding_id references before requesting an LLM summary."
        ),
        "evidence_ids": sorted(ids),
    }


def enforce_cited_summary(
    *,
    summary: str,
    allowed_ids: Iterable[str],
    fallback: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Fail closed: uncited summaries are not marked available."""
    ids = set(str(x) for x in allowed_ids if x)
    cited = text_cites_ids(summary or "", ids)
    base = dict(fallback or {})
    if extra:
        base.update(extra)
    if not ids:
        return {
            **base,
            "available": False,
            "refused": True,
            "provider": base.get("provider") or "guardrail",
            "professional_summary": base.get("professional_summary") or "",
            "message": (
                "Refused: no finding IDs / evidence refs available to cite. "
                "LLM summary suppressed (fail closed)."
            ),
        }
    if not cited:
        return {
            **base,
            "available": False,
            "refused": True,
            "provider": base.get("provider") or "guardrail",
            "professional_summary": base.get("professional_summary") or (summary or "")[:1200],
            "message": (
                "Refused: model summary did not cite finding IDs / evidence refs. "
                "Fail closed — deterministic evidence retained."
            ),
        }
    return {
        **base,
        "available": True,
        "refused": False,
        "professional_summary": (summary or "")[:1200],
        "message": base.get("message") or "Evidence-cited summary accepted",
    }
