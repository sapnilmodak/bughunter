"""
Explainable risk score. 0-100, higher is safer (the convention of the existing
mobile `risk_score`). Every point removed is attributed to a rule.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

SEVERITY_POINTS = {"critical": 30.0, "high": 18.0, "medium": 7.0, "low": 2.0, "info": 0.0}
CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.7, "low": 0.4}
STATUS_FACTOR = {"static_verified": 1.0, "needs_review": 0.5, "detected": 0.5,
                 "protected": 0.0, "inconclusive": 0.0}
REPEAT_DECAY = 0.5
FORMULA = (
    "score = 100 - sum over rules of the rule's findings, each worth severity points x confidence factor x "
    "validation factor, sorted largest first with the n-th repeat of a rule multiplied by 0.5^n"
)


def score(findings: List[Dict[str, Any]], incomplete_stages: Optional[List[str]] = None) -> Dict[str, Any]:
    by_rule: Dict[str, List[float]] = {}
    for item in findings:
        value = (SEVERITY_POINTS.get(item.get("severity"), 0.0)
                 * CONFIDENCE_FACTOR.get(item.get("confidence"), 1.0)
                 * STATUS_FACTOR.get(item.get("validation_status"), 1.0))
        by_rule.setdefault(item["rule_id"], []).append(value)

    breakdown = []
    for rule_id, values in by_rule.items():
        penalty = sum(v * REPEAT_DECAY ** n for n, v in enumerate(sorted(values, reverse=True)))
        breakdown.append({"rule_id": rule_id, "findings": len(values), "penalty": round(penalty, 2)})
    breakdown.sort(key=lambda row: (-row["penalty"], row["rule_id"]))
    total = sum(row["penalty"] for row in breakdown)
    return {
        "score": max(0, min(100, round(100 - total))),
        "total_penalty": round(total, 2),
        "provisional": bool(incomplete_stages),
        "incomplete_stages": incomplete_stages or [],
        "breakdown": breakdown,
        "formula": FORMULA,
        "weights": {"severity": SEVERITY_POINTS, "confidence": CONFIDENCE_FACTOR,
                    "validation_status": STATUS_FACTOR, "repeat_decay": REPEAT_DECAY},
        "direction": "higher_is_safer",
    }
