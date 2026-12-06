"""
Shared CVSS v3.1 vector-string-to-score conversion, used by any scan engine
that receives a CVSS vector from an external source (OSV.dev's `severity`
array) and needs a numeric base score - siorf/sca/engine.py and
siorf/container/engine.py both consume this rather than each maintaining
their own copy of the CVSS base-metric weight tables and formula.
"""

from typing import Any, Dict, Optional, Tuple


def severity_from_cvss(score: float) -> str:
    """CVSS score -> qualitative severity, per the CVSS v3 rating scale
    (https://www.first.org/cvss/v3.1/specification-document#Qualitative-Severity-Rating-Scale)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


def extract_cvss_from_osv_severity(detail: Dict[str, Any]) -> Tuple[Optional[float], Optional[str]]:
    """Extract (score, vector) from an OSV.dev vuln detail's `severity` array, preferring CVSS."""
    severities = detail.get("severity") or []
    best_score: Optional[float] = None
    best_vector: Optional[str] = None
    for entry in severities:
        vec = entry.get("score")
        entry_type = entry.get("type", "")
        if not vec or "CVSS" not in entry_type:
            continue
        score = cvss_vector_to_score(vec)
        if score is not None and (best_score is None or score > best_score):
            best_score = score
            best_vector = vec
    return best_score, best_vector


def cvss_vector_to_score(vector: str) -> Optional[float]:
    """
    Derive a base score from a CVSS vector string using the official CVSS v3.1
    base-metric weight tables (no network call, no external CVSS library
    dependency - deterministic per the published FIRST.org formula).
    """
    try:
        parts = dict(p.split(":") for p in vector.split("/") if ":" in p)
    except ValueError:
        return None

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts.get("AV", ""))
    ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC", ""))
    pr_scope = parts.get("S", "U")
    pr_map_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_map_c = {"N": 0.85, "L": 0.68, "H": 0.5}
    pr = (pr_map_c if pr_scope == "C" else pr_map_u).get(parts.get("PR", ""))
    ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI", ""))
    c = {"N": 0.0, "L": 0.22, "H": 0.56}.get(parts.get("C", ""))
    i = {"N": 0.0, "L": 0.22, "H": 0.56}.get(parts.get("I", ""))
    a = {"N": 0.0, "L": 0.22, "H": 0.56}.get(parts.get("A", ""))

    if None in (av, ac, pr, ui, c, i, a):
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if pr_scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui

    if pr_scope == "C":
        base = min(1.08 * (impact + exploitability), 10)
    else:
        base = min(impact + exploitability, 10)

    return cvss_roundup(base)


def cvss_roundup(value: float) -> float:
    """
    The official CVSS v3.1 Roundup(x) algorithm (spec section 5), which
    operates on the value scaled by 100000 as an integer specifically to
    avoid binary floating-point representation errors that a naive
    math.ceil(x * 10) / 10 is prone to at exact one-decimal boundaries.
    """
    int_value = round(value * 100000)
    if int_value % 10000 == 0:
        return int_value / 100000
    return (int_value - (int_value % 10000) + 10000) / 100000
