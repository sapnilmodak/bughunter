"""
Shared 0-100 score-to-band mapping, used by any scan engine that produces a
"higher is cleaner/safer" score (siorf/code_audit/engine.py's honesty_score,
siorf/sca/engine.py's risk_score, ...) so the band thresholds and labels
can't silently drift between scan types.
"""


def score_to_band(score: int) -> str:
    if score >= 90:
        return "clean"
    if score >= 70:
        return "minor concerns"
    if score >= 40:
        return "notable concerns"
    return "significant concerns"
