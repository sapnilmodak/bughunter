"""The composite score: documented weights, minimum sample, required dimensions, renormalization and confidence. Pure calculation over synthetic result rows."""
import json

from siorf.purpleops.coverage import METHODOLOGY, CoverageService

NOW = 1_800_000_000.0


def rows(n, detection="DETECTED", prevention="NOT_APPLICABLE", response="NOT_APPLICABLE", telemetry="OBSERVED", evidence="a"):
    result = json.dumps({"expected": {"e": {"kind": "event", "observed": telemetry == "OBSERVED"}}, "latency": {}})
    return [{"detection_status": detection, "prevention_status": prevention, "response_status": response, "telemetry_status": telemetry, "evidence_artifact_id": evidence, "ended_at": NOW, "result": result} for _ in range(n)]


def measure(r):
    return CoverageService(None, None, clock=lambda: NOW)._measure(r)


def test_composite_needs_the_minimum_sample_and_required_dimensions():
    assert measure(rows(4))["composite"]["score"] is None
    assert measure(rows(10, detection="NOT_APPLICABLE", prevention="PREVENTED"))["composite"]["score"] is None, "detection is required"
    assert measure(rows(10, evidence=None))["validations_counted"] == 0, "results without evidence are not counted"
    assert measure(rows(10, detection="INCONCLUSIVE"))["detection"] == {"rate": None, "succeeded": 0, "conclusive": 0, "inconclusive": 10, "not_applicable": 0}


def test_composite_value_exclusions_and_confidence():
    r = rows(6, prevention="PREVENTED") + rows(2, detection="NOT_DETECTED", prevention="NOT_PREVENTED", telemetry="NOT_OBSERVED")
    out = measure(r)
    w = METHODOLOGY["weights"]
    expected = (w["detection"] * 75 + w["prevention"] * 75 + w["telemetry"] * 75) / (w["detection"] + w["prevention"] + w["telemetry"])
    assert out["composite"] == {"score": round(expected, 2), "dimensions": ["detection", "prevention", "telemetry"], "excluded": ["response"], "confidence": "low"}
    mixed = measure(rows(20) + rows(10, detection="PARTIALLY_DETECTED"))
    assert mixed["detection"]["rate"] == 66.67 and mixed["composite"]["confidence"] == "medium"
    assert measure(rows(30, prevention="PREVENTED", response="RESPONDED"))["composite"] == {"score": 100.0, "dimensions": ["detection", "prevention", "response", "telemetry"], "excluded": [], "confidence": "high"}
