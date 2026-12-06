"""Pure correlation and outcome logic. METHOD_VERSION is stored with every result.

Correlation rules (an event inside the time window is never enough on its own):
* excluded  - it names a different host/user/source address than the validation context, or fails an expected field;
* confirmed - it carries this validation's marker or id, OR it matches the expected fields, the asset/host AND one more context identity (user or source address);
* probable  - expected fields and asset/host (or one context identity) match: needs an analyst's decision;
* candidate - only expected fields and the time window match: never counted, shown for review."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from siorf.purpleops.telemetry.normalize import SEVERITIES, dig

METHOD_VERSION = "correlation/1"
CONTEXT = (("host", "host"), ("user_name", "user_name"), ("src_ip", "src_ip"))


def value_matches(expected: str, actual: Any) -> bool:
    if actual is None:
        return False
    rx = "^" + ".*".join(re.escape(p) for p in str(expected).split("*")) + "$"
    return bool(re.match(rx, str(actual), re.I | re.S))


def field_of(event: Dict[str, Any], name: str) -> Any:
    if name.startswith("raw."):
        raw = event.get("raw")
        try:
            raw = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError:
            return None
        return dig(raw, name[4:])
    return event.get(name)


def correlate(event: Dict[str, Any], expectation: Dict[str, Any], kind: str, v: Dict[str, Any], rule_refs: Dict[str, List[str]]) -> Optional[Tuple[str, float, List[str]]]:
    """(confidence, score, basis) or None if the event does not satisfy this expectation."""
    basis: List[str] = []
    if kind in ("event", "prevention") and event["category"] != expectation["category"]:
        return None
    for name, want in expectation.get("match", {}).items():
        if not value_matches(want, field_of(event, name)):
            return None
        basis.append(f"expected {name} matches")
    if kind == "detection":
        refs = rule_refs.get(expectation["id"], [])
        if refs:
            if event.get("rule_ref") not in refs:
                return None
            basis.append("rule identifier matches")
        elif "rule_ref" not in expectation.get("match", {}):
            return None                                                   # the named rule has no identifier in any product: nothing can prove it fired
        if expectation.get("min_severity") and SEVERITIES.index(event["severity"]) < SEVERITIES.index(expectation["min_severity"]):
            return None
    ctx = v.get("context") or {}
    marker = v["marker"]
    marked = event.get("validation_id") == v["validation_id"] or marker in str(event.get("correlation_ref") or "") or marker.lower() in str(event.get("raw") or "").lower()
    if event.get("validation_id") and event["validation_id"] != v["validation_id"]:
        return None
    if marked:
        return "confirmed", 1.0, basis + ["carries this validation's identifier"]
    asset = bool(v.get("asset_id") and event.get("asset_id") == v["asset_id"])
    if v.get("asset_id") and event.get("asset_id") and event["asset_id"] != v["asset_id"]:
        return None
    agreed = 0
    for key, col in CONTEXT:
        if ctx.get(key) and event.get(col):
            if str(ctx[key]).lower() != str(event[col]).lower():
                return None
            basis.append(f"{key} matches the validation context")
            if key == "host":
                asset = True
            else:
                agreed += 1
    if asset:
        basis.append("same asset")
    if asset and agreed:
        return "confirmed", 0.85, basis
    if asset or agreed:
        return "probable", 0.5, basis
    return "candidate", 0.2, basis + ["only expected fields and time window agree"]


def outcomes(definition: Dict[str, Any], correlations: List[Dict[str, Any]], marks: List[Dict[str, Any]], sources_available: bool, window_closed: bool, started_at: float, partly_read: bool = False) -> Dict[str, Any]:
    """`correlations`: {expected_id, kind, confidence, review, event}. Only auto-confirmed or analyst-confirmed correlations count."""
    exp = definition["expected"]

    def counted(c):
        return c["review"] == "confirmed" or (c["review"] == "auto" and c["confidence"] == "confirmed")

    def pending(c):
        return c["review"] == "auto" and c["confidence"] == "probable"
    per: Dict[str, Dict[str, Any]] = {}
    for item, kind in [(e, "event") for e in exp["events"]] + [(d, "detection") for d in exp["detections"]]:
        mine = [c for c in correlations if c["expected_id"] == item["id"]]
        good = sorted((c for c in mine if counted(c)), key=lambda c: c["event"]["event_time"])
        per[item["id"]] = {"kind": kind, "observed": bool(good), "needs_review": not good and any(pending(c) for c in mine), "first": good[0]["event"] if good else None, "matches": len(good),
                           "candidates": len(mine) - len(good)}
    reasons: List[str] = []

    def dimension(kind: str, full: str, partial: str, none: str) -> str:
        items = [p for p in per.values() if p["kind"] == kind]
        if not items:
            return "NOT_APPLICABLE" if kind == "detection" else "NOT_APPLICABLE"
        seen = sum(p["observed"] for p in items)
        if seen == len(items):
            return full
        if any(p["needs_review"] for p in items):
            reasons.append(f"{kind}: probable matches await analyst review")
            return "INCONCLUSIVE"
        if not window_closed:
            reasons.append(f"{kind}: the observation window is still open")
            return "INCONCLUSIVE"
        if partly_read:
            reasons.append(f"{kind}: the window was only partly read, so absence proves nothing")
            return "INCONCLUSIVE"
        if seen:
            return partial
        if not sources_available:
            reasons.append(f"{kind}: the telemetry source was unavailable, so absence proves nothing")
            return "SOURCE_UNAVAILABLE" if kind == "event" else "INCONCLUSIVE"
        return none
    telemetry = dimension("event", "OBSERVED", "PARTIAL", "NOT_OBSERVED")
    detection = dimension("detection", "DETECTED", "PARTIALLY_DETECTED", "NOT_DETECTED")
    if detection == "PARTIALLY_DETECTED" and not sources_available:      # the missing part proves nothing
        detection = "INCONCLUSIVE"

    prevention, prevention_event = "NOT_APPLICABLE", None
    if exp["prevention"]:
        good = [c["event"] for c in correlations if c["expected_id"] == "prevention" and counted(c)]
        blocked = [e for e in good if e["outcome"] == "blocked"]
        passed = [e for e in good if e["outcome"] in ("allowed", "success")]
        if blocked and not passed:
            prevention, prevention_event = "PREVENTED", blocked[0]
        elif passed:
            prevention, prevention_event = "NOT_PREVENTED", passed[0]
        else:
            prevention = "INCONCLUSIVE"
            reasons.append("prevention: no confirmed control decision was observed; a failed connection or missing event does not show prevention")

    detects = [p["first"]["event_time"] for p in per.values() if p["kind"] == "detection" and p["observed"]]
    events = [p["first"] for p in per.values() if p["kind"] == "event" and p["observed"]]
    by_kind: Dict[str, float] = {}
    for m in sorted(marks, key=lambda m: m["occurred_at"]):
        by_kind.setdefault(m["kind"], m["occurred_at"])
    response = "NOT_APPLICABLE"
    if exp["response"]:
        need = exp["response"]["actions"]
        base = min(detects) if detects else started_at
        deadline = base + exp["response"]["max_minutes"] * 60
        if all(a in by_kind for a in need):
            response = "RESPONDED" if max(by_kind[a] for a in need) <= deadline else "RESPONSE_DELAYED"
        elif "no_response" in by_kind and by_kind["no_response"] >= deadline:
            response = "NOT_RESPONDED"
        else:
            response = "INCONCLUSIVE"
            reasons.append("response: required response records are missing")
    return {"telemetry_status": telemetry, "detection_status": detection, "prevention_status": prevention, "response_status": response, "expected": per, "reasons": sorted(set(reasons)),
            "latency": latencies(exp, per, events, detects, prevention_event, by_kind, started_at), "method": METHOD_VERSION}


def latencies(exp, per, events, detects, prevention_event, marks, started_at, uncertainty: float = 0.0) -> Dict[str, Any]:
    event_time = min((e["event_time"] for e in events), default=None)
    first_event = min(events, key=lambda e: e["event_time"], default=None)
    detect_time = min(detects, default=None)
    detect_event = min((p["first"] for p in per.values() if p["kind"] == "detection" and p["observed"]), key=lambda e: e["event_time"], default=None)
    times = {"validation_start": started_at, "event_generated": event_time, "telemetry_ingested": first_event["ingested_at"] if first_event else None, "rule_matched": detect_time,
             "alert_created": detect_time, "alert_ingested": detect_event["ingested_at"] if detect_event else None, "alert_delivered": marks.get("alert_delivered"),
             "acknowledged": marks.get("acknowledged"), "response_started": marks.get("response_started"), "response_completed": marks.get("response_completed"), "contained": marks.get("contained")}

    def diff(a: str, b: str) -> Dict[str, Any]:
        if times[a] is None or times[b] is None:
            return {"seconds": None, "unavailable": f"no {a if times[a] is None else b} timestamp", "formula": f"{b} - {a}"}
        return {"seconds": round(times[b] - times[a], 3), "formula": f"{b} - {a}"}
    return {"timestamps": times, "telemetry_ingestion": diff("event_generated", "telemetry_ingested"), "detection": diff("validation_start", "rule_matched"), "alert_delivery": diff("alert_created", "alert_delivered"),
            "time_to_acknowledge": diff("alert_created", "acknowledged"), "time_to_respond": diff("alert_created", "response_started"), "time_to_contain": diff("alert_created", "contained")}
