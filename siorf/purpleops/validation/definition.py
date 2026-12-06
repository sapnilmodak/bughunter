"""Scenario definition: what an analyst (or an approved external module) does, and exactly what the defences are expected to show. The platform executes no offensive action: `manual_action` is
performed by an authorized person following their own approved procedure, `recorded_telemetry` evaluates data already captured in a controlled environment, `external_module` cites an execution
that either already happened elsewhere (no `module_ref`: the caller supplies an existing Phase 4C `module_result_id`, unchanged, synthetic/recorded behaviour) or - when the scenario names a
`module_ref` - is actually run by the Phase 4D execution engine at validation start time (see `siorf.purpleops.execution.engine`); `passive_observation` only waits for events that normal
operation should produce (the one method that may run unattended)."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import _err
from siorf.purpleops.rules.engines import TECH
from siorf.purpleops.telemetry.normalize import CATEGORIES, SEVERITIES
from siorf.validation.manifest import MODULE_ID_RE, VERSION_RE

SCENARIO_CATEGORIES = ("authentication_telemetry", "account_lifecycle", "identity_policy", "endpoint_telemetry", "network_monitoring", "dns_monitoring", "firewall_policy", "cloud_audit_logging",
                       "application_logging", "alert_routing", "detection_rule_matching", "incident_response", "control_health")
METHODS = ("manual_action", "recorded_telemetry", "external_module", "passive_observation")
MATCH_FIELDS = ("event_type", "rule_ref", "severity", "outcome", "host", "user_name", "src_ip", "dst_ip", "process_name", "source_id", "control_id")
RAW_FIELD = re.compile(r"^raw\.[A-Za-z0-9_@.-]{1,120}$")
RESPONSE_ACTIONS = ("acknowledged", "response_started", "response_completed", "contained")


def _module_ref(v: Any) -> Optional[Dict[str, str]]:
    """`{"module_id": ..., "module_version": ...}` (version optional: the highest ACTIVE one is resolved at run time). Format only - whether the module exists, is approved
    and is active is re-checked with the database at scenario creation and again at every execution (modules can be revoked after a scenario links them)."""
    if v is None:
        return None
    if not isinstance(v, dict) or set(v) - {"module_id", "module_version"} or "module_id" not in v:
        raise _err("module_ref must be an object with module_id and optionally module_version", 422)
    mid = str(v["module_id"])
    if not MODULE_ID_RE.match(mid):
        raise _err("module_ref.module_id is not a valid Phase 4C module id", 422)
    ver = v.get("module_version")
    if ver is not None and not VERSION_RE.match(str(ver)):
        raise _err("module_ref.module_version is not a valid semantic version", 422)
    return {"module_id": mid, "module_version": str(ver) if ver is not None else None}


def _strings(v: Any, name: str, limit: int = 30) -> List[str]:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > limit or not all(isinstance(x, str) for x in v):
        raise _err(f"{name} must be a list of at most {limit} strings", 422)
    return [x.strip()[:500] for x in v if x.strip()]


def _match(m: Any, where: str) -> Dict[str, str]:
    if m is None:
        return {}
    if not isinstance(m, dict) or len(m) > 15:
        raise _err(f"{where}.match must be an object with at most 15 fields", 422)
    out = {}
    for k, v in m.items():
        if k not in MATCH_FIELDS and not RAW_FIELD.match(str(k)):
            raise _err(f"{where}.match field '{k}' is not supported (use {list(MATCH_FIELDS)} or raw.<path>)", 422)
        if not isinstance(v, (str, int, float, bool)) or str(v) == "" or len(str(v)) > 500 or str(v).strip("*") == "":
            raise _err(f"{where}.match.{k} needs a specific value (a bare wildcard matches anything and proves nothing)", 422)
        out[str(k)] = str(v)
    return out


def _number(v: Any, name: str, lo: float, hi: float, default: Any = None) -> Any:
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise _err(f"{name} must be a number from {lo} to {hi}", 422)
    return v


def clean_definition(d: Any) -> Dict[str, Any]:
    if not isinstance(d, dict):
        raise _err("definition must be an object", 422)
    allowed = {"attack_techniques", "required_asset_types", "required_telemetry", "required_control_categories", "preconditions", "method", "expected", "timeout_s", "cleanup", "evidence_requirements",
               "non_destructive", "module_ref"}
    if set(d) - allowed:
        raise _err(f"unknown definition fields: {sorted(set(d) - allowed)}", 422)
    if d.get("non_destructive") is not True:
        raise _err("a scenario must be declared non_destructive: true; destructive scenarios are not accepted", 422)
    techs = _strings(d.get("attack_techniques"), "attack_techniques")
    if any(not TECH.match(t) for t in techs):
        raise _err("attack_techniques must look like T1234 or T1234.001", 422)
    method = d.get("method") or {}
    if not isinstance(method, dict) or method.get("kind") not in METHODS or not str(method.get("instructions") or "").strip():
        raise _err(f"method needs a kind ({list(METHODS)}) and instructions", 422)
    module_ref = _module_ref(d.get("module_ref"))
    if module_ref and method["kind"] != "external_module":
        raise _err("module_ref is only accepted on an external_module scenario", 422)
    exp = d.get("expected") or {}
    if not isinstance(exp, dict) or set(exp) - {"events", "detections", "prevention", "response", "max_detection_latency_s"}:
        raise _err("expected may contain events, detections, prevention, response, max_detection_latency_s", 422)
    ids: set = set()

    def item_id(x: Dict[str, Any], where: str) -> str:
        i = str(x.get("id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", i) or i in ids:
            raise _err(f"{where} needs a unique id", 422)
        ids.add(i)
        return i
    events, detections = [], []
    for x in exp.get("events") or []:
        i = item_id(x, "each expected event")
        if x.get("category") not in CATEGORIES:
            raise _err(f"expected event {i}: category must be one of {list(CATEGORIES)}", 422)
        events.append({"id": i, "category": x["category"], "match": _match(x.get("match"), i), "description": str(x.get("description") or "")[:500]})
    for x in exp.get("detections") or []:
        i = item_id(x, "each expected detection")
        det = {"id": i, "rule_id": x.get("rule_id"), "external_rule_id": x.get("external_rule_id"), "match": _match(x.get("match"), i), "destination": str(x.get("destination") or "")[:200] or None,
               "min_severity": x.get("min_severity")}
        if det["min_severity"] and det["min_severity"] not in SEVERITIES:
            raise _err(f"expected detection {i}: invalid min_severity", 422)
        if not (det["rule_id"] or det["external_rule_id"] or det["match"].get("rule_ref")):
            raise _err(f"expected detection {i} must name the rule (rule_id, external_rule_id or match.rule_ref)", 422)
        detections.append(det)
    prevention = exp.get("prevention")
    if prevention is not None:
        m = _match(prevention.get("match"), "prevention")
        if prevention.get("category") not in CATEGORIES or not m:
            raise _err("expected prevention needs a category and a specific match identifying the control decision", 422)
        prevention = {"id": "prevention", "category": prevention["category"], "match": {k: v for k, v in m.items() if k != "outcome"}}
        if not prevention["match"]:
            raise _err("expected prevention must match more than the outcome", 422)
    response = exp.get("response")
    if response is not None:
        actions = _strings(response.get("actions"), "response.actions", 4)
        if not actions or set(actions) - set(RESPONSE_ACTIONS):
            raise _err(f"expected response actions must be from {list(RESPONSE_ACTIONS)}", 422)
        response = {"actions": actions, "max_minutes": _number(response.get("max_minutes"), "response.max_minutes", 1, 10080, 60)}
    if not (events or detections or prevention or response):
        raise _err("a scenario must expect at least one observable outcome", 422)
    controls = _strings(d.get("required_control_categories"), "required_control_categories")
    return {"attack_techniques": techs, "required_asset_types": _strings(d.get("required_asset_types"), "required_asset_types"), "required_telemetry": _strings(d.get("required_telemetry"), "required_telemetry"),
            "required_control_categories": controls, "preconditions": _strings(d.get("preconditions"), "preconditions"), "method": {"kind": method["kind"], "instructions": str(method["instructions"])[:4000]},
            "expected": {"events": events, "detections": detections, "prevention": prevention, "response": response,
                         "max_detection_latency_s": _number(exp.get("max_detection_latency_s"), "max_detection_latency_s", 1, 7 * 86400)},
            "timeout_s": _number(d.get("timeout_s"), "timeout_s", 30, 7 * 86400, 900), "cleanup": _strings(d.get("cleanup"), "cleanup"), "evidence_requirements": _strings(d.get("evidence_requirements"), "evidence_requirements"),
            "non_destructive": True, "module_ref": module_ref}
