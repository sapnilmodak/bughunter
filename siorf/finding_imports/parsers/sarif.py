"""SARIF 2.1.0."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote

from ..models import ParseError, ParseResult
from ._common import (
    MAX_RAW, Collector, as_dict, as_list, find_cves, find_cwes, first_text, join_text, load_json,
    score, secret_needles, severity_from_score, strings, text,
)

_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_SECRET_TOOL = re.compile(r"gitleaks|trufflehog|secret", re.IGNORECASE)
_SECRET_RULE = re.compile(r"secret|credential|password|private[-_ ]?key|api[-_ ]?key|token", re.IGNORECASE)
_SECRET_CWES = {"CWE-259", "CWE-321", "CWE-798"}
_PLACEHOLDER = re.compile(r"\{([0-9]{1,2})\}")


def parse(data: bytes) -> ParseResult:
    document = load_json(data)
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise ParseError("Not a SARIF document: expected an object with a 'runs' array.")
    version = text(document.get("version"))
    if version != "2.1.0":
        raise ParseError("Only SARIF version 2.1.0 is supported.")
    names: Dict[str, None] = {}          # ordered and de-duplicated
    for run in document["runs"]:
        name = first_text(as_dict(as_dict(as_dict(run).get("tool")).get("driver")).get("name"))
        if name:
            names.setdefault(name[:100], None)
    collector = Collector("sarif", ", ".join(list(names)[:10]) or "SARIF")
    for run_number, run in enumerate(document["runs"], 1):
        if not isinstance(run, dict):
            collector.skip(f"Run {run_number} is not an object.")
            continue
        _parse_run(collector, run, run_number)
    return collector.finish()


def _parse_run(collector: Collector, run: Dict[str, Any], run_number: int) -> None:
    results = run.get("results")
    if results is None:
        return
    if not isinstance(results, list):
        collector.skip(f"Run {run_number}: 'results' is not an array.")
        return
    tool = as_dict(run.get("tool"))
    driver = as_dict(tool.get("driver"))
    tool_name = text(driver.get("name"))
    components = [driver] + [as_dict(item) for item in as_list(tool.get("extensions"))]
    rule_lists = [as_list(component.get("rules")) for component in components]
    by_id: Dict[str, Dict[str, Any]] = {}
    for rules in rule_lists:
        for rule in rules:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                by_id.setdefault(rule["id"], rule)
    artifacts = as_list(run.get("artifacts"))
    for number, result in enumerate(results, 1):
        if collector.full:
            collector.overflow(len(results) - number + 1)
            return
        if not isinstance(result, dict):
            collector.skip(f"Run {run_number}, result {number} is not an object.")
            continue
        try:
            _parse_result(collector, result, rule_lists, by_id, artifacts, tool_name)
        except Exception:  # one malformed entry must not lose the rest of the report
            collector.skip(f"Run {run_number}, result {number} could not be read.")


def _find_rule(result, rule_lists, by_id) -> Tuple[str, Dict[str, Any]]:
    reference = as_dict(result.get("rule"))
    rule_id = first_text(result.get("ruleId"), reference.get("id"))
    index = result.get("ruleIndex", reference.get("index"))
    component = as_dict(reference.get("toolComponent")).get("index")
    # rule_lists[0] is the driver; toolComponent.index counts within tool.extensions.
    slot = component + 1 if type(component) is int and component >= 0 else 0
    rule: Dict[str, Any] = {}
    if type(index) is int and index >= 0 and slot < len(rule_lists) and index < len(rule_lists[slot]):
        rule = as_dict(rule_lists[slot][index])
    if not rule and rule_id:
        # Hierarchical ids ("rule/sub") fall back to the parent rule.
        rule = by_id.get(rule_id) or by_id.get(rule_id.rsplit("/", 1)[0]) or {}
    return rule_id or text(rule.get("id")), rule


def _message(message: Any, rule: Dict[str, Any]) -> str:
    message = as_dict(message)
    template = text(message.get("text"))
    if not template:
        key = text(message.get("id"))
        template = text(as_dict(as_dict(rule.get("messageStrings")).get(key)).get("text"))
    template = template[:8000]
    arguments = [text(item)[:1000] for item in as_list(message.get("arguments"))[:100]]
    if not arguments:
        return template

    def substitute(match):
        index = int(match.group(1))
        return arguments[index] if index < len(arguments) else match.group(0)

    return _PLACEHOLDER.sub(substitute, template)


def _location(result, artifacts) -> Tuple[str, str, str, str]:
    """(target, target_kind, location, snippet) from the first usable location."""
    for entry in as_list(result.get("locations")):
        entry = as_dict(entry)
        physical = as_dict(entry.get("physicalLocation"))
        artifact = as_dict(physical.get("artifactLocation"))
        uri = text(artifact.get("uri"))
        index = artifact.get("index")
        if not uri and type(index) is int and 0 <= index < len(artifacts):
            uri = text(as_dict(as_dict(artifacts[index]).get("location")).get("uri"))
        region = as_dict(physical.get("region"))
        logical = [
            first_text(as_dict(item).get("fullyQualifiedName"), as_dict(item).get("name"))
            for item in as_list(entry.get("logicalLocations"))[:5]
        ]
        logical = [item for item in logical if item]
        parts = []
        for key, label in (("startLine", "line"), ("startColumn", "column")):
            if type(region.get(key)) is int:
                parts.append(f"{label} {text(region[key])}")
        snippet = text(as_dict(region.get("snippet")).get("text"))
        if uri:
            lowered = uri[:10].lower()
            if lowered.startswith(("http://", "https://")):
                kind = "url"
            else:
                kind = "file"
                if lowered.startswith("file://"):
                    uri = uri[7:]
                uri = unquote(uri[:MAX_RAW])
            return uri, kind, ", ".join(parts + logical[:1]), snippet
        if logical:
            return logical[0], "file", ", ".join(parts), snippet
    web = text(as_dict(result.get("webRequest")).get("target"))
    if web:
        return web, "url", "", ""
    return "", "file", "", ""


def _parse_result(collector, result, rule_lists, by_id, artifacts, tool_name) -> None:
    kind = text(result.get("kind")) or "fail"
    if kind in ("pass", "notApplicable"):
        collector.ignore("passed or not-applicable SARIF results")
        return
    suppressions = [as_dict(item) for item in as_list(result.get("suppressions"))]
    # A suppression without a status counts as accepted; any rejected/under-review one cancels it.
    if suppressions and all(item.get("status") in (None, "accepted") for item in suppressions):
        collector.ignore("suppressed SARIF results")
        return

    rule_id, rule = _find_rule(result, rule_lists, by_id)
    rule_props = as_dict(rule.get("properties"))
    result_props = as_dict(result.get("properties"))
    tags = strings(rule_props.get("tags"))[:100] + strings(result_props.get("tags"))[:100]

    severity = "unknown"
    numeric = score(result_props.get("security-severity", rule_props.get("security-severity")))
    if numeric is not None and numeric > 0:        # 0.0 is used by some tools for "no rating"
        severity = severity_from_score(numeric)
    else:
        level = text(result.get("level"))
        if not level and kind == "informational":
            level = "none"
        if not level and kind == "fail":
            level = text(as_dict(rule.get("defaultConfiguration")).get("level"))
        severity = _LEVELS.get(level, "unknown")

    taxa = []
    for item in as_list(result.get("taxa")):
        item = as_dict(item)
        if text(as_dict(item.get("toolComponent")).get("name")).upper() == "CWE":
            taxa.append(text(item.get("id")))
    for item in as_list(rule.get("relationships")):
        target_ref = as_dict(as_dict(item).get("target"))
        if text(as_dict(target_ref.get("toolComponent")).get("name")).upper() == "CWE":
            taxa.append(text(target_ref.get("id")))
    cwes = find_cwes(tags, strings(rule_props.get("cwe")))
    for extra in find_cwes(taxa, bare_numbers=True):
        if extra not in cwes:
            cwes.append(extra)

    target, target_kind, location, snippet = _location(result, artifacts)
    message = _message(result.get("message"), rule)
    short = text(as_dict(rule.get("shortDescription")).get("text"))
    full = text(as_dict(rule.get("fullDescription")).get("text"))
    help_text = first_text(as_dict(rule.get("help")).get("text"), as_dict(rule.get("help")).get("markdown"))

    needles: List[str] = []
    is_secret = bool(
        _SECRET_TOOL.search(tool_name)
        or _SECRET_RULE.search(rule_id[:500])
        or any(_SECRET_RULE.search(tag[:500]) for tag in tags)
        or _SECRET_CWES.intersection(cwes)
    )
    if is_secret:
        # The snippet and any "Match:" line carry the secret itself.
        needles = secret_needles(snippet)
        message = "\n".join(
            line for line in message.splitlines() if not line.strip().lower().startswith("match:")
        )
        snippet = ""

    title = first_text(short, rule.get("name"), message.strip().split("\n", 1)[0], rule_id)
    collector.add(
        title=title,
        severity=severity,
        target=target,
        target_kind=target_kind,
        rule_id=rule_id,
        description=join_text(message, full),
        remediation=help_text,
        cves=find_cves(rule_id, tags),
        cwes=cwes,
        location=location,
        evidence=snippet,
        secrets=needles,
    )
