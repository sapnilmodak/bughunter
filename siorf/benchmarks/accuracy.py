"""Scanner accuracy benchmark and false-positive reduction helpers.

The functions in this module are intentionally deterministic and offline:
given a benchmark fixture with expected findings and scanner output, they
produce precision/recall/F1 metrics plus an evidence-quality breakdown that
can be used as a CI gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse
import json
import math


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SUPPRESSED_STATUSES = {"accepted-risk", "accepted_risk", "false-positive", "false_positive", "fixed", "verified"}
CONFIDENCE_ORDER = {"weak": 0, "probable": 1, "confirmed": 2}
VULNERABILITY_ALIASES = {
    "bola": "bola_idor",
    "broken_object_level_authorization": "bola_idor",
    "idor": "bola_idor",
    "reflected_cross_site_scripting": "reflected_xss",
    "cross_site_scripting_reflected": "reflected_xss",
    "cross_site_scripting": "reflected_xss",
    "xss_reflected": "reflected_xss",
    "xss": "reflected_xss",
    "sqli": "sql_injection",
    "sql_error": "sql_injection",
    "sql_injection_error": "sql_injection",
    "directory_traversal": "path_traversal",
    "file_path_traversal": "path_traversal",
    "rce": "command_injection",
    "remote_command_execution": "command_injection",
    "os_command_injection": "command_injection",
    "weak_password": "weak_credentials",
    "default_password": "weak_credentials",
}


@dataclass(frozen=True)
class EvidenceAssessment:
    tier: str
    score: float
    reasons: Tuple[str, ...]


@dataclass(frozen=True)
class BenchmarkGate:
    min_precision: float = 0.90
    min_recall: float = 0.80
    min_f1: float = 0.84
    max_false_positive_rate: float = 0.10
    min_evidence_tier: str = "probable"


def load_benchmark(path: str | Path) -> Dict[str, Any]:
    benchmark_path = Path(path)
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    return hydrate_benchmark(benchmark, base_dir=benchmark_path.parent)


def hydrate_benchmark(benchmark: Dict[str, Any], *, base_dir: str | Path) -> Dict[str, Any]:
    """Resolve per-case scanner export files into benchmark findings."""
    hydrated = dict(benchmark)
    cases = []
    for raw_case in benchmark.get("cases") or []:
        case = dict(raw_case)
        findings = list(case.get("findings") or [])
        export_paths = case.get("findings_path") or case.get("findings_paths") or []
        if isinstance(export_paths, (str, Path)):
            export_paths = [export_paths]
        for export_path in export_paths:
            loaded = load_findings_export(Path(base_dir) / str(export_path), case_id=case.get("case_id"))
            findings.extend(loaded)
        case["findings"] = findings
        cases.append(case)
    hydrated["cases"] = cases
    return hydrated


def load_findings_export(path: str | Path, *, case_id: str | None = None) -> List[Dict[str, Any]]:
    """Load common scanner export shapes and normalize them into findings.

    Supported shapes:
    - SIORF/native JSON: `{"findings": [...]}`
    - Benchmark JSON: `{"cases": [{"case_id": "...", "findings": [...]}]}`
    - SARIF 2.1.0: `{"runs": [{"results": [...]}]}`
    - GitLab SAST: `{"vulnerabilities": [...]}`
    - Raw list of finding dictionaries
    """
    export_path = Path(path)
    data = json.loads(export_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [_normalize_export_finding(item) for item in data if isinstance(item, dict)]
    if not isinstance(data, dict):
        raise ValueError(f"unsupported findings export shape in {export_path}")

    if isinstance(data.get("cases"), list):
        findings: List[Dict[str, Any]] = []
        for case in data["cases"]:
            if not isinstance(case, dict):
                continue
            if case_id and str(case.get("case_id")) != str(case_id):
                continue
            findings.extend(_normalize_export_finding(item) for item in case.get("findings") or [] if isinstance(item, dict))
        return findings
    if isinstance(data.get("findings"), list):
        return [_normalize_export_finding(item) for item in data["findings"] if isinstance(item, dict)]
    if isinstance(data.get("runs"), list):
        return _load_sarif_findings(data)
    if isinstance(data.get("vulnerabilities"), list):
        return [_normalize_gitlab_finding(item) for item in data["vulnerabilities"] if isinstance(item, dict)]
    return []


def evaluate_benchmark(
    benchmark: Dict[str, Any],
    *,
    gate: BenchmarkGate | None = None,
) -> Dict[str, Any]:
    gate = gate or BenchmarkGate()
    cases = benchmark.get("cases") or []
    if not isinstance(cases, list):
        raise ValueError("benchmark.cases must be a list")

    summaries: List[Dict[str, Any]] = []
    totals = {
        "true_positive": 0,
        "false_positive": 0,
        "false_negative": 0,
        "allowed_false_positive": 0,
        "weak_suppressed": 0,
        "lifecycle_suppressed": 0,
        "severity_checked": 0,
        "severity_matched": 0,
    }

    for case in cases:
        summary = evaluate_case(case, min_evidence_tier=gate.min_evidence_tier)
        summaries.append(summary)
        for key in totals:
            totals[key] += int(summary["counts"].get(key, 0))

    metrics = _metrics(totals)
    result = {
        "benchmark_name": benchmark.get("name", "scanner-accuracy-benchmark"),
        "benchmark_version": benchmark.get("version", "0"),
        "case_count": len(cases),
        "gate": gate.__dict__,
        "counts": totals,
        "metrics": metrics,
        "passed": passes_gate(metrics, gate),
        "cases": summaries,
    }
    return result


def evaluate_case(case: Dict[str, Any], *, min_evidence_tier: str = "probable") -> Dict[str, Any]:
    case_id = str(case.get("case_id") or case.get("id") or "case")
    expected = case.get("expected") or []
    findings = case.get("findings") or []
    allowed = {finding_signature(item) for item in case.get("allowed_false_positives") or []}
    expected_by_sig = {finding_signature(item): item for item in expected}

    predictions: Dict[str, Dict[str, Any]] = {}
    weak_suppressed: List[Dict[str, Any]] = []
    lifecycle_suppressed: List[Dict[str, Any]] = []

    for finding in findings:
        status = _status(finding)
        if status in SUPPRESSED_STATUSES:
            lifecycle_suppressed.append(_finding_summary(finding, "lifecycle_suppressed"))
            continue

        assessment = assess_evidence(finding)
        if CONFIDENCE_ORDER[assessment.tier] < CONFIDENCE_ORDER[min_evidence_tier]:
            weak_suppressed.append(_finding_summary(finding, "weak_evidence", assessment))
            continue

        signature = finding_signature(finding)
        existing = predictions.get(signature)
        if existing is None or _confidence_number(finding) > _confidence_number(existing):
            predictions[signature] = finding

    predicted_sigs = set(predictions)
    expected_sigs = set(expected_by_sig)
    true_positive = predicted_sigs & expected_sigs
    missing = expected_sigs - predicted_sigs
    extra = predicted_sigs - expected_sigs
    allowed_extra = extra & allowed
    false_positive = extra - allowed

    severity_checked = 0
    severity_matched = 0
    for signature in true_positive:
        expected_sev = _severity(expected_by_sig[signature])
        actual_sev = _severity(predictions[signature])
        if expected_sev:
            severity_checked += 1
            if actual_sev == expected_sev:
                severity_matched += 1

    counts = {
        "true_positive": len(true_positive),
        "false_positive": len(false_positive),
        "false_negative": len(missing),
        "allowed_false_positive": len(allowed_extra),
        "weak_suppressed": len(weak_suppressed),
        "lifecycle_suppressed": len(lifecycle_suppressed),
        "severity_checked": severity_checked,
        "severity_matched": severity_matched,
    }

    return {
        "case_id": case_id,
        "counts": counts,
        "metrics": _metrics(counts),
        "true_positives": sorted(true_positive),
        "false_positives": [_finding_summary(predictions[sig], "false_positive") for sig in sorted(false_positive)],
        "false_negatives": sorted(missing),
        "allowed_false_positives": sorted(allowed_extra),
        "weak_suppressed": weak_suppressed,
        "lifecycle_suppressed": lifecycle_suppressed,
    }


def passes_gate(metrics: Dict[str, float], gate: BenchmarkGate) -> bool:
    return (
        metrics["precision"] >= gate.min_precision
        and metrics["recall"] >= gate.min_recall
        and metrics["f1"] >= gate.min_f1
        and metrics["false_positive_rate"] <= gate.max_false_positive_rate
    )


def assess_evidence(finding: Dict[str, Any]) -> EvidenceAssessment:
    evidence = _merged_evidence(finding)
    reasons: List[str] = []
    score = 0.0

    explicit_tier = str(evidence.get("confidence_tier") or evidence.get("verification_tier") or "").lower()
    if explicit_tier in {"behavioral", "confirmed", "exploit_verified", "validated"}:
        score += 0.75
        reasons.append(f"explicit:{explicit_tier}")
    elif explicit_tier in {"differential", "multi_metric", "probable"}:
        score += 0.55
        reasons.append(f"explicit:{explicit_tier}")
    elif explicit_tier in {"keyword_match", "static_pattern", "heuristic", "weak"}:
        score += 0.15
        reasons.append(f"explicit:{explicit_tier}")

    metrics = finding.get("metrics") if isinstance(finding.get("metrics"), dict) else {}
    differential = _max_float(
        evidence.get("differential_gap"),
        evidence.get("structural_diff"),
        metrics.get("structural_diff"),
    )
    reflection = _max_float(evidence.get("reflection_score"), metrics.get("reflection"))
    signature = _max_float(evidence.get("signature_score"), metrics.get("signature"))
    timing = _max_float(evidence.get("timing_score"), metrics.get("timing"))

    if evidence.get("exploit_verified") or finding.get("exploit_verified"):
        score += 0.45
        reasons.append("exploit_verified")
    if evidence.get("request_replayed") or evidence.get("status_changed") or evidence.get("state_changed"):
        score += 0.25
        reasons.append("behavioral_change")
    if differential >= 0.35:
        score += 0.25
        reasons.append("differential_gap")
    if reflection >= 0.60:
        score += 0.22
        reasons.append("payload_reflection")
    if signature >= 0.70:
        score += 0.18
        reasons.append("signature_match")
    if timing >= 0.60:
        score += 0.18
        reasons.append("timing_signal")

    confidence = _confidence_number(finding)
    if confidence >= 0.85:
        score += 0.15
        reasons.append("high_scanner_confidence")
    elif confidence >= 0.65:
        score += 0.08
        reasons.append("medium_scanner_confidence")

    response_text = " ".join(str(finding.get(key) or "").lower() for key in ("response_text", "body", "description"))
    if any(marker in response_text for marker in ("404 not found", "403 forbidden", "connection refused")):
        score -= 0.30
        reasons.append("generic_error_page")
    if explicit_tier in {"keyword_match", "static_pattern", "heuristic", "weak"} and len(reasons) <= 2:
        score -= 0.10
        reasons.append("single_weak_signal")

    score = max(0.0, min(1.0, score))
    if score >= 0.75:
        tier = "confirmed"
    elif score >= 0.40:
        tier = "probable"
    else:
        tier = "weak"
    return EvidenceAssessment(tier=tier, score=round(score, 3), reasons=tuple(reasons or ["no_positive_evidence"]))


def finding_signature(finding: Dict[str, Any]) -> str:
    vuln = _canonical_vulnerability(finding)
    endpoint = _canonical_endpoint(finding.get("endpoint") or finding.get("url") or finding.get("target") or "")
    parameter = _canonical_parameter(finding)
    return "|".join([vuln, endpoint, parameter])


def _metrics(counts: Dict[str, int]) -> Dict[str, float]:
    tp = counts.get("true_positive", 0)
    fp = counts.get("false_positive", 0)
    fn = counts.get("false_negative", 0)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(_ratio(fp, tp + fp), 4),
        "severity_accuracy": round(_ratio(counts.get("severity_matched", 0), counts.get("severity_checked", 0)), 4),
    }


def _finding_summary(
    finding: Dict[str, Any],
    reason: str,
    assessment: EvidenceAssessment | None = None,
) -> Dict[str, Any]:
    assessment = assessment or assess_evidence(finding)
    return {
        "signature": finding_signature(finding),
        "title": finding.get("title") or finding.get("vulnerability") or finding.get("type"),
        "severity": _severity(finding),
        "confidence": _confidence_number(finding),
        "evidence_tier": assessment.tier,
        "evidence_score": assessment.score,
        "reason": reason,
        "evidence_reasons": list(assessment.reasons),
    }


def _canonical_vulnerability(finding: Dict[str, Any]) -> str:
    raw = finding.get("vulnerability") or finding.get("type") or finding.get("rule_id") or finding.get("id") or "unknown"
    normalized = str(raw).strip().lower().replace("-", "_").replace(" ", "_").replace(".", "_")
    return VULNERABILITY_ALIASES.get(normalized, normalized)


def _canonical_endpoint(raw: Any) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    parsed = urlparse(value)
    path = parsed.path if parsed.scheme or parsed.netloc else value.split("?", 1)[0]
    path = "/" + path.lstrip("/")
    return path.rstrip("/") or "/"


def _canonical_parameter(finding: Dict[str, Any]) -> str:
    raw = finding.get("parameter") or finding.get("param") or finding.get("field") or finding.get("input")
    if raw:
        return str(raw).strip().lower()
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    raw = evidence.get("parameter") or evidence.get("param") or evidence.get("field")
    return str(raw or "").strip().lower()


def _merged_evidence(finding: Dict[str, Any]) -> Dict[str, Any]:
    evidence: Dict[str, Any] = {}
    raw_evidence = finding.get("evidence")
    if isinstance(raw_evidence, dict):
        evidence.update(raw_evidence)
    validation = finding.get("exploit_validation")
    if isinstance(validation, dict):
        raw_validation_evidence = validation.get("evidence")
        if isinstance(raw_validation_evidence, dict):
            evidence.update(raw_validation_evidence)
        for key in ("verified", "exploit_verified", "confidence_tier", "differential_gap", "reflection_score"):
            if key in validation and key not in evidence:
                evidence[key] = validation[key]
    verification = finding.get("verification")
    if isinstance(verification, dict):
        for key, value in verification.items():
            evidence.setdefault(key, value)
    return evidence


def _confidence_number(finding: Dict[str, Any]) -> float:
    value = finding.get("confidence")
    if isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(value)))
    labels = {"none": 0.0, "low": 0.25, "medium": 0.55, "high": 0.8, "critical": 0.95}
    return labels.get(str(value or "").strip().lower(), 0.0)


def _severity(finding: Dict[str, Any]) -> str:
    severity = str(finding.get("severity") or "").strip().lower()
    return severity if severity in SEVERITY_ORDER else ""


def _status(finding: Dict[str, Any]) -> str:
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    return str(lifecycle.get("status") or finding.get("status") or "open").strip().lower()


def _ratio(numerator: float, denominator: float) -> float:
    if denominator == 0:
        return 1.0
    value = numerator / denominator
    return 0.0 if math.isnan(value) else value


def _max_float(*values: Any) -> float:
    parsed: List[float] = []
    for value in values:
        try:
            parsed.append(float(value))
        except (TypeError, ValueError):
            continue
    return max(parsed) if parsed else 0.0


def _normalize_export_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    normalized = dict(finding)
    if "vulnerability" not in normalized:
        normalized["vulnerability"] = normalized.get("type") or normalized.get("rule_id") or normalized.get("id")
    if "endpoint" not in normalized:
        normalized["endpoint"] = normalized.get("url") or normalized.get("target") or normalized.get("location")
    if "parameter" not in normalized:
        evidence = normalized.get("evidence") if isinstance(normalized.get("evidence"), dict) else {}
        normalized["parameter"] = normalized.get("param") or normalized.get("field") or evidence.get("parameter")
    return normalized


def _load_sarif_findings(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            properties = result.get("properties") if isinstance(result.get("properties"), dict) else {}
            location = _sarif_location(result)
            finding = {
                "vulnerability": properties.get("vulnerability") or result.get("ruleId"),
                "title": _sarif_message(result),
                "endpoint": properties.get("endpoint") or location,
                "parameter": properties.get("parameter"),
                "severity": properties.get("severity") or _sarif_severity(result.get("level")),
                "confidence": properties.get("confidence", 0.8),
                "evidence": properties.get("evidence") if isinstance(properties.get("evidence"), dict) else {
                    "confidence_tier": properties.get("confidence_tier", "probable")
                },
            }
            findings.append(_normalize_export_finding(finding))
    return findings


def _normalize_gitlab_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    location = finding.get("location") if isinstance(finding.get("location"), dict) else {}
    identifiers = finding.get("identifiers") if isinstance(finding.get("identifiers"), list) else []
    identifier = next((item for item in identifiers if isinstance(item, dict) and item.get("value")), {})
    normalized = {
        "vulnerability": finding.get("vulnerability") or finding.get("category") or identifier.get("value") or finding.get("id"),
        "title": finding.get("name") or finding.get("message"),
        "endpoint": finding.get("endpoint") or location.get("url") or location.get("file"),
        "parameter": finding.get("parameter") or location.get("param"),
        "severity": str(finding.get("severity") or "").lower(),
        "confidence": finding.get("confidence", 0.8),
        "evidence": finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {"confidence_tier": "probable"},
    }
    return _normalize_export_finding(normalized)


def _sarif_location(result: Dict[str, Any]) -> str:
    locations = result.get("locations") if isinstance(result.get("locations"), list) else []
    for location in locations:
        physical = location.get("physicalLocation") if isinstance(location, dict) else {}
        artifact = physical.get("artifactLocation") if isinstance(physical, dict) else {}
        uri = artifact.get("uri") if isinstance(artifact, dict) else None
        if uri:
            return str(uri)
    return ""


def _sarif_message(result: Dict[str, Any]) -> str:
    message = result.get("message") if isinstance(result.get("message"), dict) else {}
    return str(message.get("text") or result.get("ruleId") or "finding")


def _sarif_severity(level: Any) -> str:
    return {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "none": "info",
    }.get(str(level or "").lower(), "medium")
