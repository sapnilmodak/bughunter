"""Common proof schema and redaction helpers for findings.

The functions here are deliberately pure and JSON-compatible. They can be used
from API response normalization, scanner engines, reports, and export paths
without creating storage migrations because findings are persisted as JSON.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from typing import Any, Dict, List, Optional

from siorf.finding_validation.transport_evidence import assess_transport


SENSITIVE_HEADER_NAMES = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "proxy-authorization",
}

SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|refresh[_-]?token|private[_-]?key)",
    re.IGNORECASE,
)


def stable_finding_id(finding: Dict[str, Any], scan_id: Optional[str] = None, index: Optional[int] = None) -> str:
    if scan_id is not None and index is not None:
        return f"{scan_id}_{index}"
    payload = {
        "vulnerability": finding.get("vulnerability", finding.get("type", "")),
        "endpoint": finding.get("endpoint", finding.get("file", "")),
        "method": finding.get("method", ""),
        "parameter": finding.get("parameter", ""),
        "rule_id": finding.get("rule_id") or (finding.get("evidence") or {}).get("rule_id")
        if isinstance(finding.get("evidence"), dict)
        else None,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def redact_value(key: str, value: Any) -> Any:
    if SENSITIVE_KEY_RE.search(str(key)):
        return "[REDACTED]"
    if isinstance(value, str):
        if len(value) > 4096:
            return value[:4096] + "...[TRUNCATED]"
        return value
    return value


def redact_dict(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: Dict[str, Any] = {}
        for key, nested in value.items():
            key_text = str(key)
            if key_text.lower() in SENSITIVE_HEADER_NAMES or SENSITIVE_KEY_RE.search(key_text):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = redact_dict(nested)
        return redacted
    if isinstance(value, list):
        return [redact_dict(item) for item in value[:100]]
    return redact_value("", value)


def normalize_request(request: Any, finding: Dict[str, Any]) -> Dict[str, Any]:
    req = request if isinstance(request, dict) else {}
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    return {
        "method": str(req.get("method") or finding.get("method") or "GET").upper(),
        "url": req.get("url") or finding.get("endpoint") or "",
        "headers": redact_dict(headers),
        "parameter": req.get("parameter") or finding.get("parameter"),
        "payload": redact_value("payload", req.get("payload") or finding.get("payload")),
        "body": redact_dict(req.get("body") or req.get("json") or req.get("json_body")),
    }


def normalize_response(response: Any, finding: Dict[str, Any]) -> Dict[str, Any]:
    resp = response if isinstance(response, dict) else {}
    test_results = finding.get("test_results") if isinstance(finding.get("test_results"), dict) else {}
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    evidence_headers = evidence.get("headers") if isinstance(evidence.get("headers"), dict) else {}
    body = (
        resp.get("body")
        or test_results.get("response_text")
        or test_results.get("body")
        or finding.get("response_text")
        or evidence.get("body_sample")
    )
    return {
        # evidence["status_code"] is the key convention most attack-engine
        # detectors use (content_spoofing_engine, ddos_bypass_engine,
        # security_misconfig_engine) - without it, every finding from those
        # engines silently loses its captured response here even though the
        # engine made a real request and had a real status code in hand.
        "status_code": (
            resp.get("status_code")
            or test_results.get("status_code")
            or evidence.get("response_status")
            or evidence.get("status_code")
        ),
        "headers": redact_dict(headers or test_results.get("response_headers") or evidence_headers or {}),
        "body": redact_value("body", body),
    }


def infer_evidence_type(finding: Dict[str, Any]) -> str:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    if evidence.get("screenshot") or evidence.get("screenshot_path"):
        return "screenshot"
    if finding.get("file") or evidence.get("file") or evidence.get("manifest_file"):
        return "code_location" if finding.get("rule_id") or evidence.get("rule_id") else "package_cve"
    if evidence.get("trace") or evidence.get("registers") or evidence.get("crash"):
        return "binary_trace"
    if finding.get("request") or finding.get("response") or finding.get("endpoint"):
        return "request_response"
    return "request_response"


def validation_level_for(finding: Dict[str, Any], evidence_type: str) -> str:
    exploit_validation = finding.get("exploit_validation")
    if isinstance(exploit_validation, dict) and exploit_validation.get("confirmed"):
        return "exploit-confirmed"
    if finding.get("poc_verified") is True:
        return "exploit-confirmed"
    if evidence_type in {"request_response", "screenshot", "replay"}:
        return "active-safe"
    return "passive"


def confidence_label(finding: Dict[str, Any]) -> str:
    confidence = finding.get("confidence", "medium")
    if isinstance(confidence, (int, float)):
        if confidence >= 0.75:
            return "high"
        if confidence >= 0.45:
            return "medium"
        return "low"
    label = str(confidence or "medium").lower()
    return label if label in {"high", "medium", "low"} else "medium"


def waf_signal_for(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Read a WAF/rate-limit signal previously attached by an active-testing
    engine (e.g. WAFFingerprinter.fingerprint()/is_rate_limited() output
    stored under finding.evidence). Returns None if no signal was captured."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    waf_fingerprint = evidence.get("waf_fingerprint")
    rate_limited = evidence.get("rate_limited")
    if waf_fingerprint is None and rate_limited is None:
        return None
    fingerprint = waf_fingerprint if isinstance(waf_fingerprint, dict) else {}
    return {
        "waf_detected": bool(fingerprint.get("waf_vendor")),
        "waf_vendor": fingerprint.get("waf_vendor"),
        "rate_limited": bool(rate_limited),
        "blocked_probe_count": fingerprint.get("blocked_probe_count", 0),
    }


def automated_validation_signal_for(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Read the VERIFIED/LIKELY/NOT_VERIFIED signal previously produced by
    finding_validation.engine.validate_finding(), if a caller attached it
    onto finding["automated_validation"]. Returns None if absent."""
    validation = finding.get("automated_validation")
    if not isinstance(validation, dict) or "status" not in validation:
        return None
    return {
        "status": validation.get("status"),
        "reasons": validation.get("reasons") or [],
    }


def check_did_not_run(finding: Dict[str, Any]) -> bool:
    """True for "target unreachable" style records: an error was captured and no response was."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    name = str(finding.get("vulnerability") or finding.get("title") or finding.get("type") or "")
    return bool(evidence.get("error")) and bool(
        re.search(r"(failed|not reachable|unreachable|timed? ?out)", name, re.IGNORECASE)
    )


def proof_status(
    proof: Dict[str, Any],
    *,
    waf_signal: Optional[Dict[str, Any]] = None,
    automated_validation: Optional[Dict[str, Any]] = None,
) -> str:
    # Highest-precedence override: a WAF/rate-limit signal on the probes that
    # produced this evidence means the response can't be trusted at face
    # value, regardless of how strong the other signals look.
    if waf_signal and (waf_signal.get("waf_detected") or waf_signal.get("rate_limited")):
        return "needs_analyst_review"

    if proof.get("validation_level") == "exploit-confirmed":
        return "validated"

    weak_confidence_validated = (
        proof.get("confidence") == "high"
        and proof.get("evidence_type") in {"request_response", "screenshot", "package_cve"}
    )
    if automated_validation:
        av_status = automated_validation.get("status")
        if av_status == "VERIFIED" and proof.get("evidence_type") in {"request_response", "screenshot", "package_cve"}:
            return "validated"
        if av_status == "NOT_VERIFIED" and weak_confidence_validated:
            # The independently-corroborated replay found insufficient
            # evidence - don't let a bare confidence score alone call this validated.
            return "needs_analyst_review"

    if weak_confidence_validated:
        return "validated"
    if proof.get("evidence_type") == "code_location":
        return "needs_analyst_review"
    return "informational"


def build_proof(
    finding: Dict[str, Any],
    *,
    scan_id: Optional[str] = None,
    index: Optional[int] = None,
    request: Any = None,
    response: Any = None,
    waf_signal: Optional[Dict[str, Any]] = None,
    automated_validation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    existing = finding.get("proof") if isinstance(finding.get("proof"), dict) else {}
    lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
    evidence_type = existing.get("evidence_type") or infer_evidence_type(finding)
    waf_signal = waf_signal if waf_signal is not None else waf_signal_for(finding)
    automated_validation = (
        automated_validation if automated_validation is not None else automated_validation_signal_for(finding)
    )
    proof = {
        "finding_id": existing.get("finding_id") or stable_finding_id(finding, scan_id, index),
        "evidence_type": evidence_type,
        "confidence": existing.get("confidence") or confidence_label(finding),
        "validation_level": existing.get("validation_level") or validation_level_for(finding, evidence_type),
        "replay_steps": existing.get("replay_steps") if isinstance(existing.get("replay_steps"), list) else [],
        "redacted_request": existing.get("redacted_request") or normalize_request(request or finding.get("request"), finding),
        "redacted_response": existing.get("redacted_response") or normalize_response(response or finding.get("response"), finding),
        "why_this_is_real": existing.get("why_this_is_real") or explain_real_signal(finding, evidence_type),
        "why_this_is_not_noise": existing.get("why_this_is_not_noise") or explain_noise_control(finding, evidence_type),
        "false_positive_reason": existing.get("false_positive_reason") or lifecycle.get("false_positive_reason"),
        "retest_history": (
            existing.get("retest_history")
            if isinstance(existing.get("retest_history"), list)
            else lifecycle.get("retest_history", [])
            if isinstance(lifecycle.get("retest_history"), list)
            else []
        ),
        "waf_signal": waf_signal,
        "automated_validation": automated_validation,
        "generated_at": existing.get("generated_at") or time.time(),
    }
    proof["status"] = proof_status(proof, waf_signal=waf_signal, automated_validation=automated_validation)
    assessment = assess_transport(finding, response)
    if assessment:
        captured = assessment["source"] in {"HTTP response", "HTTPS response", "TLS scanner observation"}
        if scan_id is not None and index is not None:
            proof["finding_id"] = stable_finding_id(finding, scan_id, index)
        proof.update(
            assessment=assessment,
            status="validated" if assessment["status"] == "evidence_confirmed" else "needs_analyst_review",
            validation_level="active-safe" if captured else "passive",
            why_this_is_real=assessment["summary"],
            why_this_is_not_noise=assessment["next_step"],
        )
        return proof
    if check_did_not_run(finding) and proof["validation_level"] != "exploit-confirmed":
        proof["status"] = "informational"
        proof["why_this_is_real"] = "The check did not complete, so nothing about the target's security was observed."
    return proof


def attach_proof(finding: Dict[str, Any], *, scan_id: Optional[str] = None, index: Optional[int] = None) -> Dict[str, Any]:
    enriched = copy.deepcopy(finding)
    enriched["proof"] = build_proof(enriched, scan_id=scan_id, index=index)
    return enriched


def build_replay_bundle(finding: Dict[str, Any], *, scan_id: str, index: int) -> Dict[str, Any]:
    proof = build_proof(finding, scan_id=scan_id, index=index)
    if assessment := proof.get("assessment"):
        return {
            "bundle_id": f"evidence-{scan_id}-{index}",
            "scan_id": scan_id,
            "finding_index": index,
            "finding_id": proof["finding_id"],
            "validation_level": proof["validation_level"],
            "steps": [{"step": "analyst-review", "instruction": assessment["next_step"]}],
            "evidence": {"assessment": assessment},
            "redaction_applied": True,
            "generated_at": time.time(),
        }
    return {
        "bundle_id": f"replay-{scan_id}-{index}",
        "scan_id": scan_id,
        "finding_index": index,
        "finding_id": proof["finding_id"],
        "validation_level": proof["validation_level"],
        "steps": proof.get("replay_steps") or [
            {
                "step": "replay-request",
                "request": proof["redacted_request"],
                "expected_signal": proof["why_this_is_real"],
            }
        ],
        "evidence": {
            "request": proof["redacted_request"],
            "response": proof["redacted_response"],
            "why_this_is_not_noise": proof["why_this_is_not_noise"],
            "false_positive_reason": proof.get("false_positive_reason"),
            "retest_history": proof.get("retest_history", []),
        },
        "redaction_applied": True,
        "generated_at": time.time(),
    }


def explain_real_signal(finding: Dict[str, Any], evidence_type: str) -> str:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    if evidence_type == "package_cve":
        return "A supported dependency manifest matched a known vulnerability advisory and package/version evidence is attached."
    if evidence_type == "code_location":
        return "A static rule matched a concrete file and line, with rule metadata and source snippet evidence."
    if evidence_type == "binary_trace":
        return "Binary analysis produced trace, crash, register, or exploitability evidence for analyst review."
    if evidence.get("matched_signatures"):
        return "The response contained vulnerability-specific signatures after a controlled probe."
    if evidence.get("response_status") or finding.get("test_results"):
        return "A request/response observation was captured for the tested endpoint."
    return "The finding includes structured evidence from the scanner that generated it."


def explain_noise_control(finding: Dict[str, Any], evidence_type: str) -> str:
    if evidence_type == "package_cve":
        return "The package name, ecosystem, installed version, and advisory identifiers are kept together for manual or automated verification."
    if evidence_type == "code_location":
        return "Static findings are marked for analyst review unless corroborated by runtime proof."
    if finding.get("exploit_validation"):
        return "Exploit validation metadata is attached separately from the initial detection signal."
    return "Sensitive request/response data is redacted and the validation level states whether this is passive, active-safe, or exploit-confirmed."
