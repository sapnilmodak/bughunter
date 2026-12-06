"""Standard proof schema for attack-engine findings.

Every engine can emit its own native fields, but the orchestrator normalizes
them through this module so reports, ML features, and AI planning all see the
same evidence shape.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List, Optional


SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}


def _redact_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in (headers or {}).items():
        out[key] = "***redacted***" if key.lower() in SENSITIVE_HEADERS else value
    return out


def _sample_body(body: Any, limit: int = 4000) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        text = body.decode("utf-8", errors="ignore")
    elif isinstance(body, (dict, list)):
        text = json.dumps(body, sort_keys=True, default=str)
    else:
        text = str(body)
    return text[:limit]


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:16]


class AttackProofBuilder:
    """Builds normalized, report-ready proof dictionaries."""

    def build(
        self,
        finding: Dict[str, Any],
        *,
        request: Optional[Dict[str, Any]] = None,
        response: Optional[Dict[str, Any]] = None,
        baseline: Optional[Dict[str, Any]] = None,
        replay_steps: Optional[List[Dict[str, Any]]] = None,
        confidence_reason: Optional[str] = None,
        attack_chain: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        endpoint = finding.get("endpoint") or evidence.get("endpoint") or evidence.get("target") or ""
        method = finding.get("method") or evidence.get("method") or "GET"
        payload = finding.get("payload") or evidence.get("payload") or ""
        request = request or evidence.get("request") or {
            "method": method,
            "url": endpoint,
            "headers": evidence.get("request_headers") or {},
            "body": evidence.get("request_body") or payload,
        }
        response = response or evidence.get("response") or {
            "status_code": evidence.get("status_code") or evidence.get("response_status"),
            "headers": evidence.get("response_headers") or {},
            "body": evidence.get("body_sample") or evidence.get("response_body") or evidence.get("response_sample"),
            "elapsed_time": evidence.get("elapsed_time"),
        }
        baseline = baseline or evidence.get("baseline") or {}
        normalized = {
            "schema_version": "attack-proof/v1",
            "proof_id": _digest({
                "vulnerability": finding.get("vulnerability") or finding.get("type") or finding.get("title"),
                "endpoint": endpoint,
                "parameter": finding.get("parameter") or evidence.get("parameter"),
                "payload": payload,
            }),
            "generated_at": time.time(),
            "attack": {
                "family": finding.get("vuln_type") or finding.get("vulnerability") or finding.get("type") or "unknown",
                "method": method,
                "endpoint": endpoint,
                "parameter": finding.get("parameter") or evidence.get("parameter"),
                "payload_hash": _digest(payload) if payload else None,
            },
            "request": {
                "method": request.get("method", method),
                "url": request.get("url", endpoint),
                "headers": _redact_headers(request.get("headers") or {}),
                "body_sample": _sample_body(request.get("body")),
            },
            "response": {
                "status_code": response.get("status_code"),
                "headers": _redact_headers(response.get("headers") or {}),
                "body_sample": _sample_body(response.get("body")),
                "elapsed_time": response.get("elapsed_time"),
            },
            "baseline_diff": self.diff(baseline, response),
            "replay_steps": replay_steps or self.replay_steps(request, payload),
            "confidence": {
                "score": finding.get("confidence", 0.0),
                "reason": confidence_reason or evidence.get("confidence_reason") or "Matched scanner validation evidence.",
            },
            "attack_chain": attack_chain or evidence.get("attack_chain") or [],
            "safety": {
                "airgapped": True,
                "destructive_actions": False,
                "public_exploit_execution": "blocked_by_default",
            },
        }
        return normalized

    def diff(self, baseline: Dict[str, Any], response: Dict[str, Any]) -> Dict[str, Any]:
        if not baseline:
            return {"available": False, "reason": "baseline not captured"}
        baseline_status = baseline.get("status_code")
        response_status = response.get("status_code")
        baseline_body = _sample_body(baseline.get("body"))
        response_body = _sample_body(response.get("body"))
        return {
            "available": True,
            "status_changed": baseline_status != response_status,
            "baseline_status": baseline_status,
            "response_status": response_status,
            "body_length_delta": len(response_body) - len(baseline_body),
            "baseline_hash": _digest(baseline_body),
            "response_hash": _digest(response_body),
        }

    def replay_steps(self, request: Dict[str, Any], payload: Any) -> List[Dict[str, Any]]:
        return [
            {"step": "Send baseline request", "method": request.get("method"), "url": request.get("url")},
            {"step": "Send probe request", "method": request.get("method"), "url": request.get("url"), "payload_sample": _sample_body(payload, 500)},
            {"step": "Compare response", "checks": ["status", "body diff", "reflection/error/timing markers"]},
        ]


def normalize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Attach a standard proof block to a finding without removing native evidence."""
    if not isinstance(finding, dict):
        return finding
    next_finding = dict(finding)
    evidence = next_finding.get("evidence") if isinstance(next_finding.get("evidence"), dict) else {}
    if "attack_proof" not in evidence:
        evidence = dict(evidence)
        evidence["attack_proof"] = AttackProofBuilder().build(next_finding)
        next_finding["evidence"] = evidence
    next_finding.setdefault("verification", {})
    next_finding["verification"] = {
        **(next_finding.get("verification") if isinstance(next_finding.get("verification"), dict) else {}),
        "proof_schema": "attack-proof/v1",
        "replayable": bool((next_finding.get("endpoint") or evidence.get("endpoint")) and (next_finding.get("payload") or evidence.get("payload"))),
    }
    return next_finding


# Shared alias used by engines / APIs when emitting findings.
normalize_attack_proof = normalize_finding


def attach_attack_proof(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize a list of finding dicts to attack-proof/v1."""
    return [normalize_finding(f) for f in findings if isinstance(f, dict)]
