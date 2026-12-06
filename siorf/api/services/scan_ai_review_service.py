"""Evidence-bound AI planning and POCX packaging for dynamic scans."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Any, Dict, List

import httpx

from siorf.api.services.llm_guardrails import collect_evidence_ids, enforce_cited_summary
from siorf.utils.logger import Logger


class ScanAIReviewService:
    """Uses an optional hidden external reviewer for planning/report polish only."""

    def __init__(self) -> None:
        self.api_key = os.getenv("OPENROUTER_API_KEY", "")
        self.model = os.getenv("OPENROUTER_MODEL", "qwen/qwen-2.5-coder-32b-instruct")
        self.base_url = os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
        self.timeout = float(os.getenv("OPENROUTER_TIMEOUT", "45"))
        self.logger = Logger.get_logger(__name__)

    async def enrich_scan(
        self,
        *,
        target: str,
        config: Dict[str, Any],
        discovery_results: Dict[str, Any],
        findings: List[Dict[str, Any]],
        poc_results: Dict[str, Any] | None = None,
        progress: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        evidence = build_scan_evidence_bundle(target, config, discovery_results, findings, poc_results or {}, progress or {})
        # Fail closed: refuse LLM assistance without evidence-cited finding IDs.
        if not (evidence.get("findings") or []):
            return {
                "available": False,
                "provider": "guardrail",
                "message": "AI review refused: no evidence-cited finding IDs in scan bundle",
                "professional_summary": "No findings available for evidence-cited review.",
                "high_value_retests": [],
                "pocx_notes": [],
                "false_positive_notes": [],
                "final_verdict": "insufficient_evidence",
            }
        fallback = deterministic_scan_review(evidence)
        if not self.api_key:
            return {**fallback, "available": False, "provider": "deterministic"}
        try:
            parsed = await self._call_reviewer(evidence)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Scan AI review failed: %s", exc)
            return {**fallback, "available": False, "provider": "deterministic", "message": f"AI reviewer unavailable: {exc}"}
        if not parsed:
            return {**fallback, "available": False, "provider": "deterministic", "message": "AI reviewer response could not be parsed"}
        return merge_ai_review(fallback, parsed, evidence)

    async def _call_reviewer(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        payload = json.dumps(evidence, ensure_ascii=False, indent=2)[:22000]
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                f"{self.base_url.rstrip('/')}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": os.getenv("OPENROUTER_SITE_URL", "http://localhost:3000"),
                    "X-Title": os.getenv("OPENROUTER_APP_TITLE", "Anaveshak"),
                },
                json={
                    "model": self.model,
                    "temperature": 0,
                    "max_tokens": 1200,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": payload},
                    ],
                },
            )
            response.raise_for_status()
            content = (((response.json().get("choices") or [{}])[0].get("message") or {}).get("content") or "")
        match = re.search(r"\{.*\}", content, re.DOTALL)
        if not match:
            return {}
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}


SYSTEM_PROMPT = (
    "You are a senior AppSec scan reviewer. Use only evidence JSON. Do not create vulnerabilities. "
    "Do not suggest brute force, destructive exploitation, data deletion, spam, or denial-of-service. "
    "Return JSON with keys: professional_summary, high_value_retests, pocx_notes, false_positive_notes, final_verdict. "
    "Every retest must reference an existing evidence_id or endpoint_id. "
    "professional_summary MUST cite at least one evidence_id or endpoint_id from the evidence JSON; "
    "otherwise the summary will be refused."
)


def build_scan_evidence_bundle(
    target: str,
    config: Dict[str, Any],
    discovery_results: Dict[str, Any],
    findings: List[Dict[str, Any]],
    poc_results: Dict[str, Any],
    progress: Dict[str, Any],
) -> Dict[str, Any]:
    endpoints = endpoint_inventory(discovery_results, progress, findings)
    evidence_findings = []
    for idx, finding in enumerate(findings[:120], start=1):
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        test_results = finding.get("test_results") if isinstance(finding.get("test_results"), dict) else {}
        evidence_findings.append({
            "evidence_id": f"F-{idx:04d}",
            "type": finding.get("vulnerability") or finding.get("type") or finding.get("category") or "finding",
            "severity": finding.get("severity") or "medium",
            "confidence": finding.get("confidence") or 0,
            "endpoint": finding.get("endpoint") or target,
            "method": finding.get("method") or "GET",
            "parameter": finding.get("parameter"),
            "payload_family": payload_family(str(finding.get("payload") or "")),
            "proof_type": evidence.get("proof_type") or evidence.get("evidence_type"),
            "response_status": evidence.get("response_status") or test_results.get("status_code"),
            "snippet": str(finding.get("snippet") or evidence.get("snippet") or test_results.get("response_text") or "")[:600],
            "poc_verified": bool(finding.get("poc_verified")),
        })
    auth = progress.get("auth") if isinstance(progress.get("auth"), dict) else {}
    return {
        "schema_version": "scan-pocx-evidence-v1",
        "target": target,
        "profile": config.get("profile") or (config.get("attack") or {}).get("profile"),
        "auth_state": {
            "configured": bool(config.get("auth")),
            "status": auth.get("status"),
            "outcome": auth.get("outcome"),
            "detected_login_url": auth.get("detected_login_url"),
        },
        "endpoint_inventory": endpoints,
        "findings": evidence_findings,
        "poc_stats": {
            "generated": (poc_results or {}).get("pocs_generated", 0),
            "verified": (poc_results or {}).get("pocs_verified", 0),
            "deep_exploited": (poc_results or {}).get("pocs_deep_exploited", 0),
        },
        "safety_rules": [
            "Only safe replay/retest commands from observed evidence.",
            "No credential guessing or destructive payloads.",
            "Confirmed findings require request/response or behavioral proof.",
        ],
    }


def endpoint_inventory(discovery_results: Dict[str, Any], progress: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    raw = []
    if isinstance(discovery_results.get("endpoint_samples"), list):
        raw.extend(discovery_results.get("endpoint_samples") or [])
    discovery_progress = progress.get("discovery") if isinstance(progress.get("discovery"), dict) else {}
    if isinstance(discovery_progress.get("sample_endpoints"), list):
        raw.extend(discovery_progress.get("sample_endpoints") or [])
    for finding in findings:
        if isinstance(finding, dict) and finding.get("endpoint"):
            raw.append({
                "url": finding.get("endpoint"),
                "method": finding.get("method") or "GET",
                "parameters": [finding.get("parameter")] if finding.get("parameter") else [],
                "source": "finding",
            })
    out = []
    seen = set()
    for idx, item in enumerate(raw[:300], start=1):
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or item.get("endpoint") or "")
        method = str(item.get("method") or "GET").upper()
        key = (method, url)
        if not url or key in seen:
            continue
        seen.add(key)
        params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        kind = classify_endpoint(url, params)
        out.append({
            "endpoint_id": f"E-{idx:04d}",
            "url": url,
            "method": method,
            "parameters": params[:20],
            "source": item.get("source") or item.get("context") or "discovery",
            "kind": kind,
            "priority": endpoint_priority(url, params, kind),
        })
    return sorted(out, key=lambda e: (-int(e["priority"]), e["url"]))[:120]


def deterministic_scan_review(evidence: Dict[str, Any]) -> Dict[str, Any]:
    findings = evidence.get("findings") or []
    endpoints = evidence.get("endpoint_inventory") or []
    severity = Counter(str(f.get("severity") or "medium").lower() for f in findings)
    confirmed = sum(1 for f in findings if f.get("poc_verified") or f.get("proof_type"))
    high_value = [e for e in endpoints if int(e.get("priority") or 0) >= 80][:12]
    verdict = "Not production ready" if severity.get("critical") or severity.get("high") or confirmed else "Needs remediation" if findings else "No confirmed findings"
    return {
        "available": False,
        "provider": "deterministic",
        "professional_summary": f"{len(endpoints)} endpoint(s), {len(findings)} finding(s), {confirmed} proof-backed item(s).",
        "high_value_retests": [
            {
                "endpoint_id": e.get("endpoint_id"),
                "endpoint": e.get("url"),
                "reason": f"{e.get('kind')} workflow deserves focused safe retest",
                "safe_test_family": safe_test_family(str(e.get("kind"))),
            }
            for e in high_value
        ],
        "pocx_notes": ["POCX includes request/response evidence, PoC steps, confidence, and safe retest guidance."],
        "false_positive_notes": ["Findings without proof_type, request/response status, or PoC verification remain needs-review."],
        "final_verdict": verdict,
        "message": "Deterministic scan review generated",
    }


def merge_ai_review(fallback: Dict[str, Any], parsed: Dict[str, Any], evidence: Dict[str, Any]) -> Dict[str, Any]:
    endpoint_ids = {e.get("endpoint_id") for e in evidence.get("endpoint_inventory") or []}
    finding_ids = {f.get("evidence_id") for f in evidence.get("findings") or []}
    valid_ids = {x for x in (endpoint_ids | finding_ids | collect_evidence_ids(evidence)) if x}
    retests = []
    for item in parsed.get("high_value_retests") or []:
        if not isinstance(item, dict):
            continue
        ref = item.get("endpoint_id") or item.get("evidence_id")
        if ref not in valid_ids:
            continue
        retests.append({
            "endpoint_id": item.get("endpoint_id"),
            "evidence_id": item.get("evidence_id"),
            "endpoint": str(item.get("endpoint") or "")[:500],
            "reason": str(item.get("reason") or "")[:700],
            "safe_test_family": str(item.get("safe_test_family") or "")[:200],
        })
    summary = str(parsed.get("professional_summary") or "")
    gated = enforce_cited_summary(
        summary=summary,
        allowed_ids=valid_ids,
        fallback={
            **fallback,
            "high_value_retests": retests or fallback["high_value_retests"],
            "pocx_notes": string_list(parsed.get("pocx_notes"), 8) or fallback["pocx_notes"],
            "false_positive_notes": string_list(parsed.get("false_positive_notes"), 8) or fallback["false_positive_notes"],
            "final_verdict": str(parsed.get("final_verdict") or fallback["final_verdict"])[:120],
        },
    )
    if gated.get("refused"):
        return gated
    return {
        **gated,
        "available": True,
        "provider": "ai_reviewer",
        "professional_summary": summary[:1200],
        "high_value_retests": retests or fallback["high_value_retests"],
        "pocx_notes": string_list(parsed.get("pocx_notes"), 8) or fallback["pocx_notes"],
        "false_positive_notes": string_list(parsed.get("false_positive_notes"), 8) or fallback["false_positive_notes"],
        "final_verdict": str(parsed.get("final_verdict") or fallback["final_verdict"])[:120],
        "message": "AI review generated from scan evidence",
    }


def build_pocx_pack(target: str, findings: List[Dict[str, Any]], poc_results: Dict[str, Any], ai_review: Dict[str, Any]) -> Dict[str, Any]:
    cards = []
    pocs = poc_results.get("pocs") if isinstance(poc_results, dict) else []
    for idx, finding in enumerate(findings[:200], start=1):
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
        cards.append({
            "pocx_id": f"POCX-{idx:04d}",
            "title": finding.get("vulnerability") or finding.get("type") or "Security finding",
            "severity": finding.get("severity") or "medium",
            "confidence": confidence_label(finding),
            "affected_endpoint": finding.get("endpoint") or target,
            "method": finding.get("method") or "GET",
            "parameter": finding.get("parameter"),
            "payload_family": payload_family(str(finding.get("payload") or "")),
            "proof": {
                "type": evidence.get("proof_type") or evidence.get("evidence_type") or ("poc_verified" if finding.get("poc_verified") else "needs_review"),
                "status": evidence.get("response_status"),
                "snippet": str(finding.get("snippet") or evidence.get("snippet") or "")[:1200],
            },
            "reproduction": poc.get("steps") or safe_reproduction_steps(finding),
            "impact": evidence.get("impact") or default_impact(finding),
            "fix": evidence.get("fix") or evidence.get("fix_direction") or default_fix(finding),
            "safe_retest": safe_retest_command(finding),
            "verification": finding.get("exploit_validation") or {"tested": bool(finding.get("poc_verified")), "confirmed": bool(finding.get("poc_verified"))},
        })
    return {
        "schema_version": "pocx-v1",
        "target": target,
        "generated": len(cards),
        "verified": sum(1 for card in cards if (card.get("verification") or {}).get("confirmed")),
        "ai_review": ai_review,
        "cards": cards,
        "raw_poc_count": len(pocs) if isinstance(pocs, list) else 0,
    }


def apply_scan_confidence(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        score = int(float(finding.get("confidence") or 0) * 100) if floatable(finding.get("confidence")) else 50
        reasons = []
        if finding.get("poc_verified"):
            score += 25
            reasons.append("PoC replay verified")
        if evidence.get("proof_type") or evidence.get("evidence_type"):
            score += 20
            reasons.append("proof evidence present")
        if evidence.get("response_status"):
            score += 10
            reasons.append("response status captured")
        if finding.get("endpoint"):
            score += 5
            reasons.append("endpoint evidence present")
        if not reasons:
            reasons.append("scanner signal requires manual review")
        score = max(0, min(100, score))
        finding["evidence_confidence"] = {
            "score": score,
            "tier": "confirmed" if score >= 85 else "likely" if score >= 65 else "needs_review",
            "reasons": reasons,
        }
    return findings


def classify_endpoint(url: str, params: List[Any]) -> str:
    lower = (url + " " + " ".join(str(p) for p in params)).lower()
    if any(x in lower for x in ("login", "signin", "auth", "token")):
        return "authentication"
    if any(x in lower for x in ("admin", "role", "permission")):
        return "authorization"
    if any(x in lower for x in ("pay", "checkout", "billing", "invoice", "order")):
        return "business_logic"
    if any(x in lower for x in ("upload", "file", "avatar", "import")):
        return "file_upload"
    if any(x in lower for x in ("api/", "graphql", "rest")):
        return "api"
    return "web"


def endpoint_priority(url: str, params: List[Any], kind: str) -> int:
    score = {"authentication": 95, "authorization": 92, "business_logic": 90, "file_upload": 88, "api": 72, "web": 50}.get(kind, 50)
    if params:
        score += min(10, len(params) * 2)
    if any(x in url.lower() for x in ("id", "user", "account", "redirect", "url")):
        score += 5
    return min(100, score)


def safe_test_family(kind: str) -> str:
    return {
        "authentication": "login/session/JWT checks with supplied credentials only",
        "authorization": "role/access-control replay with authorized roles only",
        "business_logic": "workflow step/order replay using safe thresholds",
        "file_upload": "extension/content-type validation using inert test files",
        "api": "parameter validation, IDOR, CORS, and schema checks",
    }.get(kind, "safe DAST replay")


def safe_reproduction_steps(finding: Dict[str, Any]) -> List[str]:
    endpoint = finding.get("endpoint") or "affected endpoint"
    return [
        f"Open or request {endpoint} using the same authenticated scan context if required.",
        "Replay the captured non-destructive payload/request shape from the scan evidence.",
        "Confirm the response matches the proof snippet/status captured by the scanner.",
    ]


def safe_retest_command(finding: Dict[str, Any]) -> Dict[str, Any]:
    endpoint = str(finding.get("endpoint") or "")
    method = str(finding.get("method") or "GET").upper()
    return {
        "curl": f"curl -i -X {method} '{endpoint}'",
        "note": "Add the same authorized session headers/cookies from your test account before retesting. Do not run against unowned targets.",
    }


def payload_family(payload: str) -> str:
    lower = payload.lower()
    if "<script" in lower or "onerror" in lower:
        return "xss"
    if "select" in lower or "' or" in lower or "\" or" in lower:
        return "sqli"
    if "http://" in lower or "https://" in lower:
        return "ssrf/redirect"
    if "../" in lower:
        return "path_traversal"
    return "scanner_payload"


def confidence_label(finding: Dict[str, Any]) -> str:
    conf = finding.get("evidence_confidence") if isinstance(finding.get("evidence_confidence"), dict) else {}
    return str(conf.get("tier") or ("confirmed" if finding.get("poc_verified") else "needs_review"))


def default_impact(finding: Dict[str, Any]) -> str:
    vuln = str(finding.get("vulnerability") or finding.get("type") or "").lower()
    if "xss" in vuln:
        return "May allow script execution in a victim browser if the affected context is reachable."
    if "sqli" in vuln or "sql" in vuln:
        return "May allow unauthorized data access or query manipulation if confirmed."
    if "idor" in vuln or "auth" in vuln:
        return "May allow unauthorized access to another user's data or protected workflow."
    return "Security impact depends on reachability and the captured proof evidence."


def default_fix(finding: Dict[str, Any]) -> str:
    vuln = str(finding.get("vulnerability") or finding.get("type") or "").lower()
    if "xss" in vuln:
        return "Contextually encode output, validate input, and add CSP where appropriate."
    if "sqli" in vuln or "sql" in vuln:
        return "Use parameterized queries and server-side validation."
    if "idor" in vuln or "auth" in vuln:
        return "Enforce object-level authorization on the server for every request."
    return "Patch the affected server-side validation/control and add regression tests."


def string_list(value: Any, limit: int) -> List[str]:
    if not isinstance(value, list):
        return []
    return [str(item)[:500] for item in value[:limit] if str(item).strip()]


def floatable(value: Any) -> bool:
    try:
        float(value)
        return True
    except Exception:
        return False
