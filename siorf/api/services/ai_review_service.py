"""Evidence-bound AI review enrichment for audit modules.

The external model provider is optional. The model never creates findings; it only summarizes
and prioritizes deterministic findings already produced by the scanners.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List

import httpx

from siorf.config import get_config
from siorf.utils.logger import Logger
from siorf.api.services.llm_guardrails import collect_evidence_ids, enforce_cited_summary


class AIReviewService:
    def __init__(self) -> None:
        cfg = get_config().get("ml.openrouter", {})
        self.enabled = bool(cfg.get("enabled", True))
        self.api_key = str(cfg.get("api_key") or os.getenv("OPENROUTER_API_KEY") or "")
        self.model = str(cfg.get("model") or os.getenv("OPENROUTER_MODEL") or "qwen/qwen-2.5-coder-32b-instruct")
        self.base_url = str(cfg.get("base_url") or os.getenv("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1")
        self.timeout = float(cfg.get("timeout", os.getenv("OPENROUTER_TIMEOUT", "45")))
        self.max_findings = int(cfg.get("max_findings", os.getenv("OPENROUTER_MAX_FINDINGS", "20")))
        self.logger = Logger.get_logger(__name__)

    async def enrich_module_results(self, module: str, results: Dict[str, Any]) -> Dict[str, Any]:
        results["ai_review"] = self._fallback_review(module, results)
        if not self.enabled or not self.api_key:
            return results

        evidence = self._collect_evidence(module, results)
        if not evidence:
            results["ai_review"]["message"] = "No evidence-backed findings to review"
            return results

        # Assign stable evidence_ids when missing so citations are enforceable.
        for idx, item in enumerate(evidence, start=1):
            if not item.get("evidence_id"):
                item["evidence_id"] = f"E-{idx:04d}"

        prompt = self._build_prompt(module, results, evidence)
        try:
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
                        "max_tokens": 900,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": self._SYSTEM_PROMPT},
                            {"role": "user", "content": prompt},
                        ],
                    },
                )
                response.raise_for_status()
                data = response.json()
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("AI review failed for %s: %s", module, exc)
            results["ai_review"]["message"] = f"AI reviewer unavailable: {exc}"
            return results

        content = (
            ((data.get("choices") or [{}])[0].get("message") or {}).get("content")
            or ""
        )
        parsed = self._parse_json(content)
        if not parsed:
            results["ai_review"]["message"] = "AI reviewer response could not be parsed"
            return results

        allowed_ids = collect_evidence_ids(evidence)
        review_findings = self._validated_review_findings(parsed.get("findings"), evidence, 20)
        summary = str(parsed.get("professional_summary") or "")
        gated = enforce_cited_summary(
            summary=summary,
            allowed_ids=allowed_ids,
            fallback=results["ai_review"],
        )
        if gated.get("refused") or not review_findings:
            results["ai_review"] = {
                **results["ai_review"],
                "available": False,
                "refused": True,
                "provider": "guardrail",
                "message": gated.get("message")
                or "Refused: AI summary missing evidence-cited finding IDs (fail closed)",
                "review_findings": review_findings,
            }
            return results

        results["ai_review"] = {
            **results["ai_review"],
            "available": True,
            "provider": "ai_reviewer",
            "model": None,
            "professional_summary": summary[:1200],
            "workflow_assessment": str(parsed.get("workflow_assessment") or "")[:1200],
            "top_actions": self._string_list(parsed.get("top_actions"), 8),
            "evidence_notes": self._string_list(parsed.get("evidence_notes"), 10),
            "noise_notes": self._string_list(parsed.get("noise_notes"), 6),
            "review_findings": review_findings,
            "workflow_gaps": self._validated_workflow_gaps(parsed.get("workflow_gaps"), evidence, 20),
            "false_positive_suppression": self._string_list(parsed.get("false_positive_suppression"), 10),
            "final_verdict": str(parsed.get("final_verdict") or results.get("final_verdict") or "")[:120],
            "message": "AI review generated from deterministic evidence",
        }
        return results

    _SYSTEM_PROMPT = (
        "You are a strict senior security reviewer. Use only the evidence JSON. "
        "Do not invent files, secrets, vulnerabilities, exploitability, or line numbers. "
        "Every finding must reference an evidence_id from the evidence JSON. "
        "professional_summary MUST cite at least one evidence_id. "
        "If evidence is weak, say it is weak. Return only JSON with keys: "
        "professional_summary, workflow_assessment, top_actions, evidence_notes, noise_notes, "
        "findings, workflow_gaps, false_positive_suppression, final_verdict. "
        "Each finding must contain evidence_id, file, line, snippet, issue, impact, fix, confidence, category."
    )

    def _fallback_review(self, module: str, results: Dict[str, Any]) -> Dict[str, Any]:
        severity = results.get("counts_by_severity") or {}
        finding_count = len(self._collect_evidence(module, results))
        high = int(severity.get("critical", 0) or 0) + int(severity.get("high", 0) or 0)
        return {
            "available": False,
            "provider": "deterministic",
            "model": None,
            "professional_summary": (
                f"{module} produced {finding_count} evidence-backed item(s). "
                f"{high} are high/critical. Review is based only on scanner evidence."
            ),
            "workflow_assessment": "AI reviewer is not configured; deterministic evidence is shown without AI enrichment.",
            "top_actions": [],
            "evidence_notes": [],
            "noise_notes": ["AI does not create extra findings; low-confidence noise is kept out of the review."],
            "review_findings": [],
            "workflow_gaps": [],
            "false_positive_suppression": [],
            "final_verdict": results.get("final_verdict"),
            "message": "Configure the AI reviewer key to enable model-assisted review",
        }

    def _collect_evidence(self, module: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        keys = {
            "secrets": ["findings"],
            "sast": ["findings"],
            "container": ["dockerfile_findings", "k8s_findings", "image_findings"],
            "cspm": ["findings"],
            "code_audit": ["evidence_cards", "findings"],
            "repo_review": ["pr_comments", "findings"],
        }.get(module, ["findings"])
        seen = set()
        for key in keys:
            values = results.get(key) or []
            if not isinstance(values, list):
                continue
            for item in values:
                if not isinstance(item, dict):
                    continue
                severity = str(item.get("severity") or "").lower()
                if severity in {"info", "unknown"}:
                    continue
                ident = (key, item.get("rule_id"), item.get("file"), item.get("line"), item.get("description") or item.get("summary"))
                if ident in seen:
                    continue
                seen.add(ident)
                items.append(self._compact_item(item, key))
                if len(items) >= self.max_findings:
                    return items
        return items

    def _compact_item(self, item: Dict[str, Any], source_key: str) -> Dict[str, Any]:
        compact = {
            "evidence_id": item.get("evidence_id") or (item.get("evidence") or {}).get("finding_id") if isinstance(item.get("evidence"), dict) else item.get("evidence_id"),
            "source": source_key,
            "rule_id": item.get("rule_id") or item.get("vulnerability_id"),
            "category": item.get("category") or item.get("ecosystem"),
            "severity": item.get("severity"),
            "file": item.get("file") or item.get("path") or item.get("source_layer"),
            "line": item.get("line"),
            "resource": item.get("resource_name") or item.get("package"),
            "description": item.get("description") or item.get("summary"),
            "snippet": item.get("snippet") or item.get("redacted_snippet"),
            "impact": item.get("impact"),
            "fix": item.get("fix_suggestion"),
            "confidence": item.get("confidence") or item.get("confidence_tier"),
        }
        evidence = item.get("evidence")
        if isinstance(evidence, dict):
            compact["impact"] = evidence.get("impact")
            compact["poc_step"] = evidence.get("poc_step")
        return {k: v for k, v in compact.items() if v not in (None, "", [])}

    def _build_prompt(self, module: str, results: Dict[str, Any], evidence: List[Dict[str, Any]]) -> str:
        payload = {
            "module": module,
            "reviewer_mode": results.get("reviewer_mode"),
            "summary": results.get("summary"),
            "final_verdict": results.get("final_verdict"),
            "buyer_ready_statement": results.get("buyer_ready_statement"),
            "risk_score": results.get("risk_score") or results.get("honesty_score"),
            "risk_band": results.get("risk_band") or results.get("honesty_band"),
            "counts_by_severity": results.get("counts_by_severity"),
            "counts_by_category": results.get("counts_by_category"),
            "workflow_graph": results.get("workflow_graph"),
            "build_test_evidence": results.get("build_test_evidence"),
            "false_positive_policy": results.get("false_positive_policy"),
            "evidence": evidence,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)[:18000]

    def _parse_json(self, text: str) -> Dict[str, Any]:
        match = re.search(r"\{.*\}", text or "", re.DOTALL)
        if not match:
            return {}
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _string_list(self, value: Any, limit: int) -> List[str]:
        if not isinstance(value, list):
            return []
        return [str(item)[:500] for item in value[:limit] if str(item).strip()]

    def _validated_review_findings(self, value: Any, evidence: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
        if not isinstance(value, list):
            return []
        by_id = {str(item.get("evidence_id")): item for item in evidence if item.get("evidence_id")}
        out: List[Dict[str, Any]] = []
        for raw in value:
            if not isinstance(raw, dict):
                continue
            evidence_id = str(raw.get("evidence_id") or "")
            source = by_id.get(evidence_id)
            if not source:
                continue
            out.append({
                "evidence_id": evidence_id,
                "file": source.get("file"),
                "line": source.get("line"),
                "snippet": source.get("snippet"),
                "issue": str(raw.get("issue") or source.get("description") or "")[:700],
                "impact": str(raw.get("impact") or source.get("impact") or "")[:700],
                "fix": str(raw.get("fix") or source.get("fix") or "")[:700],
                "confidence": str(raw.get("confidence") or source.get("confidence") or "medium")[:80],
                "category": str(raw.get("category") or source.get("category") or "")[:120],
            })
            if len(out) >= limit:
                break
        return out

    def _validated_workflow_gaps(self, value: Any, evidence: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
        if not isinstance(value, list):
            return []
        evidence_ids = {str(item.get("evidence_id")) for item in evidence if item.get("evidence_id")}
        out: List[Dict[str, Any]] = []
        for raw in value:
            if not isinstance(raw, dict):
                continue
            evidence_id = str(raw.get("evidence_id") or "")
            if evidence_id and evidence_id not in evidence_ids:
                continue
            out.append({
                "evidence_id": evidence_id,
                "file": str(raw.get("file") or "")[:300],
                "line": int(raw.get("line") or 0) if str(raw.get("line") or "0").isdigit() else 0,
                "issue": str(raw.get("issue") or "")[:700],
                "impact": str(raw.get("impact") or "")[:700],
                "fix": str(raw.get("fix") or "")[:700],
            })
            if len(out) >= limit:
                break
        return out
