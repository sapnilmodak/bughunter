"""Unit tests for LLM evidence-citation guardrails (fail closed)."""

from __future__ import annotations

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from siorf.api.services.llm_guardrails import (
    collect_evidence_ids,
    enforce_cited_summary,
    require_evidence_ids,
)
from siorf.api.services.local_llm_service import LocalLLMService
from siorf.api.services.scan_ai_review_service import ScanAIReviewService, merge_ai_review


class TestLlmGuardrails(unittest.TestCase):
    def test_require_evidence_ids_refuses_empty(self):
        refusal = require_evidence_ids({})
        self.assertIsNotNone(refusal)
        self.assertTrue(refusal["refused"])
        self.assertFalse(refusal["available"])

    def test_collect_and_cite(self):
        ids = collect_evidence_ids({"findings": [{"evidence_id": "F-0001"}, {"finding_id": "F-0002"}]})
        self.assertIn("F-0001", ids)
        self.assertIn("F-0002", ids)
        ok = enforce_cited_summary(
            summary="Issue F-0001 is high severity",
            allowed_ids=ids,
            fallback={"professional_summary": "fallback"},
        )
        self.assertTrue(ok["available"])
        refused = enforce_cited_summary(
            summary="Everything looks fine with no ids",
            allowed_ids=ids,
            fallback={"professional_summary": "fallback"},
        )
        self.assertFalse(refused["available"])
        self.assertTrue(refused["refused"])

    def test_local_llm_refuses_without_ids(self):
        async def _run():
            with patch.object(LocalLLMService, "status", new=AsyncMock(return_value={
                "reachable": True,
                "model_available": True,
                "message": "Ready",
            })):
                result = await LocalLLMService().reason_about_exploit_intel(
                    query="summarize",
                    target_context={},
                    analysis={"exploit_candidates": [{"title": "x"}]},
                )
            return result

        result = asyncio.run(_run())
        self.assertFalse(result["available"])
        self.assertTrue(result.get("refused"))

    def test_merge_ai_review_fails_closed_on_uncited_summary(self):
        evidence = {
            "findings": [{"evidence_id": "F-0001"}],
            "endpoint_inventory": [{"endpoint_id": "E-0001", "url": "https://x", "priority": 90, "kind": "api"}],
        }
        fallback = {
            "available": False,
            "professional_summary": "fallback",
            "high_value_retests": [],
            "pocx_notes": [],
            "false_positive_notes": [],
            "final_verdict": "Needs remediation",
        }
        parsed = {
            "professional_summary": "This scan looks concerning overall.",
            "high_value_retests": [{"endpoint_id": "E-0001", "reason": "api"}],
            "pocx_notes": [],
            "false_positive_notes": [],
            "final_verdict": "Needs remediation",
        }
        merged = merge_ai_review(fallback, parsed, evidence)
        self.assertFalse(merged["available"])
        self.assertTrue(merged.get("refused"))

    def test_scan_enrich_refuses_without_findings(self):
        async def _run():
            return await ScanAIReviewService().enrich_scan(
                target="https://example.com",
                config={},
                discovery_results={},
                findings=[],
            )

        result = asyncio.run(_run())
        self.assertFalse(result["available"])
        self.assertEqual(result["provider"], "guardrail")


if __name__ == "__main__":
    unittest.main()
