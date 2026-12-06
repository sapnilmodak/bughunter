import time
import unittest
from unittest.mock import AsyncMock, patch

from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator


def _job(config=None):
    return ScanJob(
        job_id="scan_race",
        target="https://example.test",
        state=ScanState.RUNNING,
        config=config or {},
        created_at=time.time(),
        updated_at=time.time(),
    )


class TestRaceConditionProbes(unittest.IsolatedAsyncioTestCase):
    async def test_only_post_put_with_candidate_keyword_are_tested(self):
        orch = Orchestrator({})
        orch._record_event = AsyncMock()
        job = _job()

        discovery_results = {
            "endpoint_details": [
                {"url": "https://example.test/coupons/redeem", "method": "POST", "parameters": ["coupon_code"]},
                {"url": "https://example.test/search", "method": "GET", "parameters": ["q"]},  # wrong method
                {"url": "https://example.test/profile", "method": "POST", "parameters": ["name", "email"]},  # no keyword
            ]
        }

        with patch("siorf.scanner_modules.ScannerModuleEngine") as MockEngine:
            instance = MockEngine.return_value
            instance.run = AsyncMock(return_value={"findings": []})
            await orch._run_race_condition_probes(job, discovery_results)

            assert instance.run.call_count == 1
            called_module_id, called_target, called_config = instance.run.call_args[0]
            assert called_module_id == "race-condition"
            assert called_config["target_url"] == "https://example.test/coupons/redeem"
            assert called_config["request_body"] == {"coupon_code": "1"}

    async def test_disabled_via_config_skips_entirely(self):
        orch = Orchestrator({})
        orch._record_event = AsyncMock()
        job = _job(config={"race_condition": {"enabled": False}})

        discovery_results = {
            "endpoint_details": [
                {"url": "https://example.test/coupons/redeem", "method": "POST", "parameters": ["coupon_code"]},
            ]
        }

        with patch("siorf.scanner_modules.ScannerModuleEngine") as MockEngine:
            result = await orch._run_race_condition_probes(job, discovery_results)
            MockEngine.assert_not_called()
            assert result == []

    async def test_no_candidates_returns_empty_without_calling_engine(self):
        orch = Orchestrator({})
        orch._record_event = AsyncMock()
        job = _job()

        discovery_results = {"endpoint_details": [{"url": "https://example.test/profile", "method": "GET", "parameters": []}]}

        with patch("siorf.scanner_modules.ScannerModuleEngine") as MockEngine:
            result = await orch._run_race_condition_probes(job, discovery_results)
            MockEngine.assert_not_called()
            assert result == []

    async def test_findings_are_normalized_and_returned(self):
        orch = Orchestrator({})
        orch._record_event = AsyncMock()
        job = _job()

        discovery_results = {
            "endpoint_details": [
                {"url": "https://example.test/coupons/redeem", "method": "POST", "parameters": ["coupon_code"]},
            ]
        }
        raw_finding = {
            "id": "race-condition-multiple-success",
            "title": "race-condition-multiple-success",
            "severity": "high",
            "confidence": "medium",
            "category": "Race Condition",
            "description": "3 of 10 concurrent requests succeeded (expected at most 1)",
            "evidence": {"target": "https://example.test/coupons/redeem", "success_count": 3},
        }

        with patch("siorf.scanner_modules.ScannerModuleEngine") as MockEngine:
            instance = MockEngine.return_value
            instance.run = AsyncMock(return_value={"findings": [raw_finding]})
            result = await orch._run_race_condition_probes(job, discovery_results)

        assert len(result) == 1
        assert result[0]["type"] == "scanner_module_race-condition"
        assert job.stats["race_condition_probes"]["findings"] == 1
