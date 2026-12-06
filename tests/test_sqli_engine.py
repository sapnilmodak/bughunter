import unittest
from unittest.mock import AsyncMock

from siorf.attack_engine.sqli_engine import SQLIEngine
from siorf.detection.baseline_collector import Baseline
from siorf.utils.http_client import HTTPResponse


class TestSQLIEngine(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = SQLIEngine(config={"detection": {}})
        self.baseline = Baseline(
            endpoint="http://example.com/search?q=test",
            method="GET",
            mean_time=0.25,
            std_time=0.05,
            stable_content="normal page",
        )

    async def test_boolean_based_uses_true_false_delta(self):
        true_response = HTTPResponse(
            status_code=200,
            headers={},
            body=b"welcome admin panel",
            url="http://example.com/search?q=%27+OR+%271%27%3D%271%27--",
            elapsed_time=0.30,
        )
        false_response = HTTPResponse(
            status_code=200,
            headers={},
            body=b"access denied",
            url="http://example.com/search?q=%27+OR+%271%27%3D%272%27--",
            elapsed_time=0.31,
        )

        self.engine._inject_payload = AsyncMock(side_effect=[true_response, false_response])

        result = await self.engine._test_boolean_based(
            endpoint="http://example.com/search?q=test",
            param="q",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["type"], "boolean-based")
        self.assertIn("response_gap", result["metrics"])
        self.assertGreater(result["metrics"]["response_gap"], 0.20)

    async def test_timing_based_uses_baseline_threshold(self):
        delayed_response = HTTPResponse(
            status_code=200,
            headers={},
            body=b"ok",
            url="http://example.com/item?id=1",
            elapsed_time=4.3,
        )

        self.engine._inject_payload = AsyncMock(return_value=delayed_response)

        result = await self.engine._test_timing_based(
            endpoint="http://example.com/item?id=1",
            param="id",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["type"], "time-based")
        self.assertGreater(result["evidence"]["threshold"], self.baseline.mean_time)

    async def test_boolean_based_returns_none_when_responses_match(self):
        same_response = HTTPResponse(
            status_code=200,
            headers={},
            body=b"normal page",
            url="http://example.com/search?q=test",
            elapsed_time=0.28,
        )

        self.engine._inject_payload = AsyncMock(side_effect=[same_response, same_response])

        result = await self.engine._test_boolean_based(
            endpoint="http://example.com/search?q=test",
            param="q",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
