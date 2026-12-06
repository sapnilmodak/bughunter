import unittest
from unittest.mock import AsyncMock

from siorf.attack_engine.sqli_engine import SQLIEngine
from siorf.detection.baseline_collector import Baseline
from siorf.utils.http_client import HTTPResponse


class TestSQLIEngineUnionBased(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = SQLIEngine(config={"detection": {}, "union_max_columns": 4})
        self.baseline = Baseline(
            endpoint="http://example.com/search?q=test",
            method="GET",
            mean_time=0.25,
            std_time=0.05,
            stable_content="normal page",
        )

    async def test_discovers_column_count_and_reflected_column(self):
        error_response = HTTPResponse(
            status_code=500, headers={}, body=b"sql error near UNION",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )
        clean_two_column_response = HTTPResponse(
            status_code=200, headers={}, body=b"normal page",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )
        marker_response = HTTPResponse(
            status_code=200, headers={}, body=b"<div>SIORFUM1</div>",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )

        self.engine._inject_payload = AsyncMock(
            side_effect=[error_response, clean_two_column_response, marker_response]
        )

        result = await self.engine._test_union_based(
            endpoint="http://example.com/search?q=test",
            param="q",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["type"], "union-based")
        self.assertEqual(result["evidence"]["column_count"], 2)
        self.assertEqual(result["evidence"]["reflected_columns"], [1])
        self.assertIn("SIORFUM1", result["payload"])
        self.assertEqual(self.engine._inject_payload.call_count, 3)

    async def test_returns_none_when_column_count_never_resolves(self):
        error_response = HTTPResponse(
            status_code=500, headers={}, body=b"sql error",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )
        # union_max_columns=4, so 4 consecutive error-shaped responses.
        self.engine._inject_payload = AsyncMock(return_value=error_response)

        result = await self.engine._test_union_based(
            endpoint="http://example.com/search?q=test",
            param="q",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNone(result)
        self.assertEqual(self.engine._inject_payload.call_count, 4)

    async def test_returns_none_when_markers_do_not_reflect(self):
        clean_response = HTTPResponse(
            status_code=200, headers={}, body=b"normal page",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )
        no_marker_response = HTTPResponse(
            status_code=200, headers={}, body=b"normal page, no markers here",
            url="http://example.com/search?q=x", elapsed_time=0.1,
        )
        self.engine._inject_payload = AsyncMock(side_effect=[clean_response, no_marker_response])

        result = await self.engine._test_union_based(
            endpoint="http://example.com/search?q=test",
            param="q",
            method="GET",
            baseline=self.baseline,
            session_id=None,
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
