import unittest
from unittest.mock import AsyncMock

from siorf.attack_engine.ssti_engine import SSTIEngine
from siorf.utils.http_client import HTTPResponse


class TestSSTIEngine(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = SSTIEngine(config={})

    async def test_confirms_execution_when_expression_evaluates_between_markers(self):
        # First probe (jinja2) evaluates; template engine consumed the
        # {{7*7}} expression and left "49" between the literal markers.
        evaluated_response = HTTPResponse(
            status_code=200, headers={},
            body=b"<p>Result: SIORFSSTI9f349SIORFSSTI9f3</p>",
            url="http://example.com/render", elapsed_time=0.1,
        )
        self.engine._inject_payload = AsyncMock(return_value=evaluated_response)

        result = await self.engine.test(
            endpoint="http://example.com/render", param="template", method="GET", session_id=None,
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["vulnerability"], "ssti")
        self.assertEqual(result["engine"], "jinja2")
        self.assertEqual(result["evidence"]["confirmed_result"], "49")

    async def test_no_finding_when_payload_reflected_unevaluated(self):
        # Template syntax reflected verbatim (not evaluated) - markers
        # surround the raw expression, not "49".
        unevaluated_response = HTTPResponse(
            status_code=200, headers={},
            body=b"<p>Result: SIORFSSTI9f3{{7*7}}SIORFSSTI9f3</p>",
            url="http://example.com/render", elapsed_time=0.1,
        )
        self.engine._inject_payload = AsyncMock(return_value=unevaluated_response)

        result = await self.engine.test(
            endpoint="http://example.com/render", param="template", method="GET", session_id=None,
        )

        self.assertIsNone(result)

    async def test_no_finding_when_markers_absent(self):
        no_reflection_response = HTTPResponse(
            status_code=200, headers={}, body=b"<p>nothing here</p>",
            url="http://example.com/render", elapsed_time=0.1,
        )
        self.engine._inject_payload = AsyncMock(return_value=no_reflection_response)

        result = await self.engine.test(
            endpoint="http://example.com/render", param="template", method="GET", session_id=None,
        )

        self.assertIsNone(result)

    async def test_unrelated_49_elsewhere_on_page_is_not_a_false_positive(self):
        """A page that happens to show '49' somewhere (a price, an ID)
        outside the marker span must not be treated as execution proof -
        only content strictly between the two literal markers counts."""
        response_with_unrelated_49 = HTTPResponse(
            status_code=200, headers={},
            body=b"<p>Price: $49.00</p><p>SIORFSSTI9f3{{7*7}}SIORFSSTI9f3</p>",
            url="http://example.com/render", elapsed_time=0.1,
        )
        self.engine._inject_payload = AsyncMock(return_value=response_with_unrelated_49)

        result = await self.engine.test(
            endpoint="http://example.com/render", param="template", method="GET", session_id=None,
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
