import unittest
from unittest.mock import AsyncMock, patch

from siorf.attack_engine.nosqli_engine import NoSQLiEngine
from siorf.detection.baseline_collector import Baseline
from siorf.utils.http_client import HTTPResponse


class TestNoSQLiEngine(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = NoSQLiEngine(config={"detection": {}})
        self.baseline = Baseline(
            endpoint="http://example.com/login",
            method="POST",
            mean_time=0.2,
            std_time=0.05,
            stable_content="login failed",
        )
        # The engine collects its own baseline over HTTP; unit tests must not reach the internet.
        patcher = patch(
            "siorf.attack_engine.nosqli_engine.BaselineCollector.collect",
            new=AsyncMock(return_value=self.baseline),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_get_requests_are_never_tested(self):
        """GET query strings can't carry a nested operator through a
        standard urlencode - must short-circuit without any HTTP calls."""
        self.engine._inject = AsyncMock()

        result = await self.engine.test(
            endpoint="http://example.com/login", param="username", method="GET", session_id=None,
        )

        self.assertIsNone(result)
        self.engine._inject.assert_not_called()

    async def test_detects_json_operator_injection(self):
        true_response = HTTPResponse(
            status_code=200, headers={}, body=b"welcome back admin",
            url="http://example.com/login", elapsed_time=0.2,
        )
        false_response = HTTPResponse(
            status_code=401, headers={}, body=b"login failed",
            url="http://example.com/login", elapsed_time=0.2,
        )
        self.engine._inject = AsyncMock(side_effect=[true_response, false_response])

        result = await self.engine.test(
            endpoint="http://example.com/login", param="username", method="POST",
            session_id=None, body_encodings=["json"],
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["vulnerability"], "nosqli")
        self.assertEqual(result["body_encoding"], "json")
        self.assertEqual(result["injection_context"], "ne-null")

    async def test_returns_none_when_responses_identical(self):
        same_response = HTTPResponse(
            status_code=401, headers={}, body=b"login failed",
            url="http://example.com/login", elapsed_time=0.2,
        )
        self.engine._inject = AsyncMock(return_value=same_response)

        result = await self.engine.test(
            endpoint="http://example.com/login", param="username", method="POST",
            session_id=None, body_encodings=["json", "form"],
        )

        self.assertIsNone(result)

    async def test_form_encoding_builds_bracket_array_key(self):
        engine = NoSQLiEngine(config={"detection": {}})
        engine.http_client.post = AsyncMock(return_value=HTTPResponse(
            status_code=200, headers={}, body=b"ok", url="http://example.com/login", elapsed_time=0.1,
        ))

        await engine._inject("http://example.com/login", "username", {"$ne": None}, is_json=False, session_id=None)

        engine.http_client.post.assert_called_once()
        _, kwargs = engine.http_client.post.call_args
        assert kwargs["data"] == {"username[$ne]": ""}

    async def test_json_encoding_sends_operator_as_nested_value(self):
        engine = NoSQLiEngine(config={"detection": {}})
        engine.http_client.post = AsyncMock(return_value=HTTPResponse(
            status_code=200, headers={}, body=b"ok", url="http://example.com/login", elapsed_time=0.1,
        ))

        await engine._inject("http://example.com/login", "username", {"$gt": ""}, is_json=True, session_id=None)

        engine.http_client.post.assert_called_once()
        _, kwargs = engine.http_client.post.call_args
        assert kwargs["json"] == {"username": {"$gt": ""}}


if __name__ == "__main__":
    unittest.main()
