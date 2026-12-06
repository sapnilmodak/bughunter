import unittest
from unittest.mock import patch

from siorf.attack_engine.graphql_engine import GraphQLEngine
from siorf.utils.http_client import HTTPResponse


def _response(status_code: int = 200) -> HTTPResponse:
    return HTTPResponse(
        status_code=status_code, headers={}, body=b"{}",
        url="https://example.test/graphql", elapsed_time=0.0,
    )


class TestGraphQLDepthDosCircuitBreaker(unittest.IsolatedAsyncioTestCase):
    """Regression tests: _check_depth_dos always escalated to the next,
    larger depth level (10 -> 20 -> 50 -> 100) even when a shallower level
    already showed a sharp response-time jump — compounding load on a
    target that was already showing signs of straining, instead of stopping
    once the depth-vs-cost trend was clear.

    _check_depth_dos measures elapsed time as time.time() before/after the
    HTTP call, not response.elapsed_time, so these tests drive a fake clock
    via time.time patched inside the graphql_engine module rather than
    relying on real sleeps (slow, flaky) or the response object's own field
    (which the code under test doesn't actually read).
    """

    def setUp(self):
        self.engine = GraphQLEngine(config={"graphql_slow_response_seconds": 5.0})

    def _drive_clock(self, elapsed_per_call):
        """Returns a time.time side_effect list: for each call's [start, end]
        pair, end - start == the corresponding value in elapsed_per_call."""
        ticks = []
        t = 0.0
        for elapsed in elapsed_per_call:
            ticks.append(t)
            t += elapsed
            ticks.append(t)
        return ticks

    async def test_stops_escalating_on_sharp_relative_jump_below_hard_threshold(self):
        # depth=10 -> 0.5s, depth=20 -> 2.0s (4x jump, over the 3x circuit
        # breaker factor) — both comfortably under the 5s hard threshold.
        call_count = {"n": 0}

        async def fake_post(url, json=None, session_id=None):
            call_count["n"] += 1
            return _response()

        self.engine.http_client.post = fake_post

        with patch("time.time", side_effect=self._drive_clock([0.5, 2.0])):
            result = await self.engine._check_depth_dos("https://example.test/graphql", None)

        assert result is not None
        assert result["evidence"]["depth_tested"] == 20
        # Only 2 requests made (depth 10, then 20) — never escalated to
        # depth 50/100 once the circuit breaker tripped.
        assert call_count["n"] == 2

    async def test_no_escalation_trip_when_response_times_stay_flat(self):
        call_count = {"n": 0}

        async def fake_post(url, json=None, session_id=None):
            call_count["n"] += 1
            return _response()

        self.engine.http_client.post = fake_post

        with patch("time.time", side_effect=self._drive_clock([0.5, 0.6, 0.7, 0.8])):
            result = await self.engine._check_depth_dos("https://example.test/graphql", None)

        assert result is None
        # All 4 depth levels were tried since nothing tripped either check.
        assert call_count["n"] == 4

    async def test_hard_threshold_still_takes_priority_over_circuit_breaker(self):
        # depth=10 already exceeds the hard 5.0s threshold on its own.
        call_count = {"n": 0}

        async def fake_post(url, json=None, session_id=None):
            call_count["n"] += 1
            return _response()

        self.engine.http_client.post = fake_post

        with patch("time.time", side_effect=self._drive_clock([6.0])):
            result = await self.engine._check_depth_dos("https://example.test/graphql", None)

        assert result is not None
        assert result["confidence"] == 0.7  # hard-threshold path, not the circuit-breaker path
        assert call_count["n"] == 1


if __name__ == "__main__":
    unittest.main()
