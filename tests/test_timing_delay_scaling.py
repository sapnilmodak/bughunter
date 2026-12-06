import unittest
from unittest.mock import AsyncMock

from siorf.attack_engine.sqli_engine import SQLIEngine
from siorf.attack_engine.timing_attacker import TimingAttacker
from siorf.detection.baseline_collector import Baseline
from siorf.utils.http_client import HTTPResponse


class TestSqliEngineAdaptiveDelay(unittest.IsolatedAsyncioTestCase):
    """Regression tests: timing_payload used a hardcoded "' AND SLEEP(5)--"
    regardless of the target's baseline latency/jitter. A slow, jittery
    target could swallow a flat 5s delay in normal variance (false
    negative); a fast target wastes wall-clock time injecting 5s when a
    shorter delay is just as detectable."""

    def _engine_with_response(self, elapsed_time: float) -> SQLIEngine:
        engine = SQLIEngine(config={"detection": {}})
        response = HTTPResponse(
            status_code=200, headers={}, body=b"ok",
            url="http://example.com/item?id=1", elapsed_time=elapsed_time,
        )
        engine._inject_payload = AsyncMock(return_value=response)
        return engine

    async def test_injected_delay_scales_up_for_jittery_baseline(self):
        jittery_baseline = Baseline(
            endpoint="http://example.com/item", method="GET",
            mean_time=1.0, std_time=1.5, stable_content="ok",
        )
        engine = self._engine_with_response(elapsed_time=15.0)  # comfortably over any bounded delay

        result = await engine._test_timing_based(
            endpoint="http://example.com/item?id=1", param="id", method="GET",
            baseline=jittery_baseline, session_id=None,
        )

        assert result is not None
        # 3.0 + std_time(1.5)*4 = 9.0, clamped to [3,10] -> 9
        assert "SLEEP(9)" in result["payload"]

    async def test_injected_delay_bounded_to_ten_seconds_max(self):
        """With a very jittery baseline, the *injected delay* must still
        cap at 10s (checked directly here) even though the *detection
        threshold* — a separate, deliberately more conservative
        calculation — legitimately grows much larger to avoid false
        positives on such a noisy target.

        _test_timing_based now tries MySQL/PostgreSQL/MSSQL/Oracle timing
        syntax in sequence (siorf/attack_engine/sqli_engine.py
        _TIMING_PAYLOAD_TEMPLATES) rather than only MySQL SLEEP() - so with
        an extreme baseline where even a 15s response never clears the
        (deliberately huge) adaptive threshold, the mock below sees every
        template attempted, not just the first. The cap-at-10s invariant
        this test cares about is computed once per call and applied
        uniformly to all of them, so it's verified across every attempt
        rather than just the first."""
        extreme_baseline = Baseline(
            endpoint="http://example.com/item", method="GET",
            mean_time=1.0, std_time=100.0, stable_content="ok",
        )
        engine = self._engine_with_response(elapsed_time=15.0)
        captured_payloads = []

        async def capture_and_return(endpoint, param, method, payload, session_id):
            captured_payloads.append(payload)
            return HTTPResponse(status_code=200, headers={}, body=b"ok", url=endpoint, elapsed_time=15.0)

        engine._inject_payload = capture_and_return

        await engine._test_timing_based(
            endpoint="http://example.com/item?id=1", param="id", method="GET",
            baseline=extreme_baseline, session_id=None,
        )

        assert captured_payloads, "expected at least one timing payload to be sent"
        assert all("10" in payload for payload in captured_payloads)
        assert any("SLEEP(10)" in payload for payload in captured_payloads)

    async def test_injected_delay_floors_at_three_seconds(self):
        quiet_baseline = Baseline(
            endpoint="http://example.com/item", method="GET",
            mean_time=0.1, std_time=0.0, stable_content="ok",
        )
        engine = self._engine_with_response(elapsed_time=15.0)

        result = await engine._test_timing_based(
            endpoint="http://example.com/item?id=1", param="id", method="GET",
            baseline=quiet_baseline, session_id=None,
        )

        assert result is not None
        assert "SLEEP(3)" in result["payload"]


class TestTimingAttackerAdaptiveDelay(unittest.TestCase):
    def setUp(self):
        self.attacker = TimingAttacker(config={})

    def test_no_baseline_preserves_previous_flat_five_second_behavior(self):
        payloads = self.attacker.generate_timing_payloads("sqli", db_type="mysql")
        assert any("SLEEP(5)" in p for p in payloads)

    def test_baseline_latency_scales_delay_up(self):
        payloads = self.attacker.generate_timing_payloads("sqli", db_type="mysql", baseline_latency=4.0)
        # 3.0 + 4.0*1.5 = 9.0
        assert any("SLEEP(9)" in p for p in payloads)
        assert not any("SLEEP(5)" in p for p in payloads)

    def test_baseline_latency_bounded_to_ten(self):
        payloads = self.attacker.generate_timing_payloads("sqli", db_type="mysql", baseline_latency=50.0)
        assert any("SLEEP(10)" in p for p in payloads)

    def test_baseline_latency_floors_at_three(self):
        payloads = self.attacker.generate_timing_payloads("sqli", db_type="mysql", baseline_latency=0.0)
        assert any("SLEEP(3)" in p for p in payloads)

    def test_command_timing_payloads_scale_with_baseline(self):
        payloads = self.attacker.generate_timing_payloads("command", baseline_latency=4.0)
        assert any("sleep 9" in p for p in payloads)

    def test_generic_timing_payloads_scale_with_baseline(self):
        payloads = self.attacker.generate_timing_payloads("other", baseline_latency=4.0)
        assert any("SLEEP(9)" in p or "9" in p for p in payloads)


if __name__ == "__main__":
    unittest.main()
