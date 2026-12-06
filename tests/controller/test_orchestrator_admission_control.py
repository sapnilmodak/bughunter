import asyncio
import time
import unittest
import unittest.mock
from unittest.mock import AsyncMock

from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator


def _job(job_id: str = "scan_admission") -> ScanJob:
    return ScanJob(
        job_id=job_id,
        target="https://example.test",
        state=ScanState.PENDING,
        config={},
        created_at=time.time(),
        updated_at=time.time(),
    )


class TestMaxConcurrentScans(unittest.TestCase):
    def test_auto_means_unlimited(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": "auto"}})
        self.assertIsNone(orch._max_concurrent_scans())

    def test_default_config_is_unlimited(self):
        orch = Orchestrator({})
        self.assertIsNone(orch._max_concurrent_scans())

    def test_explicit_int_is_used(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": 3}})
        self.assertEqual(orch._max_concurrent_scans(), 3)

    def test_zero_or_negative_clamped_to_one(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": 0}})
        self.assertEqual(orch._max_concurrent_scans(), 1)


class TestAdmissionControl(unittest.IsolatedAsyncioTestCase):
    async def test_admission_control_proceeds_immediately_when_under_capacity(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": 5}})
        orch.resource_manager.can_execute = lambda priority=0.5: (True, "Healthy state")
        job = _job()

        # Should return immediately without sleeping.
        await asyncio.wait_for(orch._admission_control(job), timeout=1.0)

    async def test_admission_control_waits_when_at_capacity_then_proceeds(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": 1}})
        orch.resource_manager.can_execute = lambda priority=0.5: (True, "Healthy state")
        orch.resource_manager.get_recommended_delay = lambda: 0.01

        # Register a "running" scan through the real path so its done-callback
        # (which frees the slot) is wired up, same as production usage.
        blocking_job = _job("scan_already_running")

        async def _short_lived():
            await asyncio.sleep(0.05)

        orch._execute_scan = AsyncMock(side_effect=_short_lived)
        orch._start_execution_task(blocking_job)
        self.assertEqual(len(orch._execution_tasks), 1)

        job = _job("scan_waiting")
        await asyncio.wait_for(orch._admission_control(job), timeout=2.0)

        # Slot should be free now — the blocking task finished and was
        # removed from _execution_tasks by its done-callback, which is what
        # let admission control proceed.
        self.assertNotIn(blocking_job.job_id, orch._execution_tasks)

    async def test_admission_control_waits_on_resource_exhaustion_then_proceeds(self):
        orch = Orchestrator({"scheduler": {"max_concurrent": "auto"}})
        orch.resource_manager.get_recommended_delay = lambda: 0.01

        calls = {"n": 0}

        def fake_can_execute(priority=0.5):
            calls["n"] += 1
            if calls["n"] < 3:
                return False, "System resources exhausted"
            return True, "Healthy state"

        orch.resource_manager.can_execute = fake_can_execute
        job = _job()

        await asyncio.wait_for(orch._admission_control(job), timeout=2.0)
        self.assertGreaterEqual(calls["n"], 3)

    async def test_admission_control_gives_up_after_max_wait_to_avoid_hang(self):
        """Permanently exhausted resources must not hang start_scan/resume_scan
        forever — _admission_control should give up and proceed once its
        wait ceiling (300s of simulated time) is reached."""
        orch = Orchestrator({"scheduler": {"max_concurrent": "auto"}})
        orch.resource_manager.can_execute = lambda priority=0.5: (False, "System resources exhausted")

        # Fake clock: each recommended delay is reported as 100s so the 300s
        # ceiling in _admission_control is crossed after a few real-time-fast
        # asyncio.sleep(100) calls, without the test itself taking 300s.
        orch.resource_manager.get_recommended_delay = lambda: 100.0

        real_sleep = asyncio.sleep

        async def fast_sleep(_seconds):
            await real_sleep(0)  # yield control without actually waiting

        with unittest.mock.patch("asyncio.sleep", fast_sleep):
            await asyncio.wait_for(orch._admission_control(_job()), timeout=5.0)
        # Reaching here (no TimeoutError from the outer wait_for) proves the
        # method returned instead of looping forever.


if __name__ == "__main__":
    unittest.main()
