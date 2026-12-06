import asyncio
import unittest

from siorf.controller.worker_pool import WorkerPool


async def _quick_task(n: int) -> int:
    return n * 2


class TestWorkerPoolCompletedRetention(unittest.IsolatedAsyncioTestCase):
    async def test_completed_tasks_stays_bounded_under_load(self):
        """Regression test: completed_tasks stored every finished Task
        object forever with no eviction, growing without bound over a
        long-running process handling many tasks (discovery crawling,
        attack phases, etc. all submit through WorkerPool). With retention
        capped, the dict must never exceed the configured limit even after
        submitting far more tasks than that.

        Note: with a cap this low relative to the number of tasks, early
        tasks' results are expected to be evicted before they could be
        fetched — that's the tradeoff the cap exists for. This test only
        checks the bound holds and that the most recently completed task's
        result is still retrievable, not that every task's result survives.
        """
        pool = WorkerPool(config={"max_workers": 4, "max_concurrent": 4, "max_completed_retention": 20})
        await pool.start()
        try:
            task_ids = []
            for i in range(100):
                task_id = await pool.submit(_quick_task, i)
                task_ids.append(task_id)

            # Wait for every submitted task to finish (by total count, not
            # by fetching each result individually — fetching in submission
            # order would race against eviction of the earliest ones).
            deadline = asyncio.get_event_loop().time() + 10.0
            while pool.stats["total_completed"] + pool.stats["total_failed"] < len(task_ids):
                if asyncio.get_event_loop().time() > deadline:
                    self.fail("Tasks did not finish within the test deadline")
                await asyncio.sleep(0.05)

            self.assertLessEqual(len(pool.completed_tasks), 20)
            self.assertLessEqual(len(pool._completed_order), 20)

            # The most recently submitted/completed task's result must
            # still be retrievable — the cap evicts the oldest, not the
            # newest.
            last_result = await pool.get_result(task_ids[-1], timeout=1.0)
            self.assertEqual(last_result, 99 * 2)
        finally:
            await pool.shutdown(wait=False)

    async def test_get_result_still_works_for_recent_tasks(self):
        pool = WorkerPool(config={"max_workers": 2, "max_concurrent": 2, "max_completed_retention": 5})
        await pool.start()
        try:
            task_id = await pool.submit(_quick_task, 21)
            result = await pool.get_result(task_id, timeout=5.0)
            self.assertEqual(result, 42)
        finally:
            await pool.shutdown(wait=False)

    async def test_default_retention_is_bounded_not_unlimited(self):
        """No explicit config -> should still default to a concrete cap
        (1000), not grow forever like the pre-fix behavior did."""
        pool = WorkerPool(config={"max_workers": 2, "max_concurrent": 2})
        self.assertEqual(pool.max_completed_retention, 1000)

    async def test_invalid_retention_config_falls_back_to_default(self):
        pool = WorkerPool(config={"max_completed_retention": "not-a-number"})
        self.assertEqual(pool.max_completed_retention, 1000)

    async def test_task_ids_are_unique_under_rapid_submission(self):
        """Regression test: task_id was f"task_{int(time.time() * 1000000)}"
        with no uniqueness guarantee beyond clock resolution. On this
        machine, time.time() returned an identical value across many
        back-to-back calls, so rapid submit() calls all produced the same
        task_id — later submissions silently overwrote earlier ones in
        active_tasks/completed_tasks, corrupting get_result() and risking
        `del self.active_tasks[task.id]` deleting a different in-flight
        task's entry entirely."""
        pool = WorkerPool(config={"max_workers": 2, "max_concurrent": 2})
        task_ids = [await pool.submit(_quick_task, i) for i in range(50)]

        self.assertEqual(len(task_ids), len(set(task_ids)))
        await pool.shutdown(wait=False)


if __name__ == "__main__":
    unittest.main()
