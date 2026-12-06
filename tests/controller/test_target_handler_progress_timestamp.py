import time
import unittest

from siorf.controller.target_handler import Target, TargetHandler


class TestTargetHandlerProgressTimestamp(unittest.TestCase):
    """Regression test: update_progress recorded
    `time.time() if 'time' in __builtins__ else 0` — `time` is imported at
    module scope, never a builtin, so that condition was always False and
    every progress update silently recorded timestamp=0 instead of the
    real current time."""

    def test_update_progress_records_a_real_current_timestamp(self):
        handler = TargetHandler(config={})
        target = Target(url="https://example.test", domain="example.test", priority=1, metadata={})

        before = time.time()
        handler.update_progress(target, status="running", findings_count=2)
        after = time.time()

        recorded = handler.scan_progress[target.url]["timestamp"]
        assert recorded != 0
        assert before <= recorded <= after

    def test_update_progress_stores_correct_status_and_findings(self):
        handler = TargetHandler(config={})
        target = Target(url="https://example.test", domain="example.test", priority=1, metadata={})

        handler.update_progress(target, status="completed", findings_count=5)

        entry = handler.scan_progress[target.url]
        assert entry["status"] == "completed"
        assert entry["findings_count"] == 5


if __name__ == "__main__":
    unittest.main()
