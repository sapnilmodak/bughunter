"""GroupSyncLoop: off by default, opt-in, and a tick records the sync result
without needing the network (GroupSyncManager is patched)."""

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from siorf.threat_intel.group_sync_loop import GroupSyncLoop


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TestGroupSyncLoop(unittest.TestCase):
    def test_disabled_by_default(self):
        loop = GroupSyncLoop()
        self.assertFalse(loop.enabled)
        self.assertFalse(loop.start())
        self.assertFalse(loop.status()["running"])

    def test_default_interval_weekly(self):
        self.assertEqual(GroupSyncLoop().interval_seconds, 604800)

    def test_tick_records_result(self):
        loop = GroupSyncLoop(config={"enabled": True})
        fake = AsyncMock(return_value={"status": "ok", "group_count": 174})
        with patch("siorf.threat_intel.group_sync.GroupSyncManager") as mgr:
            mgr.return_value.sync = fake
            run(loop._tick())
        self.assertEqual(loop.status()["last_result"], {"status": "ok", "group_count": 174})
        self.assertIsNotNone(loop.status()["last_tick"])

    def test_tick_swallows_errors(self):
        loop = GroupSyncLoop(config={"enabled": True})
        with patch("siorf.threat_intel.group_sync.GroupSyncManager") as mgr:
            mgr.return_value.sync = AsyncMock(side_effect=RuntimeError("boom"))
            run(loop._tick())
        self.assertIn("error", loop.status()["last_result"])


if __name__ == "__main__":
    unittest.main()
