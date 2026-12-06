"""Command Center overview aggregator (siorf/api/routers/command_center.py)."""

import unittest

from siorf.api.routers import command_center as cc


class TestStateNormalization(unittest.TestCase):
    def test_dict_status_field_is_read(self):
        self.assertEqual(cc._state_value({"status": "Running"}), "running")

    def test_object_state_enum_value_is_read(self):
        class FakeState:
            value = "COMPLETED"

        class FakeScan:
            state = FakeState()

        self.assertEqual(cc._state_value(FakeScan()), "completed")

    def test_missing_state_defaults_to_empty_string(self):
        self.assertEqual(cc._state_value({}), "")


class TestSummarize(unittest.TestCase):
    def test_buckets_by_active_failed_completed(self):
        items = [{"status": "running"}, {"status": "completed"}, {"status": "failed"}, {"status": "pending"}]
        summary = cc._summarize(items)
        self.assertEqual(summary["active"], 2)  # running + pending
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["completed"], 1)
        self.assertEqual(summary["total"], 4)

    def test_empty_list_is_all_zero(self):
        summary = cc._summarize([])
        self.assertEqual(summary, {"active": 0, "completed": 0, "failed": 0, "total": 0, "last_activity_at": None})

    def test_last_activity_picks_max_timestamp(self):
        items = [{"status": "completed", "updated_at": 100.0}, {"status": "completed", "updated_at": 500.0}]
        self.assertEqual(cc._summarize(items)["last_activity_at"], 500.0)

    def test_non_numeric_timestamp_does_not_raise(self):
        items = [{"status": "completed", "updated_at": "not-a-number"}]
        summary = cc._summarize(items)
        self.assertIsNone(summary["last_activity_at"])


class TestZoneFetcherRegistry(unittest.TestCase):
    def test_every_zone_id_matches_a_frontend_zone(self):
        expected_ids = {
            "sast", "dast", "sca", "container", "secrets", "mobile",
            "cspm", "binary", "codeaudit", "scannerintel", "exploit", "purple",
        }
        self.assertEqual(set(cc.ZONE_FETCHERS.keys()), expected_ids)

    def test_every_fetcher_is_callable(self):
        for zone_id, (fetcher, _permission) in cc.ZONE_FETCHERS.items():
            self.assertTrue(callable(fetcher), msg=zone_id)


class TestFetchZonePermissionGating(unittest.IsolatedAsyncioTestCase):
    async def test_restricted_when_user_lacks_permission(self):
        from siorf.api.auth.rbac import Permission

        async def never_called():
            raise AssertionError("fetcher must not run when permission is missing")

        zone_id, result = await cc._fetch_zone("sast", never_called, Permission.SAST_READ, user_permissions=[])
        self.assertEqual(zone_id, "sast")
        self.assertEqual(result["status"], "restricted")

    async def test_unavailable_when_fetcher_raises(self):
        from siorf.api.auth.rbac import Permission

        async def boom():
            raise RuntimeError("service down")

        _zone_id, result = await cc._fetch_zone(
            "sast", boom, Permission.SAST_READ, user_permissions=[Permission.SAST_READ.value]
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("service down", result["error"])

    async def test_ok_result_passes_through_when_permitted(self):
        from siorf.api.auth.rbac import Permission

        async def fine():
            return {"status": "ok", "active": 3, "completed": 1, "failed": 0, "total": 4, "last_activity_at": None}

        _zone_id, result = await cc._fetch_zone(
            "sast", fine, Permission.SAST_READ, user_permissions=[Permission.SAST_READ.value]
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["active"], 3)


if __name__ == "__main__":
    unittest.main()
