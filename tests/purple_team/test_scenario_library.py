"""Unit tests for purple-team JSON scenario library."""

from __future__ import annotations

import unittest

from siorf.purple_team.scenarios import get_library_scenario, list_library_scenarios
from siorf.purple_team.templates import get_builtin_scenario, list_builtin_scenarios


class TestPurpleTeamScenarioLibrary(unittest.TestCase):
    def test_library_has_at_least_three_scenarios(self):
        items = list_library_scenarios()
        self.assertGreaterEqual(len(items), 3)
        for item in items:
            self.assertIn("scenario_id", item)
            self.assertIn("name", item)
            self.assertTrue(item["phases"])
            self.assertEqual(item.get("source"), "library")

    def test_get_library_scenario(self):
        items = list_library_scenarios()
        sid = items[0]["scenario_id"]
        found = get_library_scenario(sid)
        self.assertIsNotNone(found)
        self.assertEqual(found["scenario_id"], sid)
        self.assertIsNone(get_library_scenario("does-not-exist"))

    def test_templates_include_library(self):
        all_ids = {s["scenario_id"] for s in list_builtin_scenarios()}
        lib_ids = {s["scenario_id"] for s in list_library_scenarios()}
        self.assertTrue(lib_ids.issubset(all_ids))
        sample = next(iter(lib_ids))
        self.assertIsNotNone(get_builtin_scenario(sample))


if __name__ == "__main__":
    unittest.main()
