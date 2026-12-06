"""Built-in purple-team scenario templates."""

import unittest

from siorf.purple_team.templates import get_builtin_scenario, list_builtin_scenarios


class TestPurpleTeamTemplates(unittest.TestCase):
    def test_list_has_builtin_chains(self):
        scenarios = list_builtin_scenarios()
        self.assertGreaterEqual(len(scenarios), 3)
        ids = {s["scenario_id"] for s in scenarios}
        self.assertIn("builtin-enterprise-impact-chain", ids)

    def test_each_phase_has_mitre_and_profile(self):
        for s in list_builtin_scenarios():
            self.assertTrue(s["phases"])
            for p in s["phases"]:
                self.assertIn("phase_id", p)
                self.assertIn("mitre_tactic_id", p)
                self.assertIn("recommended_analysis_profile", p)

    def test_get_missing_returns_none(self):
        self.assertIsNone(get_builtin_scenario("does-not-exist"))


if __name__ == "__main__":
    unittest.main()
