"""Scenario generation from a synced ATT&CK group catalog (group_scenarios.py).

Uses a temp catalog file so no network or prior sync is required. Verifies
phase shape (matches templates.py), kill-chain ordering, dedupe, execution_kind
passthrough, and the missing-group error.
"""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from siorf.purple_team import group_scenarios as gs

CATALOG = {
    "group_count": 1,
    "groups": [
        {
            "group_id": "G0016", "name": "APT29",
            "aliases": ["NOBELIUM", "Cozy Bear"],
            "technique_count": 4, "auto_executable": 1, "manual_only": 3,
            "tactics_covered": ["initial-access", "persistence", "credential-access", "reconnaissance"],
            "software": [{"software_id": "S0002", "name": "Mimikatz", "type": "malware"}],
            "techniques": [
                {"technique_id": "T1078.004", "name": "Cloud Accounts", "tactics": ["persistence"], "execution_kind": "manual", "mitigations": [{"mitigation_id": "M1032", "name": "MFA"}], "detection_strategies": []},
                {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "execution_kind": "exposed_service", "mitigations": [], "detection_strategies": ["Detect public-app exploitation"]},
                {"technique_id": "T1595.002", "name": "Vulnerability Scanning", "tactics": ["reconnaissance"], "execution_kind": "recon", "mitigations": [], "detection_strategies": []},
                {"technique_id": "T1606.002", "name": "SAML Tokens", "tactics": ["credential-access"], "execution_kind": "manual", "mitigations": [{"mitigation_id": "M1015", "name": "Active Directory Configuration"}], "detection_strategies": []},
                {"technique_id": "T1055", "name": "Process Injection", "tactics": ["defense-evasion"], "execution_kind": "binary_exploit_dev", "mitigations": [], "detection_strategies": []},
                # duplicate id -> should be collapsed to one phase
                {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "execution_kind": "exposed_service", "mitigations": [], "detection_strategies": ["Detect public-app exploitation"]},
            ],
        }
    ],
}


class TestBuildGroupScenario(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.path = Path(self._tmp.name) / "catalog.json"
        self.path.write_text(json.dumps(CATALOG), encoding="utf-8")
        self.scenario = gs.build_group_scenario("G0016", catalog_path=str(self.path))

    def tearDown(self):
        self._tmp.cleanup()

    def test_name_and_source(self):
        self.assertIn("APT29", self.scenario["name"])
        self.assertEqual(self.scenario["source"]["group_id"], "G0016")

    def test_dedupe_collapses_duplicate_technique(self):
        tids = [p["mitre_technique_id"] for p in self.scenario["phases"]]
        self.assertEqual(tids.count("T1190"), 1)
        self.assertEqual(len(self.scenario["phases"]), 5)

    def test_phases_ordered_by_killchain_tactic(self):
        order = [p["mitre_tactic_id"] for p in self.scenario["phases"]]
        # recon (TA0043), initial-access (TA0001), persistence (TA0003),
        # defense-evasion (TA0005), credential-access (TA0006)
        self.assertEqual(order, ["TA0043", "TA0001", "TA0003", "TA0005", "TA0006"])

    def test_binary_exploit_phase_annotated_for_shellcode(self):
        by_tid = {p["mitre_technique_id"]: p for p in self.scenario["phases"]}
        inj = by_tid["T1055"]
        self.assertTrue(inj.get("uses_shellcode"))
        self.assertIn("binary analysis", inj.get("requires", "").lower())
        self.assertIn("windows", inj.get("shellcode_targets", {}))
        # non-shellcode phase is not annotated
        self.assertNotIn("uses_shellcode", by_tid["T1190"])

    def test_phase_shape_matches_template(self):
        p = self.scenario["phases"][0]
        for key in ("phase_id", "title", "mitre_tactic_id", "mitre_technique_id",
                    "recommended_analysis_profile", "description", "execution_kind"):
            self.assertIn(key, p)
        self.assertTrue(p["phase_id"])
        self.assertTrue(p["title"])

    def test_execution_kind_passthrough(self):
        kinds = {p["mitre_technique_id"]: p["execution_kind"] for p in self.scenario["phases"]}
        self.assertEqual(kinds["T1595.002"], "recon")
        self.assertEqual(kinds["T1190"], "exposed_service")
        self.assertEqual(kinds["T1078.004"], "manual")

    def test_missing_group_raises(self):
        with self.assertRaises(gs.GroupScenarioError):
            gs.build_group_scenario("G9999", catalog_path=str(self.path))

    def test_phase_carries_expected_detection_and_mitigations(self):
        by_tid = {p["mitre_technique_id"]: p for p in self.scenario["phases"]}
        # credential-access phase should surface identity/IdP telemetry
        cred = by_tid["T1606.002"]
        self.assertTrue(cred["expected_detection"])
        self.assertTrue(any("identity" in s.lower() or "authentication" in s.lower() for s in cred["expected_detection"]))
        self.assertEqual([m["mitigation_id"] for m in cred["mitigations"]], ["M1015"])
        self.assertEqual(by_tid["T1190"]["mitigations"], [])

    def test_group_coverage(self):
        cov = gs.group_coverage("G0016", catalog_path=str(self.path))
        self.assertEqual(cov["technique_count"], 5)
        self.assertEqual(cov["auto_executable"], 3)   # T1190, T1595.002, T1055
        self.assertEqual(cov["manual_only"], 2)
        self.assertEqual(cov["techniques_with_mitigations"], 2)  # T1078.004, T1606.002
        self.assertEqual(cov["techniques_with_detection"], 1)    # T1190
        self.assertEqual(cov["software_count"], 1)
        tactics = [b["tactic"] for b in cov["by_tactic"]]
        self.assertEqual(tactics[0], "reconnaissance")  # kill-chain order

    def test_scenario_carries_tooling_and_phase_detection(self):
        self.assertEqual([s["software_id"] for s in self.scenario["tooling"]], ["S0002"])
        by_tid = {p["mitre_technique_id"]: p for p in self.scenario["phases"]}
        self.assertEqual(by_tid["T1190"]["detection_strategies"], ["Detect public-app exploitation"])
        self.assertEqual(by_tid["T1078.004"]["detection_strategies"], [])

    def test_missing_catalog_lists_nothing(self):
        self.assertEqual(gs.list_groups(catalog_path="/nonexistent/catalog.json"), [])


if __name__ == "__main__":
    unittest.main()
