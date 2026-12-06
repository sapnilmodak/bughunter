"""Sigma/YARA stub generation (detection_stubs.py). Stubs are non-functional
skeletons carrying real ATT&CK IDs/tags; detection logic is left inert."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from siorf.purple_team import detection_stubs as ds

CATALOG = {
    "groups": [
        {
            "group_id": "G0016", "name": "APT29", "aliases": [],
            "technique_count": 2, "auto_executable": 1, "manual_only": 1,
            "tactics_covered": ["initial-access", "persistence"],
            "techniques": [
                {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "execution_kind": "exposed_service", "mitigations": []},
                {"technique_id": "T1078.004", "name": "Cloud Accounts", "tactics": ["persistence"], "execution_kind": "manual", "mitigations": []},
                {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "execution_kind": "exposed_service", "mitigations": []},
            ],
        }
    ],
}

TECH = {"technique_id": "T1078.004", "name": "Cloud Accounts", "tactics": ["persistence"]}


class TestSigmaStub(unittest.TestCase):
    def setUp(self):
        self.s = ds.sigma_stub(TECH, "APT29", "G0016")

    def test_has_technique_id_and_attack_tag(self):
        self.assertIn("T1078.004", self.s)
        self.assertIn("attack.t1078.004", self.s)
        self.assertIn("attack.persistence", self.s)

    def test_marked_stub_and_reference(self):
        self.assertIn("[STUB]", self.s)
        self.assertIn("attack.mitre.org/techniques/T1078/004", self.s)

    def test_deterministic_id(self):
        self.assertEqual(self.s, ds.sigma_stub(TECH, "APT29", "G0016"))


class TestYaraStub(unittest.TestCase):
    def setUp(self):
        self.y = ds.yara_stub(TECH, "APT29", "G0016")

    def test_valid_rule_name_and_meta(self):
        self.assertIn("rule emu_G0016_T1078_004", self.y)
        self.assertIn('mitre_attack = "T1078.004"', self.y)

    def test_condition_is_inert(self):
        # STUB must not match anything until filled in
        self.assertIn("false and $todo", self.y)


class TestDetectionPack(unittest.TestCase):
    def test_pack_dedupes_and_sorts(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "catalog.json"
            path.write_text(json.dumps(CATALOG), encoding="utf-8")
            pack = ds.generate_detection_pack("G0016", catalog_path=str(path))
        self.assertEqual(pack["count"], 2)  # duplicate T1190 collapsed
        tids = [i["technique_id"] for i in pack["items"]]
        self.assertEqual(tids, sorted(tids))
        for item in pack["items"]:
            self.assertIn("sigma", item)
            self.assertIn("yara", item)


if __name__ == "__main__":
    unittest.main()
