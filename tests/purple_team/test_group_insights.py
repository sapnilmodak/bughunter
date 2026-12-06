"""Business-impact framing and ATT&CK Navigator export (group_insights.py)."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from siorf.purple_team import group_insights as gi

CATALOG = {
    "groups": [
        {
            "group_id": "G0016", "name": "APT29", "aliases": [],
            "software": [{"software_id": "S0002", "name": "Mimikatz", "type": "malware"}],
            "techniques": [
                {"technique_id": "T1486", "name": "Data Encrypted for Impact", "tactics": ["impact"], "execution_kind": "manual", "detection_strategies": []},
                {"technique_id": "T1114", "name": "Email Collection", "tactics": ["collection"], "execution_kind": "manual", "detection_strategies": []},
                {"technique_id": "T1078", "name": "Valid Accounts", "tactics": ["persistence", "credential-access"], "execution_kind": "manual", "detection_strategies": ["Detect anomalous logon"]},
                {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "execution_kind": "exposed_service", "detection_strategies": []},
            ],
        }
    ],
}


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.path = Path(self._tmp.name) / "catalog.json"
        self.path.write_text(json.dumps(CATALOG), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()


class TestBusinessImpact(_Base):
    def test_severe_when_destructive_present(self):
        bi = gi.business_impact("G0016", catalog_path=str(self.path))
        self.assertEqual(bi["overall_rating"], "severe")  # T1486 impact
        keys = {c["key"] for c in bi["categories"]}
        self.assertIn("availability_destruction", keys)
        self.assertIn("data_confidentiality", keys)
        self.assertIn("identity_compromise", keys)

    def test_categories_cite_real_techniques(self):
        bi = gi.business_impact("G0016", catalog_path=str(self.path))
        dest = next(c for c in bi["categories"] if c["key"] == "availability_destruction")
        self.assertEqual(dest["example_techniques"][0]["technique_id"], "T1486")

    def test_not_a_loss_estimate(self):
        bi = gi.business_impact("G0016", catalog_path=str(self.path))
        self.assertIn("not a quantitative", bi["basis"].lower())


class TestDetectionGaps(_Base):
    def test_gaps_vs_covered(self):
        g = gi.detection_gaps("G0016", catalog_path=str(self.path))
        self.assertEqual(g["technique_count"], 4)
        self.assertEqual(g["with_detection"], 1)   # only T1078 has a strategy
        self.assertEqual(g["gap_count"], 3)
        gap_ids = {x["technique_id"] for x in g["gaps"]}
        self.assertIn("T1486", gap_ids)
        self.assertNotIn("T1078", gap_ids)
        self.assertEqual([s["software_id"] for s in g["tooling"]], ["S0002"])


class TestCoverageHeatmap(_Base):
    def test_frequency_layer(self):
        layer = gi.coverage_navigator_layer(catalog_path=str(self.path))
        self.assertEqual(layer["domain"], "enterprise-attack")
        by = {t["techniqueID"]: t for t in layer["techniques"]}
        # single group fixture -> every technique used by 1 actor
        self.assertEqual(by["T1486"]["score"], 1)
        self.assertIn("G0016", by["T1486"]["comment"])
        self.assertEqual(layer["gradient"]["maxValue"], 1)


class TestNavigatorLayer(_Base):
    def test_layer_shape(self):
        layer = gi.navigator_layer("G0016", catalog_path=str(self.path))
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(len(layer["techniques"]), 4)
        by = {t["techniqueID"]: t for t in layer["techniques"]}
        self.assertEqual(by["T1190"]["score"], 2)   # auto
        self.assertEqual(by["T1486"]["score"], 1)    # manual
        self.assertIn("gradient", layer)
        self.assertTrue(layer["legendItems"])


if __name__ == "__main__":
    unittest.main()
