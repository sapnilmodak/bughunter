"""Pure STIX-bundle parsing for ATT&CK group -> technique sync (group_sync.py).

No network: `parse_group_bundle` is a pure function over an in-memory dict,
tested against a small hand-built STIX-shaped fixture.
"""

import unittest

from siorf.threat_intel.group_sync import classify_execution_kind, parse_group_bundle


def _group(stix_id, ext_id, name, aliases=None, revoked=False, deprecated=False):
    o = {
        "type": "intrusion-set", "id": stix_id, "name": name,
        "aliases": aliases or [],
        "external_references": [{"source_name": "mitre-attack", "external_id": ext_id}],
    }
    if revoked:
        o["revoked"] = True
    if deprecated:
        o["x_mitre_deprecated"] = True
    return o


def _tech(stix_id, ext_id, name, tactics, revoked=False):
    o = {
        "type": "attack-pattern", "id": stix_id, "name": name,
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
        "external_references": [{"source_name": "mitre-attack", "external_id": ext_id}],
    }
    if revoked:
        o["revoked"] = True
    return o


def _uses(src, tgt):
    return {"type": "relationship", "relationship_type": "uses", "source_ref": src, "target_ref": tgt}


def _coa(stix_id, ext_id, name):
    return {
        "type": "course-of-action", "id": stix_id, "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": ext_id}],
    }


def _mitigates(src, tgt):
    return {"type": "relationship", "relationship_type": "mitigates", "source_ref": src, "target_ref": tgt}


def _software(stix_id, ext_id, name, kind="tool"):
    return {
        "type": kind, "id": stix_id, "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": ext_id}],
    }


def _strategy(stix_id, name):
    return {"type": "x-mitre-detection-strategy", "id": stix_id, "name": name}


def _detects(src, tgt):
    return {"type": "relationship", "relationship_type": "detects", "source_ref": src, "target_ref": tgt}


FIXTURE = {
    "type": "bundle",
    "objects": [
        _group("intrusion-set--a", "G0001", "Alpha", aliases=["Alpha", "ALIAS1", "ALIAS2"]),
        _group("intrusion-set--b", "G0002", "Bravo"),               # no techniques -> dropped
        _group("intrusion-set--r", "G0003", "Revoked", revoked=True),
        _tech("attack-pattern--1", "T1190", "Exploit Public-Facing Application", ["initial-access"]),
        _tech("attack-pattern--2", "T1078.004", "Cloud Accounts", ["persistence"]),
        _tech("attack-pattern--x", "T9999", "Revoked Tech", ["execution"], revoked=True),
        _coa("course-of-action--m1", "M1030", "Network Segmentation"),
        _coa("course-of-action--m2", "M1018", "User Account Management"),
        _software("tool--cs", "S0154", "Cobalt Strike", kind="tool"),
        _software("malware--mk", "S0002", "Mimikatz", kind="malware"),
        _strategy("x-mitre-detection-strategy--d1", "Detect exploit of public app"),
        _uses("intrusion-set--a", "attack-pattern--1"),
        _uses("intrusion-set--a", "attack-pattern--2"),
        _uses("intrusion-set--a", "attack-pattern--x"),   # revoked target -> skipped
        _uses("intrusion-set--a", "tool--cs"),            # group -> software
        _uses("intrusion-set--a", "malware--mk"),
        _uses("intrusion-set--r", "attack-pattern--1"),   # revoked group -> absent
        _mitigates("course-of-action--m1", "attack-pattern--1"),  # T1190 <- M1030
        _mitigates("course-of-action--m2", "attack-pattern--2"),  # T1078.004 <- M1018
        _detects("x-mitre-detection-strategy--d1", "attack-pattern--1"),  # T1190 detection
        {"type": "identity", "name": "ignored"},
    ],
}


class TestClassify(unittest.TestCase):
    def test_exploit_technique_is_auto(self):
        self.assertEqual(classify_execution_kind("T1190"), "exposed_service")

    def test_subtechnique_inherits_base(self):
        self.assertEqual(classify_execution_kind("T1595.002"), "recon")

    def test_unmapped_is_manual(self):
        self.assertEqual(classify_execution_kind("T1078.004"), "manual")

    def test_shellcode_techniques_are_binary_exploit_dev(self):
        self.assertEqual(classify_execution_kind("T1055"), "binary_exploit_dev")
        self.assertEqual(classify_execution_kind("T1055.001"), "binary_exploit_dev")
        self.assertEqual(classify_execution_kind("T1620"), "binary_exploit_dev")
        self.assertEqual(classify_execution_kind("T1203"), "binary_exploit_dev")


class TestParseGroupBundle(unittest.TestCase):
    def setUp(self):
        self.catalog = parse_group_bundle(FIXTURE)
        self.by_id = {g["group_id"]: g for g in self.catalog}

    def test_only_groups_with_techniques_kept(self):
        self.assertIn("G0001", self.by_id)
        self.assertNotIn("G0002", self.by_id)   # no techniques

    def test_revoked_group_excluded(self):
        self.assertNotIn("G0003", self.by_id)

    def test_alias_excludes_own_name(self):
        self.assertEqual(self.by_id["G0001"]["aliases"], ["ALIAS1", "ALIAS2"])

    def test_revoked_target_technique_skipped(self):
        tids = {t["technique_id"] for t in self.by_id["G0001"]["techniques"]}
        self.assertEqual(tids, {"T1190", "T1078.004"})

    def test_execution_kind_tagged(self):
        g = self.by_id["G0001"]
        kinds = {t["technique_id"]: t["execution_kind"] for t in g["techniques"]}
        self.assertEqual(kinds["T1190"], "exposed_service")
        self.assertEqual(kinds["T1078.004"], "manual")

    def test_auto_and_manual_counts(self):
        g = self.by_id["G0001"]
        self.assertEqual(g["technique_count"], 2)
        self.assertEqual(g["auto_executable"], 1)
        self.assertEqual(g["manual_only"], 1)

    def test_mitigations_mapped_to_technique(self):
        techs = {t["technique_id"]: t for t in self.by_id["G0001"]["techniques"]}
        self.assertEqual(
            [m["mitigation_id"] for m in techs["T1190"]["mitigations"]], ["M1030"]
        )
        self.assertEqual(techs["T1190"]["mitigations"][0]["name"], "Network Segmentation")
        self.assertEqual(
            [m["mitigation_id"] for m in techs["T1078.004"]["mitigations"]], ["M1018"]
        )

    def test_group_software_mapped(self):
        sw = {s["software_id"]: s for s in self.by_id["G0001"]["software"]}
        self.assertEqual(sw["S0154"]["name"], "Cobalt Strike")
        self.assertEqual(sw["S0154"]["type"], "tool")
        self.assertEqual(sw["S0002"]["type"], "malware")

    def test_detection_strategies_mapped(self):
        techs = {t["technique_id"]: t for t in self.by_id["G0001"]["techniques"]}
        self.assertEqual(techs["T1190"]["detection_strategies"], ["Detect exploit of public app"])
        self.assertEqual(techs["T1078.004"]["detection_strategies"], [])

    def test_empty_bundle(self):
        self.assertEqual(parse_group_bundle({"type": "bundle", "objects": []}), [])

    def test_missing_objects_key(self):
        self.assertEqual(parse_group_bundle({}), [])


if __name__ == "__main__":
    unittest.main()
