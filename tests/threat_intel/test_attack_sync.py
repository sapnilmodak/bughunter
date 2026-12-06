"""Pure STIX-bundle parsing for the full MITRE ATT&CK sync (attack_sync.py).

No network access here - `parse_enterprise_attack_bundle` is a pure
function over an in-memory dict, tested against a small hand-built
STIX-shaped fixture rather than the live ~600-technique feed.
"""

import unittest

from siorf.threat_intel.attack_sync import parse_enterprise_attack_bundle

FIXTURE_BUNDLE = {
    "type": "bundle",
    "objects": [
        {
            "type": "x-mitre-tactic",
            "name": "Initial Access",
            "x_mitre_shortname": "initial-access",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0001"}],
        },
        {
            "type": "x-mitre-tactic",
            "name": "Persistence",
            "x_mitre_shortname": "persistence",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0003"}],
        },
        {
            "type": "x-mitre-tactic",
            "name": "Reconnaissance",
            "x_mitre_shortname": "reconnaissance",
            "external_references": [{"source_name": "mitre-attack", "external_id": "TA0043"}],
        },
        {
            "type": "attack-pattern",
            "name": "Valid Accounts",
            "description": "Adversaries may obtain and abuse credentials.\nMore detail on the second line.",
            "x_mitre_platforms": ["SaaS", "IaaS"],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
                {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
            ],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}],
        },
        {
            "type": "attack-pattern",
            "name": "Revoked Technique",
            "description": "Should be excluded.",
            "x_mitre_platforms": ["Windows"],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            "revoked": True,
        },
        {
            "type": "attack-pattern",
            "name": "Reconnaissance-Only Technique",
            "description": "Has no STRIDE-mapped tactic, should be excluded.",
            "x_mitre_platforms": ["PRE"],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "reconnaissance"}],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1595"}],
        },
        {
            "type": "identity",
            "name": "Not a technique, should be ignored",
        },
    ],
}


class TestParseEnterpriseAttackBundle(unittest.TestCase):
    def test_produces_one_record_per_tactic_for_multi_tactic_techniques(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        valid_accounts_records = [r for r in records if r["technique_id"] == "T1078"]
        self.assertEqual(len(valid_accounts_records), 2)
        tactic_ids = {r["tactic_id"] for r in valid_accounts_records}
        self.assertEqual(tactic_ids, {"TA0001", "TA0003"})

    def test_excludes_revoked_techniques(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        self.assertFalse(any(r["technique_id"] == "T9999" for r in records))

    def test_excludes_tactics_with_no_stride_mapping(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        self.assertFalse(any(r["technique_id"] == "T1595" for r in records))

    def test_ignores_non_attack_pattern_objects(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        self.assertTrue(all("technique_id" in r for r in records))

    def test_description_is_first_line_only_and_truncated(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        record = next(r for r in records if r["technique_id"] == "T1078" and r["tactic_id"] == "TA0001")
        self.assertEqual(record["description"], "Adversaries may obtain and abuse credentials.")

    def test_platform_tags_are_mapped_and_deduplicated(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        record = next(r for r in records if r["technique_id"] == "T1078" and r["tactic_id"] == "TA0001")
        self.assertIn("saas", record["capability_tags"])
        self.assertIn("cloud", record["capability_tags"])

    def test_stride_categories_come_from_tactic_map(self):
        records = parse_enterprise_attack_bundle(FIXTURE_BUNDLE)
        initial_access_record = next(r for r in records if r["technique_id"] == "T1078" and r["tactic_id"] == "TA0001")
        self.assertIn("Spoofing", initial_access_record["stride_categories"])

    def test_empty_bundle_returns_empty_list(self):
        self.assertEqual(parse_enterprise_attack_bundle({"type": "bundle", "objects": []}), [])

    def test_missing_objects_key_does_not_raise(self):
        self.assertEqual(parse_enterprise_attack_bundle({}), [])


if __name__ == "__main__":
    unittest.main()
