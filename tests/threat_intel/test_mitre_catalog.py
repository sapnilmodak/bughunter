"""Curated MITRE ATT&CK technique catalog used for dynamic SaaS threat modeling."""

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from siorf.threat_intel import mitre_catalog
from siorf.threat_intel.mitre_catalog import TECHNIQUES, TechniqueCatalog, get_technique_catalog

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class TestMitreCatalogStructure(unittest.TestCase):
    def test_catalog_has_minimum_technique_count(self):
        self.assertGreaterEqual(len(TECHNIQUES), 20)

    def test_every_technique_has_required_fields(self):
        for item in TECHNIQUES:
            self.assertRegex(item["technique_id"], TECHNIQUE_ID_RE)
            self.assertTrue(item["name"])
            self.assertTrue(item["tactic_id"])
            self.assertTrue(item["tactic_name"])
            self.assertTrue(item["capability_tags"], msg=item["technique_id"])
            self.assertTrue(item["stride_categories"], msg=item["technique_id"])

    def test_technique_ids_are_unique(self):
        ids = [item["technique_id"] for item in TECHNIQUES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_get_technique_catalog_is_a_singleton(self):
        self.assertIs(get_technique_catalog(), get_technique_catalog())


class TestTechniqueCatalogSelect(unittest.TestCase):
    def setUp(self):
        self.catalog = TechniqueCatalog()

    def test_select_ranks_by_tag_overlap_and_breaks_ties_by_id(self):
        results = self.catalog.select({"oauth2", "oidc", "saml_sso"}, stride_category="Spoofing")
        self.assertTrue(results)
        self.assertEqual(results[0]["technique_id"], "T1078")
        scores = [item["selection_score"] for item in results]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_select_only_returns_techniques_matching_stride_category(self):
        results = self.catalog.select({"kubernetes", "containers"}, stride_category="Denial of Service")
        self.assertTrue(results)
        for item in results:
            self.assertIn("Denial of Service", item["stride_categories"])

    def test_select_falls_back_to_stride_only_when_no_capability_match(self):
        results = self.catalog.select(set(), stride_category="Repudiation")
        self.assertTrue(results)
        for item in results:
            self.assertIn("Repudiation", item["stride_categories"])

    def test_select_returns_empty_when_no_stride_and_no_tag_overlap(self):
        results = self.catalog.select({"totally-unrelated-tag-xyz"})
        self.assertEqual(results, [])

    def test_select_respects_limit(self):
        results = self.catalog.select({"aws", "kubernetes", "cloud"}, limit=2)
        self.assertLessEqual(len(results), 2)

    def test_select_caps_limit_at_five_even_when_asked_for_more(self):
        results = self.catalog.select({"aws", "kubernetes", "cloud", "ci_cd", "containers"}, limit=50)
        self.assertLessEqual(len(results), 5)

    def test_select_is_deterministic_across_calls(self):
        first = self.catalog.select({"identity"}, stride_category="Elevation of Privilege")
        second = self.catalog.select({"identity"}, stride_category="Elevation of Privilege")
        self.assertEqual([item["technique_id"] for item in first], [item["technique_id"] for item in second])

    def test_select_respects_tactic_filter(self):
        results = self.catalog.select({"aws", "kubernetes"}, tactic_filter={"TA0040"})
        self.assertTrue(results)
        for item in results:
            self.assertEqual(item["tactic_id"], "TA0040")


class TestCatalogReload(unittest.TestCase):
    def test_a_synced_cache_replaces_the_cached_catalog_without_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "catalog.json"
            with patch.object(mitre_catalog, "SYNCED_CACHE_PATH", cache):
                self.assertEqual(get_technique_catalog().source, "curated_fallback")
                cache.write_text(json.dumps({"techniques": TECHNIQUES[:2]}), encoding="utf-8")
                synced = get_technique_catalog()
                self.assertEqual(synced.source, "synced_attack_feed")
                self.assertEqual(len(synced.techniques), 2)
                self.assertIs(synced, get_technique_catalog())


if __name__ == "__main__":
    unittest.main()
