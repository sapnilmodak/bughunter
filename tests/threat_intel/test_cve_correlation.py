"""Tech-stack -> already-ingested CVE template correlation (cve_correlation.py)."""

import unittest

from siorf.storage.cve_template_repository import CveTemplateRepository
from siorf.storage.database import Database
from siorf.threat_intel.cve_correlation import correlate_tech_stack_cves, has_high_severity_match


class TestCorrelateTechStackCves(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.repo = CveTemplateRepository(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_returns_empty_when_no_cve_templates_ingested(self) -> None:
        matches = await correlate_tech_stack_cves(self.repo, {"fastapi", "postgresql"})
        self.assertEqual(matches, [])

    async def test_finds_real_matches_for_declared_stack_components(self) -> None:
        await self.repo.upsert_metadata_batch(
            [
                {"cve_id": "CVE-2024-1111", "source": "nvd", "title": "FastAPI request smuggling", "description": "x", "severity": "high", "cvss_score": 8.1},
                {"cve_id": "CVE-2023-2222", "source": "nvd", "title": "Unrelated product bug", "description": "x", "severity": "low", "cvss_score": 2.0},
            ]
        )
        matches = await correlate_tech_stack_cves(self.repo, {"fastapi", "tenant", "oauth2"})
        cve_ids = {m["cve_id"] for m in matches}
        self.assertIn("CVE-2024-1111", cve_ids)
        self.assertNotIn("CVE-2023-2222", cve_ids)

    async def test_excludes_non_product_structural_tags(self) -> None:
        await self.repo.upsert_metadata_batch(
            [{"cve_id": "CVE-2024-3333", "source": "nvd", "title": "tenant isolation bug", "description": "x", "severity": "medium", "cvss_score": 5.0}]
        )
        # "tenant" is a structural tag we deliberately exclude from product search.
        matches = await correlate_tech_stack_cves(self.repo, {"tenant", "api", "oauth2"})
        self.assertEqual(matches, [])

    async def test_deduplicates_across_multiple_matching_tags(self) -> None:
        await self.repo.upsert_metadata_batch(
            [{"cve_id": "CVE-2024-4444", "source": "nvd", "title": "postgresql fastapi integration bug", "description": "x", "severity": "critical", "cvss_score": 9.8}]
        )
        matches = await correlate_tech_stack_cves(self.repo, {"postgresql", "fastapi"})
        self.assertEqual(len([m for m in matches if m["cve_id"] == "CVE-2024-4444"]), 1)


class TestHasHighSeverityMatch(unittest.TestCase):
    def test_true_for_critical_or_high(self):
        self.assertTrue(has_high_severity_match([{"severity": "Critical"}]))
        self.assertTrue(has_high_severity_match([{"severity": "high"}]))

    def test_false_for_low_medium_or_empty(self):
        self.assertFalse(has_high_severity_match([{"severity": "medium"}]))
        self.assertFalse(has_high_severity_match([]))


if __name__ == "__main__":
    unittest.main()
