import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator


def _job(config=None):
    return ScanJob(
        job_id="scan_kev_enrich",
        target="https://example.test",
        state=ScanState.RUNNING,
        config=config or {},
        created_at=time.time(),
        updated_at=time.time(),
    )


class TestNucleiNativeKevEnrichment(unittest.IsolatedAsyncioTestCase):
    """siorf/scanner_modules/p4_handlers.py::run_nuclei_native_templates
    already embeds the template's CVE id as plain text in
    finding["evidence"]["template_id"] (see _finding() call there).
    orchestrator.py::_enrich_findings_with_feed_intel already exists and
    generically regex-scans every finding for CVE-\\d{4}-\\d{4,7} anywhere in
    its fields, escalating severity to critical when the local feed store
    has that CVE flagged kev=True. This test proves those two already-
    existing pieces genuinely connect for a nuclei-native-shaped finding -
    no new production code needed, which is itself the thing worth
    verifying rather than assuming."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.normalized_path = Path(self.tmpdir.name) / "vulnerability_intel.json"
        # Synthetic KEV-flagged record - deterministic, no live network
        # dependency, no reliance on a specific real CVE staying in the
        # KEV catalog forever.
        fixture = {
            "generated_at": time.time(),
            "record_count": 1,
            "records": {
                "CVE-9999-00001": {
                    "id": "CVE-9999-00001",
                    "aliases": ["CVE-9999-00001"],
                    "sources": ["cisa_kev"],
                    "kev": True,
                    "title": "Synthetic KEV-listed vulnerability for testing",
                    "known_ransomware_campaign_use": "Unknown",
                },
                "CVE-9999-00002": {
                    "id": "CVE-9999-00002",
                    "aliases": ["CVE-9999-00002"],
                    "sources": ["nvd_recent"],
                    "severity": "MEDIUM",
                },
            },
        }
        self.normalized_path.write_text(json.dumps(fixture), encoding="utf-8")

    def tearDown(self):
        self.tmpdir.cleanup()

    async def test_nuclei_native_finding_with_kev_cve_is_escalated_to_critical(self):
        orch = Orchestrator({"feed_intel": {"normalized_path": str(self.normalized_path)}})
        job = _job()

        # Exact shape run_nuclei_native_templates's _finding() call produces
        # for a real template like CVE-2021-37598.yaml.
        nuclei_finding = {
            "id": "nuclei-native-templates-CVE-9999-00001",
            "title": "Some KEV-Listed Product - Vulnerability",
            "severity": "medium",
            "confidence": "high",
            "category": "Template Match (Real Nuclei Template)",
            "description": "Real nuclei template CVE-9999-00001 matched against https://example.test.",
            "evidence": {
                "module_id": "nuclei-native-templates",
                "template_id": "CVE-9999-00001",
                "template_path": "/tmp/rulepacks/active_nuclei/nuclei-templates/http/cves/9999/CVE-9999-00001.yaml",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-9999-00001"],
                "matched_status": 200,
            },
            "remediation": "Update to the latest version.",
        }

        enriched = await orch._enrich_findings_with_feed_intel(job, [nuclei_finding])

        self.assertEqual(len(enriched), 1)
        result = enriched[0]
        self.assertEqual(result["severity"], "critical")
        self.assertTrue(result["evidence"]["known_exploited"])
        self.assertEqual(result["evidence"]["known_exploited_source"], "local_feed_intel")
        self.assertTrue(result["feed_intelligence"]["kev"])
        self.assertIn("CVE-9999-00001", result["feed_intelligence"]["matched_ids"])

    async def test_nuclei_native_finding_with_non_kev_cve_is_not_escalated(self):
        orch = Orchestrator({"feed_intel": {"normalized_path": str(self.normalized_path)}})
        job = _job()

        nuclei_finding = {
            "id": "nuclei-native-templates-CVE-9999-00002",
            "title": "Some Minor Info Disclosure",
            "severity": "low",
            "confidence": "high",
            "category": "Template Match (Real Nuclei Template)",
            "description": "Real nuclei template CVE-9999-00002 matched.",
            "evidence": {"module_id": "nuclei-native-templates", "template_id": "CVE-9999-00002"},
            "remediation": "Review and patch.",
        }

        enriched = await orch._enrich_findings_with_feed_intel(job, [nuclei_finding])

        result = enriched[0]
        self.assertEqual(result["severity"], "low")  # unchanged - not KEV-listed
        self.assertFalse(result["feed_intelligence"]["kev"])

    async def test_finding_with_no_cve_reference_passes_through_unchanged(self):
        orch = Orchestrator({"feed_intel": {"normalized_path": str(self.normalized_path)}})
        job = _job()

        finding = {"id": "x", "severity": "medium", "evidence": {"note": "no cve here"}}
        enriched = await orch._enrich_findings_with_feed_intel(job, [finding])

        self.assertEqual(enriched[0]["severity"], "medium")
        self.assertNotIn("feed_intelligence", enriched[0])


if __name__ == "__main__":
    unittest.main()
