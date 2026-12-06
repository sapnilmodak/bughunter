import time
import unittest
from unittest.mock import AsyncMock

from siorf.controller.models import ScanJob, ScanState
from siorf.controller.orchestrator import Orchestrator


class TestOrchestratorDetection(unittest.IsolatedAsyncioTestCase):
    async def test_detection_processes_all_tested_endpoints(self):
        orch = Orchestrator({})
        orch._persist_and_broadcast_progress = AsyncMock()
        orch._record_event = AsyncMock()

        job = ScanJob(
            job_id="scan_detection",
            target="https://example.test",
            state=ScanState.RUNNING,
            config={},
            created_at=time.time(),
            updated_at=time.time(),
        )

        attack_results = {
            "endpoints": [
                {
                    "url": "https://example.test/.git/",
                    "method": "GET",
                    "responses": [
                        {
                            "type": "security_misconfig",
                            "result": {
                                "payload": "",
                                "confidence": 0.9,
                                "severity": "medium",
                                "metrics": {"signature": 0.9, "validation": 0.9},
                                "evidence": {"detail": "hidden directory exposed"},
                            },
                        }
                    ],
                },
                {
                    "url": "https://example.test/search",
                    "method": "GET",
                    "responses": [
                        {
                            "type": "xss",
                            "parameter": "q",
                            "result": {
                                "payload": "<script>alert(1)</script>",
                                "confidence": 0.9,
                                "severity": "high",
                                "metrics": {"reflection": 0.9, "signature": 0.9},
                                "evidence": {"detail": "payload reflected"},
                            },
                        }
                    ],
                },
            ]
        }

        findings = await orch._run_detection(job, attack_results)

        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {finding["endpoint"] for finding in findings},
            {"https://example.test/.git/", "https://example.test/search"},
        )


if __name__ == "__main__":
    unittest.main()
