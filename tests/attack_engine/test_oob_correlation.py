"""OOB canary mint + observation correlation (Phase 1 production wire)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from siorf.attack_engine.authenticated_orchestrator import AuthenticatedAttackOrchestrator
from siorf.attack_engine.exploitdb_guided_tester import ExploitDBGuidedTester
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator


class TestOOBCorrelation(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.storage = str(Path(self._tmpdir.name) / "oob.jsonl")
        self.collaborator = AirgappedCollaborator(storage_path=self.storage)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_create_canary_and_observations_for(self):
        canary = self.collaborator.create_canary("scan-1", "ssrf", "https://example.test/fetch")
        self.assertTrue(canary["token"].startswith("siorf-ssrf-"))
        self.assertEqual(self.collaborator.observations_for(canary["token"]), [])

        event = self.collaborator.record_observation(
            canary["token"],
            source="mock-listener",
            raw_event={"protocol": "http", "path": canary["http_path"]},
        )
        self.assertEqual(event["type"], "observation")

        observed = self.collaborator.observations_for(canary["token"])
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["source"], "mock-listener")
        self.assertEqual(observed[0]["token"], canary["token"])

    async def test_authenticated_orchestrator_polls_observations_for(self):
        orch = AuthenticatedAttackOrchestrator(config={"oob_storage_path": self.storage})
        result = await orch.run_post_detection(
            scan_id="scan-2",
            target="https://t.example",
            discovery_results={},
            findings=[{"vulnerability": "ssrf", "endpoint": "https://t.example"}],
        )
        self.assertGreaterEqual(result["stats"]["oob_canaries"], 1)
        for minted in result["oob_canaries"]:
            self.assertIn("observations", minted)
            self.assertIn("oob_confirmed", minted)
            self.assertIsInstance(minted["observations"], list)

    async def test_authenticated_orchestrator_confirms_when_minted_token_observed(self):
        orch = AuthenticatedAttackOrchestrator(config={"oob_storage_path": self.storage})
        original_create = orch.collaborator.create_canary

        def create_and_observe(scan_id, family, endpoint):
            canary = original_create(scan_id, family, endpoint)
            orch.collaborator.record_observation(
                canary["token"], source="mock-listener", raw_event={"protocol": "dns"}
            )
            return canary

        with patch.object(orch.collaborator, "create_canary", side_effect=create_and_observe):
            result = await orch.run_post_detection(
                scan_id="scan-3",
                target="https://t.example",
                discovery_results={},
                findings=[{"vulnerability": "xxe", "endpoint": "https://t.example/xml"}],
            )

        self.assertEqual(result["stats"]["oob_confirmed"], 1)
        self.assertTrue(result["oob_canaries"][0]["oob_confirmed"])
        self.assertEqual(len(result["oob_canaries"][0]["observations"]), 1)

    async def test_exploitdb_guided_tester_correlates_oob_canary(self):
        tester = ExploitDBGuidedTester(
            config={"oob_storage_path": self.storage, "payloads_per_finding": 5}
        )
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.body = b"ok"
        mock_response.headers = {}
        mock_response.elapsed_time = 0.01

        async def fake_send(method, endpoint, parameter, payload):
            return mock_response

        try:
            with patch.object(tester, "_send", side_effect=fake_send), patch.object(
                tester, "_observe", return_value={"matched": False}
            ):
                payloads = tester._safe_payloads(
                    "scan-abcdef12", "https://t.example", "ssrf", []
                )
                oob_payloads = [p for p in payloads if p.get("oob_token")]
                self.assertTrue(oob_payloads)
                token = oob_payloads[0]["oob_token"]
                tester.collaborator.record_observation(token, source="mock", raw_event={})

                with patch.object(tester, "_safe_payloads", return_value=payloads):
                    result = await tester._verify_finding(
                        scan_id="scan-abcdef12",
                        target="https://t.example",
                        finding={
                            "endpoint": "https://t.example/fetch",
                            "method": "GET",
                            "parameter": "url",
                            "vulnerability": "ssrf",
                        },
                        tests=[],
                        candidate_payloads=[],
                        playbook_payloads=[],
                        selected_exploit=None,
                    )

            self.assertTrue(result["oob_confirmed"])
            self.assertTrue(result["confirmed"])
            self.assertGreaterEqual(len(result["oob_observations"]), 1)
        finally:
            await tester.close()


if __name__ == "__main__":
    unittest.main()
