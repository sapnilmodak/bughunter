"""
Orchestrator: binary engine result shape → storage findings.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

import time

from siorf.controller.orchestrator import Orchestrator
from siorf.controller.models import ScanJob, ScanState


class TestBinaryEngineFindings(unittest.IsolatedAsyncioTestCase):
    async def test_maps_static_vulnerabilities_dicts(self):
        store = SimpleNamespace()
        store.add_finding = AsyncMock()
        orch = Orchestrator({})
        orch.storage = store

        job = ScanJob(
            job_id="j1",
            target="https://t",
            state=ScanState.RUNNING,
            config={},
            created_at=time.time(),
            updated_at=time.time(),
        )

        ar = {
            "format": "pe",
            "architecture": "x64",
            "file_size": 1234,
            "static_analysis": {
                "vulnerabilities": [
                    {
                        "type": "test_vuln",
                        "address": 16,
                        "severity": "high",
                        "description": "d",
                        "evidence": {"a": 1},
                    }
                ],
            },
            "dynamic_analysis": {"crashes": []},
        }
        n = await orch._add_binary_engine_findings_to_job(job, ar, r"C:\bin\x.exe")
        self.assertEqual(n, 1)
        self.assertTrue(store.add_finding.await_count == 1)
        args, kwargs = store.add_finding.call_args
        self.assertEqual(args[0], "j1")
        fd = args[1]
        self.assertEqual(fd["vulnerability_type"], "test_vuln")
        self.assertEqual(fd["source"], "binary_static_analysis")
        self.assertEqual(fd["binary_info"]["file_size"], 1234)
        self.assertEqual(fd["verification"], "static_pattern_match")
        # Untiered (legacy) findings are never auto-confirmed.
        self.assertEqual(fd["confidence_tier"], "needs_review")

    async def test_confirmed_kept_and_suppressed_dropped(self):
        store = SimpleNamespace()
        store.add_finding = AsyncMock()
        orch = Orchestrator({})
        orch.storage = store
        job = ScanJob(job_id="j5", target="https://t", state=ScanState.RUNNING, config={},
                      created_at=time.time(), updated_at=time.time())
        ar = {
            "format": "elf",
            "static_analysis": {"vulnerabilities": [
                {"type": "executable_stack", "address": 0, "severity": "high", "description": "nx",
                 "evidence": {"source": "binary_header"}, "confidence_tier": "confirmed"},
                {"type": "memory_copy_api", "address": 0, "severity": "info", "description": "memcpy",
                 "evidence": {"source": "import_table"}, "confidence_tier": "suppressed"},
            ]},
        }
        n = await orch._add_binary_engine_findings_to_job(job, ar, "/tmp/a")
        self.assertEqual(n, 1)
        fd = store.add_finding.call_args[0][1]
        self.assertEqual(fd["vulnerability_type"], "executable_stack")
        self.assertEqual(fd["verification"], "binary_header")
        self.assertEqual(fd["confidence"], 0.95)

    async def test_raw_emulation_crashes_are_not_findings(self):
        store = SimpleNamespace()
        store.add_finding = AsyncMock()
        orch = Orchestrator({})
        orch.storage = store
        job = ScanJob(
            job_id="j2",
            target="https://t",
            state=ScanState.RUNNING,
            config={},
            created_at=time.time(),
            updated_at=time.time(),
        )
        ar = {
            "format": "pe",
            "architecture": "x64",
            "file_size": 1,
            "static_analysis": {"vulnerabilities": []},
            "dynamic_analysis": {
                "crashes": [
                    {
                        "type": "segv",
                        "address": 4096,
                        "address_hex": "0x1000",
                        "message": "boom",
                    }
                ],
            },
        }
        n = await orch._add_binary_engine_findings_to_job(job, ar, "/tmp/a.so")
        self.assertEqual(n, 0)
        store.add_finding.assert_not_awaited()

    async def test_internal_error_is_not_a_finding(self):
        store = SimpleNamespace()
        store.add_finding = AsyncMock()
        orch = Orchestrator({})
        orch.storage = store
        job = ScanJob(
            job_id="j4",
            target="https://t",
            state=ScanState.RUNNING,
            config={},
            created_at=time.time(),
            updated_at=time.time(),
        )
        ar = {
            "format": "pe",
            "architecture": "x64",
            "file_size": 1,
            "static_analysis": {"vulnerabilities": []},
            "dynamic_analysis": {
                "crashes": [
                    {
                        "type": "INTERNAL_ERROR",
                        "crash_class": "emulator_failure",
                        "address": 0,
                        "message": "unexpected",
                    }
                ],
            },
        }
        n = await orch._add_binary_engine_findings_to_job(job, ar, "/tmp/a.bin")
        self.assertEqual(n, 0)
        store.add_finding.assert_not_awaited()

    async def test_skips_unicorn_not_installed_crashes(self):
        store = SimpleNamespace()
        store.add_finding = AsyncMock()
        orch = Orchestrator({})
        orch.storage = store
        job = ScanJob(
            job_id="j3",
            target="https://t",
            state=ScanState.RUNNING,
            config={},
            created_at=time.time(),
            updated_at=time.time(),
        )
        ar = {
            "format": "pe",
            "architecture": "x64",
            "file_size": 1,
            "static_analysis": {"vulnerabilities": []},
            "dynamic_analysis": {
                "crashes": [
                    {
                        "type": "UNICORN_NOT_INSTALLED",
                        "address": 0,
                        "message": "pip install unicorn",
                    }
                ],
            },
        }
        n = await orch._add_binary_engine_findings_to_job(job, ar, "/tmp/a.bin")
        self.assertEqual(n, 0)
        store.add_finding.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
