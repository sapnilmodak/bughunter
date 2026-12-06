"""Unit tests for the unified-engagement core: normalization, the
never-auto-fire execution gates, and plan composition.

Pure-python (no DB, no native libs) so it runs on the App-Control-restricted
Windows host as well as in Docker.
"""

import unittest

from siorf.unified_engagement import gates
from siorf.unified_engagement.normalizers import (
    SRC_BINARY,
    SRC_CODE_AUDIT,
    SRC_DAST,
    SRC_RECON,
    normalize_binary_findings,
    normalize_code_audit_findings,
    normalize_dast_findings,
    normalize_recon_findings,
)
from siorf.unified_engagement.planner import build_unified_plan


class TestNormalizers(unittest.TestCase):
    def test_dast_preserves_validation_and_tags_source(self):
        rows = normalize_dast_findings(
            [{"type": "sqli", "endpoint": "http://localhost/api", "severity": "high",
              "exploit_validation": {"confirmed": True}}],
            scan_id="s1",
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_scan_type"], SRC_DAST)
        self.assertTrue(rows[0]["exploit_validation"]["confirmed"])
        self.assertEqual(rows[0]["source_ref"]["scan_id"], "s1")

    def test_recon_emits_nuclei_secrets_vhosts_only(self):
        rows = normalize_recon_findings({
            "target": "localhost",
            "subdomains": [{"name": "a.localhost"}],  # context, not a finding
            "ports": [{"port": 22}],                   # context, not a finding
            "nuclei_findings": [{"name": "cve-x", "severity": "critical", "matched_at": "http://localhost/x"}],
            "secrets": [{"type": "aws_key", "source": "http://localhost/app.js"}],
            "vhosts": [{"vhost": "admin.internal", "ip": "127.0.0.1"}],
        })
        sources = {r["vulnerability"] for r in rows}
        self.assertEqual(len(rows), 3)
        self.assertIn("cve-x", sources)
        self.assertIn("exposed_secret:aws_key", sources)
        self.assertTrue(all(r["source_scan_type"] == SRC_RECON for r in rows))

    def test_binary_reads_static_and_top_level(self):
        rows = normalize_binary_findings({
            "package_name": "com.app",
            "static_analysis": {"vulnerabilities": [{"type": "buffer_overflow", "severity": "high", "address": "0x40"}]},
            "findings": [{"type": "insecure_random", "severity": "low"}],
        }, analysis_id="b1")
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["source_scan_type"] == SRC_BINARY for r in rows))
        self.assertTrue(any(r["endpoint"].startswith("binary://com.app") for r in rows))

    def test_code_audit_skips_suppressed(self):
        rows = normalize_code_audit_findings({
            "findings": [
                {"rule_id": "mock_verdict", "file": "a.py", "line": 10, "severity": "medium",
                 "confidence_tier": "needs_review"},
                {"rule_id": "noise", "file": "b.py", "line": 1, "confidence_tier": "suppressed"},
            ]
        }, audit_id="c1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_scan_type"], SRC_CODE_AUDIT)
        self.assertEqual(rows[0]["endpoint"], "file://a.py:10")


class TestGates(unittest.TestCase):
    def test_binary_finding_gets_shellcode_gate(self):
        g = gates.classify_step({"vulnerability": "buffer_overflow", "source_scan_type": SRC_BINARY})
        self.assertFalse(g["auto_executable"])
        self.assertEqual(g["action"], "shellcode_generation")
        self.assertEqual(g["operation"], "binary_exploit")
        self.assertTrue(any("poc:execute" in r for r in g["requires"]))

    def test_command_injection_gets_active_gate_not_auto(self):
        g = gates.classify_step({"vulnerability": "command_injection", "source_scan_type": SRC_DAST})
        self.assertFalse(g["auto_executable"])
        self.assertEqual(g["mode"], "operator_gated")

    def test_passive_finding_is_review_only(self):
        g = gates.classify_step({"vulnerability": "missing_security_header", "source_scan_type": SRC_DAST})
        self.assertEqual(g["mode"], "review_only")
        self.assertFalse(g["auto_executable"])


class TestUnifiedPlan(unittest.TestCase):
    def test_plan_never_auto_executes_and_gates_active_chain(self):
        # SSRF (internal access) -> command injection (code execution) on the
        # same host: a real escalation chain the planner should compose.
        findings = [
            {"vulnerability": "ssrf", "type": "ssrf", "endpoint": "http://localhost/fetch",
             "severity": "high", "source_scan_type": SRC_DAST},
            {"vulnerability": "command_injection", "type": "command", "endpoint": "http://localhost/run",
             "severity": "critical", "source_scan_type": SRC_DAST},
        ]
        plan = build_unified_plan("eng-1", findings)

        self.assertEqual(plan["execution_policy"]["auto_execute"], False)
        self.assertEqual(plan["summary"]["auto_executed_steps"], 0)
        self.assertGreaterEqual(plan["summary"]["operator_gated_steps"], 1)
        # Every finding carries a gate; none is auto-executable.
        self.assertTrue(all(f["execution"]["auto_executable"] is False for f in plan["findings"]))
        # If a chain formed, it must be operator-gated (an active step exists).
        for chain in plan["chains"]:
            self.assertFalse(chain["execution"]["auto_executable"])
            self.assertEqual(chain["execution"]["mode"], "operator_gated")

    def test_dedupe_collapses_same_source_vuln_endpoint(self):
        f = {"vulnerability": "xss", "endpoint": "http://localhost/x", "severity": "medium",
             "source_scan_type": SRC_DAST}
        plan = build_unified_plan("eng-2", [dict(f), dict(f)])
        self.assertEqual(plan["summary"]["total_findings"], 1)


if __name__ == "__main__":
    unittest.main()
