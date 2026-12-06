"""
Tests for static analyzers.
"""

import unittest

from siorf.binary_analysis.models import Instruction
from siorf.binary_analysis.static_analyzer.function_analyzer import FunctionAnalyzer
from siorf.binary_analysis.static_analyzer.cfg_builder import CFGBuilder
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner
from siorf.binary_analysis.static_analyzer.rop_gadget_finder import ROPGadgetFinder
from siorf.binary_analysis.static_analyzer.platform_posture import PlatformPostureAnalyzer
from siorf.binary_analysis.static_analyzer.correlation import CrossArtifactCorrelator, TaintAnalyzer


class TestFunctionAnalyzer(unittest.TestCase):
    """Test function analyzer."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.analyzer = FunctionAnalyzer(architecture="x64")
    
    def test_function_detection(self):
        """Test function prologue detection."""
        # This would require actual disassembled instructions
        # For now, just test that the analyzer can be instantiated
        self.assertIsNotNone(self.analyzer)


class TestCFGBuilder(unittest.TestCase):
    """Test CFG builder."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.builder = CFGBuilder()
    
    def test_cfg_creation(self):
        """Test CFG creation."""
        # Empty instruction list should create empty CFG
        cfg = self.builder.build([])
        self.assertIsNotNone(cfg)
        self.assertEqual(len(cfg.basic_blocks), 0)


class TestVulnerabilityScanner(unittest.TestCase):
    """Test vulnerability scanner."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = VulnerabilityScanner()
    
    def test_scanner_initialization(self):
        """Test scanner initialization."""
        self.assertIsNotNone(self.scanner)

    def test_instruction_heuristics_disabled_skips_pattern_findings(self):
        """Without trusted executable disassembly, skip instruction-pattern vulns."""
        rep = Instruction(
            address=0x1000,
            bytes=b"",
            mnemonic="rep movsb",
            operands=[],
            length=1,
            prefixes=[],
        )
        mov = Instruction(
            address=0x1001,
            bytes=b"",
            mnemonic="mov",
            operands=["[rsp]", "rax"],
            length=1,
            prefixes=[],
        )
        with_heuristics = self.scanner.scan([rep, mov], imports=[], include_instruction_heuristics=True)
        without = self.scanner.scan([rep, mov], imports=[], include_instruction_heuristics=False)
        self.assertTrue(any(v.type == "buffer_overflow" for v in with_heuristics))
        self.assertFalse(any(v.type == "buffer_overflow" for v in without))

    def test_buffer_overflow_evidence_tags_heuristic_source(self):
        rep = Instruction(0x10, b"", "rep", [], 1, prefixes=[])
        mov = Instruction(0x11, b"", "mov", ["[rsp]", "rdi"], 1, prefixes=[])
        hits = [v for v in self.scanner.scan([rep, mov], []) if v.type == "buffer_overflow"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].evidence.get("source"), "instruction_pattern_heuristic")
        self.assertEqual(hits[0].evidence.get("heuristic"), "rep_stack_copy")

    def test_metadata_scanning(self):
        """Metadata scanner should raise findings from non-native artifacts."""
        findings = self.scanner.scan_artifact_metadata({
            "artifact_type": "pdf",
            "indicators": ["pdf_javascript", "pdf_open_action"],
            "secrets": [{"name": "token", "value_preview": "abcd"}],
            "urls": [f"https://example{i}.com" for i in range(12)],
            "capabilities": ["dynamic_eval"],
        })
        finding_types = {finding.type for finding in findings}
        self.assertIn("active_document_script", finding_types)
        self.assertIn("embedded_secrets", finding_types)
        self.assertIn("dynamic_code_execution", finding_types)


class TestROPGadgetFinder(unittest.TestCase):
    """Test ROP gadget finder."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.finder = ROPGadgetFinder()
    
    def test_finder_initialization(self):
        """Test finder initialization."""
        self.assertIsNotNone(self.finder)


class TestPostureAndCorrelation(unittest.TestCase):
    """Test posture, taint, and correlation helpers."""

    def test_apk_posture(self):
        analyzer = PlatformPostureAnalyzer()
        result = analyzer.analyze({
            "format": "apk",
            "metadata": {
                "debuggable": True,
                "allow_backup": True,
                "uses_cleartext_traffic": True,
                "exported_components": ["MainActivity"],
            }
        })
        self.assertEqual(result["platform"], "apk")
        self.assertIn("debuggable_enabled", result["risks"])

    def test_taint_and_correlation(self):
        taint = TaintAnalyzer()
        flows = taint.analyze(
            {"capabilities": ["network_access", "dynamic_eval"], "indicators": []},
            {"vulnerabilities": []},
        )
        self.assertTrue(flows)

        correlator = CrossArtifactCorrelator()
        summary = correlator.correlate(
            {"format": "script", "capabilities": ["dynamic_eval"], "urls": ["https://example.com"], "secrets": []},
            {"vulnerabilities": [{"severity": "critical", "type": "dynamic_code_execution"}]},
            [{"name": "child.bin"}],
            {"score": 0.5, "risks": ["ats_arbitrary_loads"]},
        )
        self.assertGreater(summary["overall_risk_score"], 0)


if __name__ == '__main__':
    unittest.main()

