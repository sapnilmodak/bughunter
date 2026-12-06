"""
Static Analysis Module

Function analysis, CFG building, vulnerability scanning, ROP gadget finding.
"""

from .function_analyzer import FunctionAnalyzer, Function
from .cfg_builder import CFGBuilder, CFG
from .vulnerability_scanner import VulnerabilityScanner, Vulnerability
from .rop_gadget_finder import ROPGadgetFinder, ROPGadget
from .pattern_matcher import PatternMatcher, PatternMatch
from .platform_posture import PlatformPostureAnalyzer
from .correlation import CrossArtifactCorrelator, TaintAnalyzer

__all__ = [
    "FunctionAnalyzer", "Function",
    "CFGBuilder", "CFG",
    "VulnerabilityScanner", "Vulnerability",
    "ROPGadgetFinder", "ROPGadget",
    "PatternMatcher", "PatternMatch",
    "PlatformPostureAnalyzer",
    "CrossArtifactCorrelator", "TaintAnalyzer",
]

