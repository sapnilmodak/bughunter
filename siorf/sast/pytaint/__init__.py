"""Anaveshak's own Python data-flow (taint) analysis."""

from siorf.sast.pytaint.engine import TaintAnalyzer, analyze_python

__all__ = ["TaintAnalyzer", "analyze_python"]
