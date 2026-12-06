"""
Code Audit - Static "honesty" analysis of an uploaded codebase.

Answers: what's genuinely implemented vs mocked/dummy/hardcoded/random-fake-verdict,
and whether any external LLM API is referenced anywhere. Pure static pattern
matching over file contents - never executes, imports, or subprocesses uploaded
code.
"""

from .engine import CodeAuditEngine
from .models import CodeAuditFinding, CodeAuditResult
from .pdf_export import CodeAuditPDFExporter

__all__ = ["CodeAuditEngine", "CodeAuditFinding", "CodeAuditResult", "CodeAuditPDFExporter"]
