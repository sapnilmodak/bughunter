"""
SAST Models - data structures for the static-analysis vulnerability scan.

Distinct from siorf/code_audit/models.py's CodeAuditFinding, which flags
mock/dummy/fabricated-verdict "honesty" patterns, not real vulnerability
classes. SASTFinding categories are CWE-mapped injection/traversal/crypto/
deserialization/secret classes.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SASTFinding:
    """A single static-pattern vulnerability hit in a scanned source file."""
    rule_id: str
    cwe: str  # e.g. "CWE-89" (SQL injection)
    category: str  # "sql_injection", "command_injection", "path_traversal", ...
    file: str
    line: int
    language: str
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    snippet: str = ""
    confidence: str = "medium"  # "low", "medium", "high" - static pattern matching, not proof
    # Which analysis engine produced this finding: "pattern" (built-in regex
    # rules) or "semgrep" (AST/interprocedural taint-tracking pass). Lets the
    # UI attribute depth and lets callers filter dataflow-backed findings.
    engine: str = "pattern"
    # Local-LLM enrichment (offline Ollama only) - populated after the fact
    # by the SAST router for a capped subset of findings; None means
    # enrichment was never attempted for this finding.
    llm_available: Optional[bool] = None
    llm_explanation: Optional[str] = None
    llm_exploitability: Optional[str] = None  # "low" | "medium" | "high"
    # Engine proof data carried through to triage (siorf/sast/triage.py):
    # has_dataflow_path / has_dataflow_trace / dataflow_steps / precision.
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FileStat:
    """Per-file summary for the scanned tree."""
    path: str
    language: str
    size_bytes: int
    finding_count: int = 0


@dataclass
class SASTResult:
    """Aggregate result of a SAST scan run."""
    findings: List[SASTFinding] = field(default_factory=list)
    file_stats: List[FileStat] = field(default_factory=list)
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    language_breakdown: Dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_skipped: int = 0
    truncated: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"
