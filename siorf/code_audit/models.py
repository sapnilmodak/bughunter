"""
Code Audit Models - Data structures for the code-honesty audit scan.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CodeAuditFinding:
    """A single static-pattern hit in an uploaded source file."""
    category: str  # "possible_mock", "possible_fabricated_verdict", "external_llm_usage", "possible_orphaned_code"
    rule_id: str
    file: str
    line: int
    severity: str  # "info", "low", "medium", "high" - never "critical", this is not a vuln scan
    description: str
    snippet: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    # "pattern" (regex/string match, siorf/code_audit/detectors.py) or "ast"
    # (real syntax-tree analysis, siorf/code_audit/ast_detectors.py, Python
    # files only) - lets a UI distinguish structurally-proven findings from
    # line-pattern matches of the same category/rule vocabulary.
    detection_method: str = "pattern"
    # How strong the detector's own evidence is, set by the detector that
    # emitted the finding (not by a score formula):
    #   "proof"  - the snippet itself proves the issue (e.g. a provider-format
    #              live key, a validator whose whole body is `return True`).
    #   "strong" - specific structural evidence, but a human must confirm
    #              intent/reachability.
    #   "weak"   - keyword/heuristic signal only; never shown as a finding.
    # CodeAuditEngine._apply_low_noise_triage() maps this to confidence_tier.
    evidence_strength: str = "weak"
    # Low-noise triage metadata populated by CodeAuditEngine. Confidence is
    # deterministic and evidence-derived; it is not an LLM verdict.
    confidence_score: int = 50
    confidence_tier: str = "needs_review"  # "confirmed", "needs_review", "suppressed"
    review_bucket: str = "needs_review"
    noise_reasons: List[str] = field(default_factory=list)
    validation_tags: List[str] = field(default_factory=list)


@dataclass
class FileStat:
    """Per-file summary for the scanned tree."""
    path: str
    extension: str
    size_bytes: int
    finding_count: int = 0
    # Populated post-hoc by CodeAuditEngine._calculate_file_trust_scores();
    # None until then so this dataclass stays usable standalone (e.g. in
    # tests) without requiring the full engine pipeline to run.
    trust_score: Optional[int] = None
    trust_band: Optional[str] = None


@dataclass
class CodeAuditResult:
    """Aggregate result of a code-honesty audit run."""
    findings: List[CodeAuditFinding] = field(default_factory=list)
    file_stats: List[FileStat] = field(default_factory=list)
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    language_breakdown: Dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_skipped: int = 0
    truncated: bool = False
    summary: str = ""
    honesty_score: int = 100
    honesty_band: str = "clean"
    # True only when the uploaded zip contained a .git directory that was
    # successfully parsed (siorf/code_audit/git_blame.py) - False is a
    # normal, non-error outcome for a snapshot-only upload.
    git_history_available: bool = False
    # {file_path: {trust_score, trust_band, top_categories}} - per-file
    # extension of honesty_score/honesty_band at file granularity.
    file_trust_scores: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    review_buckets: Dict[str, int] = field(default_factory=dict)
