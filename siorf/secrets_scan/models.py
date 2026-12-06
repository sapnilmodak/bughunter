"""
Secrets Scan Models - data structures for standalone secrets detection
(working tree + git commit history).
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SecretFinding:
    """A single detected secret, in either the working tree or git history."""
    rule_id: str
    category: str  # "cloud_key", "private_key", "connection_string", "saas_token", "high_entropy"
    file: str
    line: int
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    redacted_snippet: str = ""  # secret value itself is never stored/returned in full
    confidence: str = "medium"  # "low", "medium", "high"
    source: str = "working_tree"  # "working_tree" | "git_history"
    commit_sha: Optional[str] = None
    commit_date: Optional[str] = None
    author: Optional[str] = None


@dataclass
class FileStat:
    path: str
    size_bytes: int
    finding_count: int = 0


@dataclass
class SecretsScanResult:
    """Aggregate result of a secrets scan (working tree, optionally + git history)."""
    findings: List[SecretFinding] = field(default_factory=list)
    file_stats: List[FileStat] = field(default_factory=list)
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    counts_by_source: Dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_skipped: int = 0
    git_history_scanned: bool = False
    commits_scanned: int = 0
    blobs_scanned: int = 0
    packfiles_parsed: int = 0
    loose_objects_parsed: int = 0
    truncated: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"
