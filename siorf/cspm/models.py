"""
CSPM Models - data structures for Terraform/CloudFormation/Helm
misconfiguration scanning.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class CSPMFinding:
    """A single misconfiguration hit in a scanned IaC document."""
    rule_id: str
    category: str  # "public_exposure", "iam_overpermission", "encryption", "logging"
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    file: str
    resource_type: str = ""
    resource_name: str = ""
    path: str = ""  # dotted/indexed path within the resource
    snippet: str = ""


@dataclass
class CSPMResult:
    """Aggregate result of a CSPM scan run (one of: terraform, cloudformation, helm)."""
    scan_mode: str = ""
    findings: List[CSPMFinding] = field(default_factory=list)
    resources_scanned: int = 0
    files_parsed: List[str] = field(default_factory=list)
    files_skipped: List[str] = field(default_factory=list)
    templates_best_effort: int = 0  # Helm only: template files parsed via best-effort stripping
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"
