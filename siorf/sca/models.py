"""
SCA Models - Data structures for dependency CVE scan results.

Field names for the OSV-sourced finding mirror OSV.dev's own schema
(https://ossf.github.io/osv-schema/) so results can be traced 1:1 back to
the API response that produced them.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ParsedDependency:
    """A single package/version pair extracted from a manifest file."""
    name: str
    version: Optional[str]  # None if the manifest pins a range, not an exact version
    ecosystem: str  # OSV ecosystem name: "PyPI", "npm", "Go", "Maven", "RubyGems", ...
    manifest_file: str
    direct: bool = True  # False for transitive deps resolved from a lockfile


@dataclass
class SCAFinding:
    """A single vulnerability reported by OSV.dev against a parsed dependency."""
    package: str
    ecosystem: str
    installed_version: Optional[str]
    vulnerability_id: str  # OSV id, e.g. "GHSA-xxxx" or "PYSEC-2023-xxx"
    aliases: List[str] = field(default_factory=list)  # CVE-linked aliases, if any
    summary: str = ""
    details: str = ""
    severity: str = "unknown"  # "critical" | "high" | "medium" | "low" | "unknown"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    fixed_version: Optional[str] = None
    manifest_file: str = ""
    direct: bool = True
    references: List[str] = field(default_factory=list)
    published: Optional[str] = None
    modified: Optional[str] = None
    database_specific: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SCAResult:
    """Aggregate result of an SCA dependency scan run."""
    findings: List[SCAFinding] = field(default_factory=list)
    dependencies_scanned: int = 0
    dependencies_vulnerable: int = 0
    manifests_parsed: List[str] = field(default_factory=list)
    manifests_skipped: List[str] = field(default_factory=list)
    ecosystem_breakdown: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    dependencies_unchecked: int = 0
    findings_missing_details: int = 0
    incomplete: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"
