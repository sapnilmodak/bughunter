"""
Mobile Models - data structures for Android APK / iOS IPA static analysis.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MobileFinding:
    """A single static-analysis finding in a scanned mobile app package."""
    rule_id: str
    category: str  # "permissions", "exposure", "transport_security", "hardcoded_secret", "binary_hardening"
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    platform: str  # "android" or "ios"
    location: str = ""  # e.g. component name, plist key, file within the package
    evidence: str = ""
    # Lifecycle fields, independent of severity.
    title: str = ""
    confidence: str = "medium"  # low | medium | high
    validation_status: str = "detected"  # detected | needs_review | static_verified | protected | inconclusive
    exploitability: str = "not_assessed"
    component: Optional[str] = None
    remediation: str = ""
    evidence_items: List[Dict[str, Any]] = field(default_factory=list)
    fingerprint: str = ""
    evidence_sha256: str = ""
    provenance: Dict[str, str] = field(default_factory=dict)


@dataclass
class MobileResult:
    """Aggregate result of a mobile scan run (one of: apk, ipa)."""
    platform: str = ""  # "android" or "ios"
    package_identifier: str = ""
    version: str = ""
    findings: List[MobileFinding] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    counts_by_category: Dict[str, int] = field(default_factory=dict)
    counts_by_severity: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    summary: str = ""
    risk_score: int = 100
    risk_band: str = "clean"
    metadata: Dict[str, Any] = field(default_factory=dict)
