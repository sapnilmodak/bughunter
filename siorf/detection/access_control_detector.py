"""
Access Control Detector - IDOR/ACL detection

Compares responses across roles or identifiers to detect access control issues.
"""

from dataclasses import dataclass
from typing import Dict, Any, Optional
import difflib

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse


@dataclass
class AccessControlResult:
    """Represents access control detection result."""
    is_issue: bool
    confidence: float
    reason: str
    diff_score: float
    status_pair: str


class AccessControlDetector:
    """
    Detects IDOR/ACL issues by comparing responses across roles.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.min_diff = self.config.get("min_diff", 0.15)
        self.allow_equal_status = self.config.get("allow_equal_status", True)

    def compare(self, low_priv: HTTPResponse, high_priv: HTTPResponse) -> AccessControlResult:
        """
        Compare low-priv vs high-priv responses.
        """
        try:
            low_text = (low_priv.body or b"").decode("utf-8", errors="ignore")
            high_text = (high_priv.body or b"").decode("utf-8", errors="ignore")
        except Exception:
            low_text = ""
            high_text = ""

        diff_ratio = 1.0 - difflib.SequenceMatcher(a=low_text, b=high_text).ratio()
        status_pair = f"{low_priv.status_code}/{high_priv.status_code}"

        if low_priv.status_code == high_priv.status_code and not self.allow_equal_status:
            return AccessControlResult(
                is_issue=False,
                confidence=0.0,
                reason="Equal status code not allowed for detection",
                diff_score=diff_ratio,
                status_pair=status_pair
            )

        # Issue when low-priv looks too similar to high-priv
        if diff_ratio <= self.min_diff:
            confidence = max(0.6, 1.0 - diff_ratio)
            return AccessControlResult(
                is_issue=True,
                confidence=confidence,
                reason="Low-priv response too similar to high-priv",
                diff_score=diff_ratio,
                status_pair=status_pair
            )

        return AccessControlResult(
            is_issue=False,
            confidence=max(0.0, min(1.0, diff_ratio)),
            reason="Responses sufficiently different",
            diff_score=diff_ratio,
            status_pair=status_pair
        )

