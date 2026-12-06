"""
Noise Suppression Engine - Auto-filter non-qualifying issues

Filters low-severity and non-qualifying vulnerabilities per HackerOne rules.
Prevents noise in reports.
"""

from typing import Optional, Dict, Any, List, Tuple
from siorf.utils.logger import Logger


class NoiseSuppressionEngine:
    """
    Noise suppression engine for HackerOne compliance.
    
    Automatically filters non-qualifying issues:
    - Clickjacking (unless on sensitive pages)
    - Outdated libraries (without PoC)
    - Missing headers (CSP, X-Frame-Options, etc.)
    - Third-party vendor issues
    - Rate limiting issues
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize noise suppression engine.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Non-qualifying vulnerability types
        self.non_qualifying_types = self.config.get("non_qualifying_types", [
            "clickjacking",  # Unless on sensitive pages
            "missing_headers",  # CSP, X-Frame-Options, etc.
            "outdated_library",  # Without working PoC
            "rate_limiting",  # Rate limit issues
            "information_disclosure",  # Low-severity info disclosure
            "path_disclosure",  # Path disclosure
            "server_banner",  # Server version disclosure
        ])
        
        # Low-severity types (suppress unless high impact)
        self.low_severity_types = self.config.get("low_severity_types", [
            "csrf",  # Unless state-changing with impact
            "open_redirect",  # Unless used in attack chain
            "weak_crypto",  # Unless exploitable
        ])
        
        # Suppression enabled
        self.suppression_enabled = self.config.get("enabled", True)
        
        # Suppressed count
        self.suppressed_count = 0
    
    def should_suppress(self, finding: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Determine if finding should be suppressed (filtered).
        
        Args:
            finding: Finding dictionary
            
        Returns:
            (should_suppress, reason) tuple
        """
        if not self.suppression_enabled:
            return False, ""
        
        vuln_type = finding.get("vulnerability", "").lower()
        severity = finding.get("severity", "").lower()
        endpoint = finding.get("endpoint", "").lower()
        
        # Check non-qualifying types
        if vuln_type in self.non_qualifying_types:
            # Special case: clickjacking on sensitive pages is OK
            if vuln_type == "clickjacking":
                sensitive_actions = finding.get("sensitive_actions", [])
                if sensitive_actions:
                    return False, ""  # Don't suppress if sensitive actions found
                return True, "Clickjacking without sensitive actions (non-qualifying)"
            
            # Special case: outdated library needs PoC
            if vuln_type == "outdated_library":
                has_poc = finding.get("poc", {}).get("verified", False)
                if not has_poc:
                    return True, "Outdated library without working PoC (non-qualifying)"
                return False, ""  # Don't suppress if PoC exists
            
            return True, f"{vuln_type} is non-qualifying per HackerOne rules"
        
        # Check low-severity types
        if vuln_type in self.low_severity_types:
            # Check if it's part of attack chain
            is_chained = finding.get("is_chained", False)
            if is_chained:
                return False, ""  # Don't suppress if part of chain
            
            # Check impact
            impact = finding.get("impact", "low").lower()
            if impact in ["critical", "high"]:
                return False, ""  # Don't suppress high impact
            
            # Suppress low-impact low-severity issues
            return True, f"{vuln_type} with low impact (suppressed)"
        
        # Check for missing headers (non-qualifying)
        if vuln_type == "missing_security_headers":
            missing_headers = finding.get("missing_headers", [])
            # Only suppress if it's just missing headers without exploit
            if missing_headers and not finding.get("exploitable", False):
                return True, "Missing security headers without exploit (non-qualifying)"
        
        # Check third-party vendor issues
        if finding.get("is_third_party", False):
            has_evidence = finding.get("evidence", {}).get("source_link")
            if not has_evidence:
                return True, "Third-party vendor issue without evidence (submit only with evidence)"
        
        # Check rate limiting issues
        if vuln_type == "rate_limiting" or "rate limit" in vuln_type:
            return True, "Rate limiting issues are non-qualifying"
        
        return False, ""
    
    def filter_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Filter findings to remove noise.
        
        Args:
            findings: List of findings
            
        Returns:
            Filtered list of findings
        """
        if not self.suppression_enabled:
            return findings
        
        filtered = []
        
        for finding in findings:
            should_suppress, reason = self.should_suppress(finding)
            
            if should_suppress:
                self.suppressed_count += 1
                finding["suppressed"] = True
                finding["suppression_reason"] = reason
                finding["qualifying"] = False
                self.logger.debug(f"Suppressed finding: {finding.get('vulnerability')} - {reason}")
            else:
                finding["suppressed"] = False
                finding["qualifying"] = True
                filtered.append(finding)
        
        self.logger.info(f"Noise suppression: {self.suppressed_count} findings suppressed, {len(filtered)} qualifying findings")
        
        return filtered
    
    def get_suppressed_count(self) -> int:
        """Get count of suppressed findings."""
        return self.suppressed_count
    
    def mark_non_qualifying(self, finding: Dict[str, Any], reason: str) -> None:
        """
        Mark finding as non-qualifying.
        
        Args:
            finding: Finding dictionary
            reason: Reason for non-qualifying
        """
        finding["qualifying"] = False
        finding["non_qualifying_reason"] = reason
        finding["suppressed"] = True

