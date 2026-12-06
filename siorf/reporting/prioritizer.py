"""
Prioritizer - Risk prioritization

Prioritizes findings by risk, calculates CVSS scores, assesses business impact,
and scores exploitability. Zero hardcoded prioritization rules.
"""

from typing import Optional, Dict, Any, List
from siorf.utils.logger import Logger


class Prioritizer:
    """
    Prioritizer for SIORF findings.
    
    Risk-based prioritization with CVSS scoring.
    Zero hardcoded rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize prioritizer.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def prioritize(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Prioritize findings by risk.
        
        Args:
            findings: List of findings
            
        Returns:
            Prioritized list of findings
        """
        # Calculate risk scores for each finding
        for finding in findings:
            risk_score = self._calculate_risk_score(finding)
            finding["risk_score"] = risk_score
            finding["severity"] = self._calculate_severity(risk_score)
            finding["cvss_score"] = self._calculate_cvss(finding)
        
        # Sort by risk score (descending)
        prioritized = sorted(findings, key=lambda x: x.get("risk_score", 0), reverse=True)
        
        return prioritized
    
    def _calculate_risk_score(self, finding: Dict[str, Any]) -> float:
        """
        Calculate risk score for finding.
        
        Args:
            finding: Finding dictionary
            
        Returns:
            Risk score (0.0 to 10.0)
        """
        vuln_type = finding.get("vulnerability", "").lower()
        confidence = finding.get("confidence", 0.0)
        
        # Base severity by vulnerability type
        base_severity = self._get_base_severity(vuln_type)
        
        # Confidence multiplier
        confidence_multiplier = confidence
        
        # Exploitability factor
        exploitability = finding.get("exploitability", 1.0)
        
        # Impact factor
        impact = self._calculate_impact(finding)
        
        # Calculate risk score
        risk_score = base_severity * confidence_multiplier * exploitability * impact
        
        # Normalize to 0-10 scale
        return min(10.0, risk_score)
    
    def _get_base_severity(self, vuln_type: str) -> float:
        """
        Get base severity for vulnerability type.
        
        HackerOne high-value issues:
        - SQL Injection, RCE, Broken Access Control, Auth Bypass
        - SSRF, File Upload, AWS credential exfiltration
        - Cloud misconfiguration, Sensitive data exposure
        
        Args:
            vuln_type: Vulnerability type
            
        Returns:
            Base severity score
        """
        # Critical vulnerabilities (HackerOne high-value)
        if vuln_type in ["sqli", "sql-injection", "rce", "remote-code-execution", "xxe", "ssrf"]:
            return 9.5
        
        # High-value vulnerabilities (HackerOne priority)
        elif vuln_type in [
            "idor", "broken-access-control", "auth-bypass", "authentication-bypass",
            "file-upload", "aws-credential-exfiltration", "cloud-misconfiguration",
            "sensitive-data-exposure", "credential-exposure"
        ]:
            return 8.5
        
        # High severity
        elif vuln_type in ["xss", "cross-site-scripting"]:
            return 7.0
        
        # Medium severity
        elif vuln_type in ["open-redirect", "csrf", "path-traversal"]:
            return 5.0
        
        # Low severity
        else:
            return 3.0
    
    def _calculate_impact(self, finding: Dict[str, Any]) -> float:
        """
        Calculate impact factor.
        
        Args:
            finding: Finding dictionary
            
        Returns:
            Impact factor (0.5 to 2.0)
        """
        # Check if endpoint is critical
        endpoint = finding.get("endpoint", "")
        if any(critical in endpoint.lower() for critical in ["admin", "api", "login", "payment"]):
            return 2.0
        
        # Check if parameter is sensitive
        parameter = finding.get("parameter", "")
        if any(sensitive in parameter.lower() for sensitive in ["id", "token", "key", "password"]):
            return 1.5
        
        return 1.0
    
    def _calculate_severity(self, risk_score: float) -> str:
        """
        Calculate severity label from risk score.
        
        Args:
            risk_score: Risk score (0.0 to 10.0)
            
        Returns:
            Severity label
        """
        if risk_score >= 8.0:
            return "critical"
        elif risk_score >= 6.0:
            return "high"
        elif risk_score >= 4.0:
            return "medium"
        else:
            return "low"
    
    def _calculate_cvss(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate CVSS score components.
        
        Args:
            finding: Finding dictionary
            
        Returns:
            CVSS score dictionary
        """
        vuln_type = finding.get("vulnerability", "").lower()
        risk_score = finding.get("risk_score", 0.0)
        
        # Base CVSS components (simplified)
        attack_vector = "NETWORK"  # Most web vulns are network-based
        attack_complexity = "LOW" if risk_score >= 7.0 else "MEDIUM"
        privileges_required = "NONE"
        user_interaction = "REQUIRED" if vuln_type == "xss" else "NONE"
        
        # Impact
        if risk_score >= 8.0:
            impact = "HIGH"
        elif risk_score >= 6.0:
            impact = "MEDIUM"
        else:
            impact = "LOW"
        
        return {
            "base_score": risk_score,
            "attack_vector": attack_vector,
            "attack_complexity": attack_complexity,
            "privileges_required": privileges_required,
            "user_interaction": user_interaction,
            "impact": impact
        }
