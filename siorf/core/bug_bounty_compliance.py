"""
Bug Bounty Policy Compliance Layer - Overall compliance checker

Validates all HackerOne rules before and during scanning.
Ensures 100% compliance with bug bounty program policies.
"""

from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime

from siorf.utils.logger import Logger
from .scope_enforcement_engine import ScopeEnforcementEngine
from .sensitive_data_detector import SensitiveDataDetector
from .anti_bruteforce_shield import AntiBruteforceShield
from .noise_suppression_engine import NoiseSuppressionEngine
from siorf.integrations.hackerone import HackerOneIntegration


class BugBountyCompliance:
    """
    Bug bounty policy compliance layer for HackerOne.
    
    Validates all compliance requirements:
    - Scope enforcement
    - Rate limiting (≤3 RPS)
    - Header injection
    - Sensitive data detection
    - Anti-bruteforce
    - Noise suppression
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize compliance layer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Initialize compliance modules
        self.scope_enforcement = ScopeEnforcementEngine(config=self.config.get("scope", {}))
        self.sensitive_data_detector = SensitiveDataDetector(config=self.config.get("sensitive_data", {}))
        self.anti_bruteforce = AntiBruteforceShield(config=self.config.get("anti_bruteforce", {}))
        self.noise_suppression = NoiseSuppressionEngine(config=self.config.get("noise_suppression", {}))
        
        # HackerOne integration
        hackerone_config = self.config.get("hackerone", {})
        username = hackerone_config.get("username", "")
        if username:
            self.hackerone = HackerOneIntegration(username, hackerone_config)
        else:
            self.hackerone = None
        
        # Compliance status
        self.compliance_status = {
            "scope_enforcement": False,
            "rate_limiting": False,
            "headers": False,
            "sensitive_data_detection": False,
            "anti_bruteforce": False,
            "noise_suppression": False
        }
        
        # Compliance enabled
        self.compliance_enabled = self.config.get("enabled", True)
    
    def validate_before_scan(self, target: str, scan_config: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Validate compliance before scan starts.
        
        Args:
            target: Target URL
            scan_config: Scan configuration
            
        Returns:
            (is_compliant, issues) tuple
        """
        if not self.compliance_enabled:
            return True, []
        
        issues = []
        
        # Check 1: Scope enforcement
        is_allowed, reason = self.scope_enforcement.validate_and_block(target)
        if not is_allowed:
            issues.append(f"Scope violation: {reason}")
        else:
            self.compliance_status["scope_enforcement"] = True
        
        # Check 2: Rate limiting (must be ≤3 RPS)
        rate_limit_config = scan_config.get("rate_limiting", {})
        max_rps = rate_limit_config.get("max_requests_per_second", 10)
        if max_rps > 3:
            issues.append(f"Rate limiting violation: {max_rps} RPS exceeds HackerOne limit of 3 RPS")
        else:
            self.compliance_status["rate_limiting"] = True
        
        # Check 3: HackerOne headers
        if not self.hackerone or not self.hackerone.is_enabled():
            issues.append("HackerOne headers not configured (X-HackerOne-Research required)")
        else:
            self.compliance_status["headers"] = True
        
        # Check 4: Sensitive data detection
        if not self.sensitive_data_detector.auto_stop:
            issues.append("Sensitive data auto-stop not enabled")
        else:
            self.compliance_status["sensitive_data_detection"] = True
        
        # Check 5: Anti-bruteforce
        if not self.anti_bruteforce.shield_enabled:
            issues.append("Anti-bruteforce shield not enabled")
        else:
            self.compliance_status["anti_bruteforce"] = True
        
        # Check 6: Noise suppression
        if not self.noise_suppression.suppression_enabled:
            issues.append("Noise suppression not enabled")
        else:
            self.compliance_status["noise_suppression"] = True
        
        if issues:
            self.logger.error(f"Compliance validation failed: {len(issues)} issues found")
            for issue in issues:
                self.logger.error(f"  - {issue}")
            return False, issues
        
        self.logger.info("✅ Compliance validation passed - All HackerOne rules satisfied")
        return True, []
    
    def validate_request(self, url: str, method: str = "GET", payload: Optional[str] = None) -> Tuple[bool, str]:
        """
        Validate request for compliance.
        
        Args:
            url: Request URL
            method: HTTP method
            payload: Optional payload
            
        Returns:
            (is_allowed, reason) tuple
        """
        if not self.compliance_enabled:
            return True, ""
        
        # Check scope
        is_allowed, reason = self.scope_enforcement.validate_and_block(url)
        if not is_allowed:
            return False, reason
        
        # Check anti-bruteforce
        if payload:
            is_blocked, reason = self.anti_bruteforce.check_payload(payload, url)
            if is_blocked:
                return False, reason
        
        # Check login attempts for login endpoints
        if "login" in url.lower() or "auth" in url.lower():
            is_blocked, reason = self.anti_bruteforce.check_login_attempt(url)
            if is_blocked:
                return False, reason
        
        return True, ""
    
    def check_sensitive_data(self, content: str, url: str) -> Tuple[bool, str]:
        """
        Check for sensitive data and stop if found.
        
        Args:
            content: Response content
            url: Response URL
            
        Returns:
            (should_stop, reason) tuple
        """
        if not self.compliance_enabled:
            return False, ""
        
        should_stop, reason = self.sensitive_data_detector.should_stop_testing(content, url)
        
        if should_stop:
            self.logger.critical(
                f"🚨 SENSITIVE DATA DETECTED: {reason}\n"
                f"🚨 STOP TESTING IMMEDIATELY\n"
                f"🚨 Contact: support@hackerone.com"
            )
        
        return should_stop, reason
    
    def filter_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Filter findings to remove noise.
        
        Args:
            findings: List of findings
            
        Returns:
            Filtered findings
        """
        if not self.compliance_enabled:
            return findings
        
        return self.noise_suppression.filter_findings(findings)
    
    def get_compliance_report(self) -> Dict[str, Any]:
        """
        Get compliance status report.
        
        Returns:
            Compliance report dictionary
        """
        all_compliant = all(self.compliance_status.values())
        
        return {
            "compliant": all_compliant,
            "status": self.compliance_status.copy(),
            "scope_enforcement": {
                "enabled": True,
                "blocked_requests": self.scope_enforcement.get_blocked_count()
            },
            "rate_limiting": {
                "enabled": True,
                "max_rps": 3.0,
                "compliant": self.compliance_status["rate_limiting"]
            },
            "headers": {
                "enabled": self.hackerone.is_enabled() if self.hackerone else False,
                "header": "X-HackerOne-Research",
                "compliant": self.compliance_status["headers"]
            },
            "sensitive_data": {
                "enabled": self.sensitive_data_detector.auto_stop,
                "compliant": self.compliance_status["sensitive_data_detection"]
            },
            "anti_bruteforce": {
                "enabled": self.anti_bruteforce.shield_enabled,
                "blocked_operations": self.anti_bruteforce.get_blocked_count(),
                "compliant": self.compliance_status["anti_bruteforce"]
            },
            "noise_suppression": {
                "enabled": self.noise_suppression.suppression_enabled,
                "suppressed_findings": self.noise_suppression.get_suppressed_count(),
                "compliant": self.compliance_status["noise_suppression"]
            },
            "timestamp": datetime.now().isoformat()
        }

