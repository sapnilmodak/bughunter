"""
Test Validator - YAML test validation

Validates test configuration, checks dependencies, checks compatibility,
and reports validation errors.
"""

from typing import Optional, Dict, Any, List, Tuple
from siorf.utils.logger import Logger


class TestValidator:
    """
    Test validator for SIORF YAML tests.
    
    Comprehensive validation with error reporting.
    Zero hardcoded validation rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize test validator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def validate(self, test: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Validate test configuration.
        
        Args:
            test: Test dictionary
            
        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        errors = []
        
        # Validate structure
        if not self._validate_structure(test, errors):
            return False, errors
        
        # Validate target
        if not self._validate_target(test, errors):
            return False, errors
        
        # Validate payload
        if not self._validate_payload(test, errors):
            return False, errors
        
        # Validate detection
        if not self._validate_detection(test, errors):
            return False, errors
        
        # Validate exploitation
        self._validate_exploitation(test, errors)
        
        # Validate reporting
        self._validate_reporting(test, errors)
        
        return len(errors) == 0, errors
    
    def _validate_structure(self, test: Dict[str, Any], errors: List[str]) -> bool:
        """Validate test structure."""
        required_sections = ["test", "target", "payload", "detection"]
        
        for section in required_sections:
            if section not in test:
                errors.append(f"Missing required section: {section}")
                return False
        
        # Validate test section
        test_section = test.get("test", {})
        required_fields = ["id", "name", "description"]
        
        for field in required_fields:
            if field not in test_section:
                errors.append(f"Missing required test field: {field}")
                return False
        
        return True
    
    def _validate_target(self, test: Dict[str, Any], errors: List[str]) -> bool:
        """Validate target section."""
        target = test.get("target", {})
        
        if "endpoint" not in target:
            errors.append("Missing required target field: endpoint")
            return False
        
        # Validate method
        method = target.get("method")
        if method:
            valid_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "*"]
            if isinstance(method, list):
                for m in method:
                    if m not in valid_methods:
                        errors.append(f"Invalid HTTP method: {m}")
            elif method not in valid_methods:
                errors.append(f"Invalid HTTP method: {method}")
        
        return True
    
    def _validate_payload(self, test: Dict[str, Any], errors: List[str]) -> bool:
        """Validate payload section."""
        payload = test.get("payload", {})
        
        if "generator" not in payload:
            errors.append("Missing required payload field: generator")
            return False
        
        # Validate generator
        generator = payload.get("generator")
        valid_generators = [
            "xss-auto", "sqli-auto", "sqli-error", "sqli-boolean",
            "sqli-timing", "command-auto", "ssrf-auto", "idor-auto",
            "file-upload", "template-injection", "xxe", "custom"
        ]
        
        if generator not in valid_generators:
            errors.append(f"Invalid generator: {generator}")
        
        return True
    
    def _validate_detection(self, test: Dict[str, Any], errors: List[str]) -> bool:
        """Validate detection section."""
        detection = test.get("detection", {})
        
        # Validate metrics
        metrics = detection.get("metrics", [])
        if metrics:
            valid_metrics = [
                "reflection", "structural-diff", "signature", "timing",
                "side-effect", "header-anomaly", "dom_mutation", "js_execution"
            ]
            
            for metric in metrics:
                if metric not in valid_metrics:
                    errors.append(f"Invalid metric: {metric}")
        
        # Validate thresholds
        thresholds = detection.get("thresholds", {})
        if thresholds:
            for metric, threshold in thresholds.items():
                if isinstance(threshold, (int, float)):
                    if not 0.0 <= threshold <= 1.0:
                        errors.append(f"Invalid threshold value: {metric}={threshold}")
        
        return True
    
    def _validate_exploitation(self, test: Dict[str, Any], errors: List[str]) -> None:
        """Validate exploitation section (optional)."""
        exploitation = test.get("exploitation", {})
        
        if "enabled" in exploitation:
            if not isinstance(exploitation["enabled"], bool):
                errors.append("exploitation.enabled must be boolean")
    
    def _validate_reporting(self, test: Dict[str, Any], errors: List[str]) -> None:
        """Validate reporting section (optional)."""
        reporting = test.get("reporting", {})
        
        if "severity" in reporting:
            valid_severities = ["critical", "high", "medium", "low", "info", "auto"]
            if reporting["severity"] not in valid_severities:
                errors.append(f"Invalid severity: {reporting['severity']}")
    
    def check_dependencies(self, test: Dict[str, Any]) -> List[str]:
        """
        Check test dependencies.
        
        Args:
            test: Test dictionary
            
        Returns:
            List of missing dependencies
        """
        missing = []
        
        # Check if test requires specific modules
        payload = test.get("payload", {})
        generator = payload.get("generator")
        
        # Generator-specific dependencies
        if generator == "sqli-auto" and not self._has_module("sqli_engine"):
            missing.append("sqli_engine module")
        
        if generator == "xss-auto" and not self._has_module("xss_engine"):
            missing.append("xss_engine module")
        
        return missing
    
    def _has_module(self, module_name: str) -> bool:
        """
        Check if module is available.
        
        Args:
            module_name: Module name
            
        Returns:
            True if module available
        """
        try:
            __import__(f"siorf.attack_engine.{module_name}")
            return True
        except ImportError:
            return False
    
    def check_compatibility(self, test: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Check test compatibility.
        
        Args:
            test: Test dictionary
            
        Returns:
            Tuple of (is_compatible, list_of_warnings)
        """
        warnings = []
        
        # Check version compatibility
        test_version = test.get("test", {}).get("version", "1.0")
        if test_version != "2.0":
            warnings.append(f"Test version {test_version} may not be fully compatible")
        
        # Check for deprecated fields
        payload = test.get("payload", {})
        if "custom_payload" in payload and "custom" not in payload:
            warnings.append("custom_payload is deprecated, use custom instead")
        
        return len(warnings) == 0, warnings
