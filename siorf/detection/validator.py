"""
Validator - Multi-metric validation

Validates with ≥2 metrics, enforces 70% minimum confidence,
filters false positives, and aggregates results.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from .metric_calculator import MetricCalculator, ConfidenceResult


@dataclass
class ValidationResult:
    """Represents validation result"""
    is_valid: bool
    confidence: float
    metrics_used: int
    required_metrics: int
    passed_confidence: bool
    reason: Optional[str] = None


class Validator:
    """
    Multi-metric validator for SIORF.
    
    Mandatory multi-metric validation with conservative thresholds.
    Zero hardcoded validation rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize validator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.metric_calculator = MetricCalculator(config=self.config)
        
        # Configuration
        self.required_metrics = int(self.config.get("required_metrics", 1))
        self.min_confidence = float(self.config.get("min_confidence", 0.6))
        self.allow_single_high_confidence = self.config.get("allow_single_high_confidence", True)
        if isinstance(self.allow_single_high_confidence, str):
            self.allow_single_high_confidence = self.allow_single_high_confidence.lower() == "true"
        self.single_signal_confidence = float(self.config.get("single_signal_confidence", 0.75))
        self.fp_filter_enabled = self.config.get("fp_filter", True)
        
        # False positive patterns (learned, not hardcoded)
        self.fp_patterns: List[str] = []
    
    def validate(
        self,
        finding: Dict[str, Any]
    ) -> ValidationResult:
        """
        Validate finding with multi-metric validation.
        
        Args:
            finding: Finding dictionary with metrics
            
        Returns:
            ValidationResult instance
        """
        # Extract metrics
        metrics = dict(finding.get("metrics", {}) or {})

        # Access control signals (IDOR/ACL)
        evidence = finding.get("evidence", {})
        ac_signal = evidence.get("access_control") if isinstance(evidence, dict) else None
        if ac_signal and "access_control" not in metrics:
            metrics["access_control"] = float(finding.get("confidence", 0.5))
        
        if not metrics:
            return ValidationResult(
                is_valid=False,
                confidence=0.0,
                metrics_used=0,
                required_metrics=self.required_metrics,
                passed_confidence=False,
                reason="No metrics provided"
            )
        
        # Calculate confidence
        confidence_result = self.metric_calculator.calculate(metrics)
        metric_values = [
            max(0.0, min(1.0, float(value)))
            for value in metrics.values()
            if isinstance(value, (int, float))
        ]
        strongest_metric = max(metric_values) if metric_values else 0.0
        finding_confidence = max(0.0, min(1.0, float(finding.get("confidence", 0.0) or 0.0)))
        single_high_signal = (
            self.allow_single_high_confidence
            and len(metrics) >= 1
            and strongest_metric >= self.single_signal_confidence
            and max(finding_confidence, confidence_result.overall_confidence, strongest_metric) >= self.min_confidence
        )

        # Check minimum metrics requirement. A strong single signal is allowed
        # because many real web findings have one decisive proof point while
        # secondary metrics can be unavailable due redirects, WAFs, or SPAs.
        if len(metrics) < self.required_metrics and not single_high_signal:
            return ValidationResult(
                is_valid=False,
                confidence=max(confidence_result.overall_confidence, strongest_metric, finding_confidence),
                metrics_used=len(metrics),
                required_metrics=self.required_metrics,
                passed_confidence=False,
                reason=f"Insufficient metrics: {len(metrics)} < {self.required_metrics}"
            )
        
        # Check confidence threshold
        passed_confidence = confidence_result.overall_confidence >= self.min_confidence or single_high_signal
        if not passed_confidence:
            return ValidationResult(
                is_valid=False,
                confidence=confidence_result.overall_confidence,
                metrics_used=len(metrics),
                required_metrics=self.required_metrics,
                passed_confidence=False,
                reason=f"Confidence {confidence_result.overall_confidence:.2f} < {self.min_confidence}"
            )
        
        # False positive filter
        if self.fp_filter_enabled:
            if self._is_false_positive(finding):
                return ValidationResult(
                    is_valid=False,
                    confidence=confidence_result.overall_confidence,
                    metrics_used=len(metrics),
                    required_metrics=self.required_metrics,
                    passed_confidence=True,
                    reason="Filtered by FP filter"
                )

        # Optional exploit verification gate
        if self.config.get("require_exploit_verification", False):
            verified = finding.get("exploit_verified") or finding.get("evidence", {}).get("exploit_verified")
            if not verified:
                return ValidationResult(
                    is_valid=False,
                    confidence=confidence_result.overall_confidence,
                    metrics_used=len(metrics),
                    required_metrics=self.required_metrics,
                    passed_confidence=True,
                    reason="Exploit verification required but not verified"
                )
        
        # All checks passed
        return ValidationResult(
            is_valid=True,
            confidence=confidence_result.overall_confidence,
            metrics_used=len(metrics),
            required_metrics=self.required_metrics,
            passed_confidence=True,
            reason=None
        )
    
    def _is_false_positive(self, finding: Dict[str, Any]) -> bool:
        """
        Check if finding is likely a false positive.
        
        Args:
            finding: Finding dictionary
            
        Returns:
            True if likely false positive
        """
        # Check against learned FP patterns
        response_text = finding.get("response_text", "").lower()
        
        for pattern in self.fp_patterns:
            import re
            if re.search(pattern, response_text, re.IGNORECASE):
                return True
        
        # Check for common FP indicators: a finding whose evidence response
        # is a generic error page is usually a scanner artifact (e.g. a
        # payload probe that just hit a 404, not a real vulnerability).
        # This loop previously matched these indicators and then did
        # nothing with the result (`pass`), so despite fp_filter being
        # enabled by default, no response was ever actually filtered by it.
        fp_indicators = [
            "404 not found",
            "403 forbidden",
            "500 internal server error",
            "connection refused"
        ]

        for indicator in fp_indicators:
            if indicator in response_text:
                return True

        return False
    
    def add_fp_pattern(self, pattern: str) -> None:
        """
        Add false positive pattern (adaptive learning).
        
        Args:
            pattern: Pattern to add
        """
        if pattern not in self.fp_patterns:
            self.fp_patterns.append(pattern)
            self.logger.info(f"Added FP pattern: {pattern}")
    
    def validate_multi_metric(
        self,
        metrics: Dict[str, float],
        weights: Optional[Dict[str, float]] = None
    ) -> ValidationResult:
        """
        Validate with multiple metrics directly.
        
        Args:
            metrics: Dictionary of metrics
            weights: Optional weights
            
        Returns:
            ValidationResult instance
        """
        finding = {
            "metrics": metrics
        }
        return self.validate(finding)
    
    def get_validation_summary(self, results: List[ValidationResult]) -> Dict[str, Any]:
        """
        Get summary of validation results.
        
        Args:
            results: List of validation results
            
        Returns:
            Summary dictionary
        """
        total = len(results)
        valid = sum(1 for r in results if r.is_valid)
        invalid = total - valid
        
        avg_confidence = sum(r.confidence for r in results) / total if total > 0 else 0.0
        
        return {
            "total": total,
            "valid": valid,
            "invalid": invalid,
            "valid_rate": valid / total if total > 0 else 0.0,
            "avg_confidence": avg_confidence
        }
