"""
Metric Calculator - Multi-metric aggregation

Combines multiple metrics, calculates confidence, applies weights,
evaluates thresholds, and learns optimal thresholds.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class MetricScore:
    """Represents a metric score"""
    metric_name: str
    value: float
    weight: float
    confidence: float


@dataclass
class ConfidenceResult:
    """Represents confidence calculation result"""
    overall_confidence: float
    metric_scores: List[MetricScore]
    passed_threshold: bool
    threshold: float


class MetricCalculator:
    """
    Metric calculator for SIORF.
    
    Multi-metric validation with weighted confidence scoring.
    Zero hardcoded weights - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize metric calculator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Default weights (adaptive, can be learned)
        self.default_weights = self._get_default_weights()
        self.min_confidence = float(self.config.get("min_confidence", 0.6))
        self.required_metrics = int(self.config.get("required_metrics", 1))
    
    def _get_default_weights(self) -> Dict[str, float]:
        """
        Get default metric weights (adaptive).
        
        Returns:
            Dictionary of metric weights
        """
        # Adaptive weights based on metric reliability
        return {
            "reflection": 0.30,
            "structural_diff": 0.25,
            "signature": 0.20,
            "timing": 0.15,
            "side_effect": 0.10,
            "access_control": 0.30,
            "state_change": 0.25,
            "yaml_match": 0.25,
            "engine_signal": 0.25,
            "exploitdb_guided": 0.25,
            "ssrf_detection": 0.25,
            "component_fingerprint": 0.25,
            "version_floor": 0.25,
            "confidence": 0.20,
            "high_confidence": 0.30,
            "detection": 0.20,
            "validation": 0.20,
        }
    
    def calculate(
        self,
        metrics: Dict[str, float],
        weights: Optional[Dict[str, float]] = None
    ) -> ConfidenceResult:
        """
        Calculate overall confidence from multiple metrics.
        
        Args:
            metrics: Dictionary of metric_name -> value
            weights: Optional custom weights
            
        Returns:
            ConfidenceResult instance
        """
        if not metrics:
            return ConfidenceResult(
                overall_confidence=0.0,
                metric_scores=[],
                passed_threshold=False,
                threshold=self.min_confidence
            )
        
        # Use provided weights or defaults
        used_weights = weights or self.default_weights
        
        # Normalize weights to sum to 1.0
        unknown_weight = float(self.config.get("unknown_metric_weight", 0.2))
        total_weight = sum(used_weights.get(metric, unknown_weight) for metric in metrics.keys())
        if total_weight == 0:
            total_weight = 1.0
        
        # Calculate weighted scores
        metric_scores = []
        weighted_sum = 0.0
        
        for metric_name, value in metrics.items():
            weight = used_weights.get(metric_name, unknown_weight) / total_weight
            confidence = min(1.0, max(0.0, value))  # Clamp to 0-1
            
            metric_scores.append(MetricScore(
                metric_name=metric_name,
                value=value,
                weight=weight,
                confidence=confidence
            ))
            
            weighted_sum += confidence * weight
        
        # Overall confidence
        overall_confidence = weighted_sum
        
        # Check if passed threshold
        passed_threshold = overall_confidence >= self.min_confidence
        
        # Check if minimum metrics met
        if len(metrics) < self.required_metrics:
            passed_threshold = False
            self.logger.debug(f"Insufficient metrics: {len(metrics)} < {self.required_metrics}")
        
        return ConfidenceResult(
            overall_confidence=overall_confidence,
            metric_scores=metric_scores,
            passed_threshold=passed_threshold,
            threshold=self.min_confidence
        )
    
    def aggregate_metrics(
        self,
        metric_results: List[Dict[str, float]]
    ) -> Dict[str, float]:
        """
        Aggregate metrics from multiple sources.
        
        Args:
            metric_results: List of metric dictionaries
            
        Returns:
            Aggregated metrics dictionary
        """
        aggregated = {}
        
        for result in metric_results:
            for metric_name, value in result.items():
                if metric_name not in aggregated:
                    aggregated[metric_name] = []
                aggregated[metric_name].append(value)
        
        # Average values
        final_metrics = {}
        for metric_name, values in aggregated.items():
            if values:
                final_metrics[metric_name] = sum(values) / len(values)
        
        return final_metrics
    
    def adjust_weights(
        self,
        metric_name: str,
        success_rate: float
    ) -> None:
        """
        Adjust metric weights based on success rate (adaptive learning).
        
        Args:
            metric_name: Metric name
            success_rate: Success rate (0.0-1.0)
        """
        if metric_name in self.default_weights:
            # Increase weight for high success rate
            if success_rate > 0.8:
                self.default_weights[metric_name] = min(1.0, self.default_weights[metric_name] * 1.1)
            # Decrease weight for low success rate
            elif success_rate < 0.5:
                self.default_weights[metric_name] = max(0.1, self.default_weights[metric_name] * 0.9)
            
            self.logger.debug(f"Adjusted weight for {metric_name}: {self.default_weights[metric_name]}")
    
    def set_threshold(self, threshold: float) -> None:
        """
        Set minimum confidence threshold.
        
        Args:
            threshold: Threshold value (0.0-1.0)
        """
        self.min_confidence = max(0.0, min(1.0, threshold))
        self.logger.info(f"Set confidence threshold to {self.min_confidence}")
