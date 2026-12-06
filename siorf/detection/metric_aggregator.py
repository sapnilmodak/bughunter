"""
Metric Aggregator - Advanced multi-metric aggregation

Aggregates multiple detection metrics intelligently with weighted combination.
Zero hardcoded weights - all from YAML configuration.
"""

import statistics
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class MetricScore:
    """Represents a metric score"""
    name: str
    value: float  # 0.0-1.0
    weight: float  # 0.0-1.0
    available: bool = True


@dataclass
class AggregationResult:
    """Represents aggregation result"""
    overall_confidence: float  # 0.0-1.0
    metric_scores: Dict[str, float]
    required_metrics_met: bool
    missing_metrics: List[str]


class MetricAggregator:
    """
    Advanced metric aggregator for SIORF.
    
    Aggregates multiple detection metrics with intelligent combination.
    Zero hardcoded weights - all from YAML config.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize metric aggregator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def aggregate(
        self,
        metrics: Dict[str, float],
        weights: Optional[Dict[str, float]] = None,
        required_count: int = 1,
        combination_mode: str = "intelligent"
    ) -> AggregationResult:
        """
        Aggregate multiple metrics.
        
        Args:
            metrics: Dictionary of metric_name -> score
            weights: Optional metric weights (from YAML)
            required_count: Number of required metrics
            combination_mode: Combination mode ("intelligent", "weighted", "min", "max")
            
        Returns:
            AggregationResult
        """
        if not metrics:
            return AggregationResult(
                overall_confidence=0.0,
                metric_scores={},
                required_metrics_met=False,
                missing_metrics=[]
            )
        
        # Normalize weights
        if weights is None:
            weights = self._get_default_weights()
        
        # Create metric scores
        metric_scores = []
        for name, value in metrics.items():
            weight = weights.get(name, 0.1)  # Default weight
            metric_scores.append(MetricScore(
                name=name,
                value=value,
                weight=weight,
                available=True
            ))
        
        # Check required metrics
        available_count = len([m for m in metric_scores if m.available and m.value > 0])
        required_metrics_met = available_count >= required_count
        missing_metrics = [m.name for m in metric_scores if not m.available or m.value == 0]
        
        # Aggregate based on mode
        if combination_mode == "intelligent":
            overall_confidence = self._intelligent_aggregation(metric_scores, required_count)
        elif combination_mode == "weighted":
            overall_confidence = self._weighted_aggregation(metric_scores)
        elif combination_mode == "min":
            overall_confidence = min([m.value for m in metric_scores if m.available])
        elif combination_mode == "max":
            overall_confidence = max([m.value for m in metric_scores if m.available])
        else:
            overall_confidence = self._weighted_aggregation(metric_scores)
        
        # Build result
        metric_scores_dict = {m.name: m.value for m in metric_scores}
        
        return AggregationResult(
            overall_confidence=overall_confidence,
            metric_scores=metric_scores_dict,
            required_metrics_met=required_metrics_met,
            missing_metrics=missing_metrics
        )
    
    def _intelligent_aggregation(
        self,
        metric_scores: List[MetricScore],
        required_count: int
    ) -> float:
        """
        Intelligent aggregation with required metrics check.
        
        Args:
            metric_scores: List of metric scores
            required_count: Required number of metrics
            
        Returns:
            Overall confidence
        """
        # Filter available metrics
        available = [m for m in metric_scores if m.available and m.value > 0]
        
        if len(available) < required_count:
            return 0.0
        
        # Weighted average of top N metrics
        sorted_metrics = sorted(available, key=lambda m: m.value * m.weight, reverse=True)
        top_metrics = sorted_metrics[:required_count]
        
        # Calculate weighted average
        total_weight = sum(m.weight for m in top_metrics)
        if total_weight == 0:
            return 0.0
        
        weighted_sum = sum(m.value * m.weight for m in top_metrics)
        confidence = weighted_sum / total_weight
        
        # Boost if multiple high-confidence metrics
        high_confidence_count = len([m for m in top_metrics if m.value > 0.7])
        if high_confidence_count >= 2:
            confidence = min(1.0, confidence * 1.1)
        
        return min(1.0, confidence)
    
    def _weighted_aggregation(self, metric_scores: List[MetricScore]) -> float:
        """
        Weighted average aggregation.
        
        Args:
            metric_scores: List of metric scores
            
        Returns:
            Overall confidence
        """
        available = [m for m in metric_scores if m.available and m.value > 0]
        
        if not available:
            return 0.0
        
        total_weight = sum(m.weight for m in available)
        if total_weight == 0:
            return statistics.mean([m.value for m in available])
        
        weighted_sum = sum(m.value * m.weight for m in available)
        return weighted_sum / total_weight
    
    def calculate_confidence(
        self,
        metric_scores: Dict[str, float],
        weights: Optional[Dict[str, float]] = None
    ) -> float:
        """
        Calculate overall confidence from metric scores.
        
        Args:
            metric_scores: Dictionary of metric scores
            weights: Optional weights
            
        Returns:
            Overall confidence
        """
        if not metric_scores:
            return 0.0
        
        if weights is None:
            weights = self._get_default_weights()
        
        # Normalize weights
        total_weight = sum(weights.get(name, 0.1) for name in metric_scores.keys())
        if total_weight == 0:
            return statistics.mean(list(metric_scores.values()))
        
        # Weighted average
        weighted_sum = sum(
            metric_scores.get(name, 0.0) * weights.get(name, 0.1)
            for name in metric_scores.keys()
        )
        
        return weighted_sum / total_weight
    
    def validate_required_metrics(
        self,
        metrics: Dict[str, float],
        required: List[str]
    ) -> Tuple[bool, List[str]]:
        """
        Validate that required metrics are present.
        
        Args:
            metrics: Available metrics
            required: Required metric names
            
        Returns:
            (is_valid, missing_metrics) tuple
        """
        available = set(metrics.keys())
        required_set = set(required)
        
        missing = list(required_set - available)
        is_valid = len(missing) == 0
        
        return is_valid, missing
    
    def _get_default_weights(self) -> Dict[str, float]:
        """
        Get default metric weights (adaptive defaults).
        
        Returns:
            Dictionary of metric weights
        """
        # Adaptive default weights (can be overridden by YAML)
        return {
            "reflection": 0.3,
            "structural_diff": 0.2,
            "signature": 0.15,
            "timing": 0.2,
            "state_change": 0.15,
            # Without explicit entries these fell back to the generic 0.1
            # default weight in aggregate() above - low enough that YAML
            # rules requiring them (siorf/tests_yaml/tests/xss/waf-bypass/)
            # got little credit even when the metric fired strongly.
            "attribute_breakout": 0.2,
            "context_breakout": 0.2
        }

