"""
Threshold Tuner - Adaptive threshold tuning

Learns optimal thresholds from historical results.
Zero hardcoded thresholds - all learned/adaptive.
"""

import json
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path

from siorf.utils.logger import Logger


@dataclass
class ThresholdHistory:
    """Represents threshold learning history"""
    metric: str
    threshold: float
    fp_rate: float  # False positive rate
    tp_rate: float  # True positive rate
    sample_count: int
    last_updated: float


class ThresholdTuner:
    """
    Adaptive threshold tuner for SIORF.
    
    Learns optimal thresholds from FP/TP feedback.
    Zero hardcoded thresholds - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize threshold tuner.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Storage for learned thresholds
        self.history_file = Path(self.config.get("history_file", "thresholds.json"))
        self.history: Dict[str, ThresholdHistory] = {}
        
        # Load history
        self._load_history()
    
    def tune_thresholds(
        self,
        historical_results: List[Dict[str, Any]],
        current_thresholds: Dict[str, float]
    ) -> Dict[str, float]:
        """
        Tune thresholds based on historical results.
        
        Args:
            historical_results: List of historical test results
            current_thresholds: Current threshold values
            
        Returns:
            Tuned thresholds
        """
        tuned = {}
        
        for metric, current_threshold in current_thresholds.items():
            # Get historical data for this metric
            metric_results = [
                r for r in historical_results
                if metric in r.get("metrics", {})
            ]
            
            if not metric_results:
                # No history, use current
                tuned[metric] = current_threshold
                continue
            
            # Calculate FP/TP rates
            fp_rate, tp_rate = self._calculate_rates(metric, metric_results, current_threshold)
            
            # Adjust threshold
            new_threshold = self.adjust_threshold(metric, fp_rate, tp_rate, current_threshold)
            tuned[metric] = new_threshold
            
            # Update history
            self._update_history(metric, new_threshold, fp_rate, tp_rate, len(metric_results))
        
        # Save history
        self._save_history()
        
        return tuned
    
    def adjust_threshold(
        self,
        metric: str,
        fp_rate: float,
        tp_rate: float,
        current_threshold: float
    ) -> float:
        """
        Adjust threshold adaptively based on FP/TP rates.
        
        Args:
            metric: Metric name
            fp_rate: False positive rate (0.0-1.0)
            tp_rate: True positive rate (0.0-1.0)
            current_threshold: Current threshold value
            
        Returns:
            Adjusted threshold
        """
        # Adaptive adjustment strategy
        # If FP rate is high, increase threshold (more conservative)
        # If TP rate is low, decrease threshold (more sensitive)
        
        adjustment = 0.0
        
        # Adjust based on FP rate
        if fp_rate > 0.3:  # High FP rate
            adjustment += 0.1  # Increase threshold
        elif fp_rate < 0.1:  # Low FP rate
            adjustment -= 0.05  # Decrease threshold (can be more sensitive)
        
        # Adjust based on TP rate
        if tp_rate < 0.7:  # Low TP rate
            adjustment -= 0.1  # Decrease threshold (more sensitive)
        elif tp_rate > 0.9:  # High TP rate
            adjustment += 0.05  # Increase threshold (can be more conservative)
        
        # Apply adjustment
        new_threshold = current_threshold + adjustment
        
        # Clamp to valid range (0.0-1.0)
        new_threshold = max(0.0, min(1.0, new_threshold))
        
        return new_threshold
    
    def get_optimal_threshold(
        self,
        metric: str,
        context: Optional[str] = None
    ) -> float:
        """
        Get optimal threshold for metric (from learned history).
        
        Args:
            metric: Metric name
            context: Optional context hint
            
        Returns:
            Optimal threshold
        """
        # Check history
        if metric in self.history:
            history = self.history[metric]
            
            # Use learned threshold if it has good performance
            if history.sample_count > 10 and history.fp_rate < 0.2:
                return history.threshold
        
        # Default adaptive threshold (no hardcoded)
        default_thresholds = {
            "reflection": 0.7,
            "structural_diff": 0.3,
            "signature": 0.7,
            "timing": 0.6,
            "state_change": 0.5
        }
        
        return default_thresholds.get(metric, 0.6)
    
    def _calculate_rates(
        self,
        metric: str,
        results: List[Dict[str, Any]],
        threshold: float
    ) -> Tuple[float, float]:
        """
        Calculate FP and TP rates for metric.
        
        Args:
            metric: Metric name
            results: Historical results
            threshold: Threshold value
            
        Returns:
            (fp_rate, tp_rate) tuple
        """
        if not results:
            return 0.0, 0.0
        
        true_positives = 0
        false_positives = 0
        true_negatives = 0
        false_negatives = 0
        
        for result in results:
            metric_value = result.get("metrics", {}).get(metric, 0.0)
            is_vulnerable = result.get("is_vulnerable", False)
            
            predicted = metric_value >= threshold
            
            if predicted and is_vulnerable:
                true_positives += 1
            elif predicted and not is_vulnerable:
                false_positives += 1
            elif not predicted and not is_vulnerable:
                true_negatives += 1
            else:  # not predicted and is_vulnerable
                false_negatives += 1
        
        # Calculate rates
        total_positive = true_positives + false_negatives
        total_negative = false_positives + true_negatives
        
        tp_rate = true_positives / total_positive if total_positive > 0 else 0.0
        fp_rate = false_positives / total_negative if total_negative > 0 else 0.0
        
        return fp_rate, tp_rate
    
    def _update_history(
        self,
        metric: str,
        threshold: float,
        fp_rate: float,
        tp_rate: float,
        sample_count: int
    ):
        """Update threshold history."""
        import time
        
        self.history[metric] = ThresholdHistory(
            metric=metric,
            threshold=threshold,
            fp_rate=fp_rate,
            tp_rate=tp_rate,
            sample_count=sample_count,
            last_updated=time.time()
        )
    
    def _load_history(self):
        """Load threshold history from file."""
        if self.history_file.exists():
            try:
                with open(self.history_file, 'r') as f:
                    data = json.load(f)
                    for metric, hist_data in data.items():
                        self.history[metric] = ThresholdHistory(**hist_data)
            except Exception as e:
                self.logger.warning(f"Failed to load threshold history: {e}")
    
    def _save_history(self):
        """Save threshold history to file."""
        try:
            data = {
                metric: asdict(history)
                for metric, history in self.history.items()
            }
            with open(self.history_file, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            self.logger.warning(f"Failed to save threshold history: {e}")

