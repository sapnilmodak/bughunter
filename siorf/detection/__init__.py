"""
Detection Module

Multi-metric detection: baseline collection, diff engine, signature matching, validation.
"""

from .baseline_collector import BaselineCollector
from .diff_engine import DiffEngine
from .signature_matcher import SignatureMatcher
from .metric_calculator import MetricCalculator
from .validator import Validator
from .access_control_detector import AccessControlDetector
from .triage import Triage
from .ssrf_detector import SSRFDetector
from .file_upload_detector import FileUploadDetector
from .timing_detector import TimingDetector
from .metric_aggregator import MetricAggregator
from .threshold_tuner import ThresholdTuner
from .state_detector import StateDetector
from .matcher_evaluator import MatcherEvaluator, EvaluationResult
from .waf_fingerprinter import WAFFingerprinter

__all__ = [
    "BaselineCollector",
    "DiffEngine",
    "SignatureMatcher",
    "MetricCalculator",
    "Validator",
    "AccessControlDetector",
    "Triage",
    "SSRFDetector",
    "FileUploadDetector",
    "TimingDetector",
    "MetricAggregator",
    "ThresholdTuner",
    "StateDetector",
    "MatcherEvaluator",
    "EvaluationResult",
    "WAFFingerprinter",
]

