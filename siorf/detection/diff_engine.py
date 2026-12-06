"""
Diff Engine - Multi-metric detection engine

Compares response structures, calculates reflection score, structural diff,
signature matching, timing anomalies, and state changes.
Integrates with MetricAggregator for intelligent multi-metric aggregation.
"""

import re
import difflib
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse
from .baseline_collector import Baseline
from .timing_detector import TimingDetector
from .state_detector import StateDetector
from .metric_aggregator import MetricAggregator
from .signature_matcher import SignatureMatcher


@dataclass
class DiffResult:
    """Represents a diff result"""
    reflection_score: float  # 0.0-1.0 (payload reflection)
    structural_diff: float  # 0.0-1.0 (1.0 = completely different)
    signature_score: float  # 0.0-1.0 (error signature match)
    timing_score: float = 0.0  # 0.0-1.0 (timing anomaly)
    state_score: float = 0.0  # 0.0-1.0 (state change)
    confidence: float = 0.0  # 0.0-1.0 (overall confidence)
    metrics: Dict[str, float] = field(default_factory=dict)  # All metric scores


class DiffEngine:
    """
    Multi-metric diff engine for SIORF.
    
    Integrates reflection, structural diff, signature, timing, and state detection.
    Uses MetricAggregator for intelligent multi-metric aggregation.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize diff engine.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Initialize detectors
        self.timing_detector = TimingDetector(config=config) if config.get("enable_timing", False) else None
        self.state_detector = StateDetector(config=config) if config.get("enable_state", False) else None
        self.metric_aggregator = MetricAggregator(config=config)
        self.signature_matcher = SignatureMatcher(config=config)
        
        # Detection config from YAML
        self.detection_config = config.get("detection", {})
        self.metrics_enabled = self.detection_config.get("metrics", ["reflection", "structural-diff", "signature"])
        self.metric_weights = self.detection_config.get("thresholds", {}).get("metric_weights", {})
        self.required_metrics = self.detection_config.get("multi_metric", {}).get("required", 1)
    
    def diff(
        self,
        baseline: Baseline,
        response: HTTPResponse,
        payload: str,
        timing_data: Optional[Dict[str, Any]] = None,
        baseline_state: Optional[Any] = None,
        context: Optional[str] = None
    ) -> DiffResult:
        """
        Calculate diff between baseline and response with multi-metric detection.

        Args:
            baseline: Baseline instance
            response: Response to compare
            payload: Injected payload (for reflection detection)
            timing_data: Optional timing data (for timing detection)
            baseline_state: Optional baseline state (for state detection)
            context: Optional injection context (e.g. from ContextClassifier -
                "html-attribute", "js-string", ...) used by context_breakout.
                Callers that don't compute context can omit it; the metric
                simply won't fire (0.0) rather than erroring.

        Returns:
            DiffResult instance
        """
        # Get response text
        try:
            response_text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            response_text = ""
        
        baseline_text = baseline.stable_content if baseline.stable_content else ""
        
        # Collect all metric scores
        metrics = {}
        
        # Calculate reflection score
        if "reflection" in self.metrics_enabled:
            reflection_score = self._calculate_reflection(payload, response_text)
            metrics["reflection"] = reflection_score
        else:
            reflection_score = 0.0
        
        # Calculate structural diff
        if "structural-diff" in self.metrics_enabled or "structural_diff" in self.metrics_enabled:
            structural_diff = self._calculate_structural_diff(baseline_text, response_text)
            metrics["structural_diff"] = structural_diff
        else:
            structural_diff = 0.0
        
        # Calculate signature score
        if "signature" in self.metrics_enabled:
            signature_score = self._calculate_signature(response)
            metrics["signature"] = signature_score
        else:
            signature_score = 0.0
        
        # Calculate timing score (if enabled and data provided)
        timing_score = 0.0
        if "timing" in self.metrics_enabled and self.timing_detector and timing_data:
            try:
                timing_result = self.timing_detector.detect_anomaly(
                    timing_data.get("baseline_times", []),
                    timing_data.get("test_times", [])
                )
                timing_score = self.timing_detector.calculate_timing_score(timing_result)
                metrics["timing"] = timing_score
            except Exception as e:
                self.logger.debug(f"Timing detection failed: {e}")
        
        # Calculate attribute-breakout score (did the payload escape the
        # quoted HTML attribute it landed in?)
        if "attribute_breakout" in self.metrics_enabled:
            metrics["attribute_breakout"] = self._calculate_attribute_breakout(payload, response_text)

        # Calculate context-breakout score (did the payload escape its whole
        # injection context - e.g. out of a JS string into live markup?)
        if "context_breakout" in self.metrics_enabled:
            metrics["context_breakout"] = self._calculate_context_breakout(payload, response_text, context)

        # Calculate state score (if enabled and baseline state provided)
        state_score = 0.0
        if "state_change" in self.metrics_enabled and self.state_detector and baseline_state:
            try:
                test_state = self.state_detector.extract_state(response)
                state_change = self.state_detector.detect_state_change(baseline_state, test_state)
                state_score = self.state_detector.calculate_state_score(state_change)
                metrics["state_change"] = state_score
            except Exception as e:
                self.logger.debug(f"State detection failed: {e}")
        
        # Aggregate metrics using MetricAggregator
        aggregation_result = self.metric_aggregator.aggregate(
            metrics=metrics,
            weights=self.metric_weights,
            required_count=self.required_metrics,
            combination_mode=self.detection_config.get("multi_metric", {}).get("combination", "intelligent")
        )
        
        confidence = aggregation_result.overall_confidence
        
        return DiffResult(
            reflection_score=reflection_score,
            structural_diff=structural_diff,
            signature_score=signature_score,
            timing_score=timing_score,
            state_score=state_score,
            confidence=confidence,
            metrics=metrics
        )
    
    def _calculate_reflection(self, payload: str, response_text: str) -> float:
        """
        Calculate payload reflection score.
        
        Args:
            payload: Injected payload
            response_text: Response body
            
        Returns:
            Reflection score (0.0-1.0)
        """
        if not payload or not response_text:
            return 0.0

        # Exact reflection (the payload appears verbatim, unescaped) is the
        # strongest signal.
        if payload in response_text:
            return 1.0

        # `response_text.count(payload) > 0` used to gate this whole
        # function, but that condition is exactly equivalent to
        # `payload in response_text` above — so this encoded-variant check
        # was unreachable dead code (the exact-match branch inside always
        # fired first and returned before it could run). Checking encoded
        # variants independently of the exact-match count means a payload
        # reflected only in HTML-encoded form gets its intended partial
        # credit instead of never being checked at all.
        encoded_variants = [
            payload.replace("<", "&lt;").replace(">", "&gt;"),
            payload.replace("'", "&#39;"),
            payload.replace('"', "&quot;")
        ]
        for variant in encoded_variants:
            if variant in response_text:
                return 0.7

        return 0.0
    
    # Cap comparison length so SequenceMatcher's cost stays bounded on huge
    # bodies - mirrors the size-cap convention used elsewhere in the
    # detection/ package (e.g. SIORF_SAST_MAX_FILE_SIZE-style limits), just
    # scoped to a single diff instead of a whole scan.
    _STRUCTURAL_DIFF_MAX_CHARS = 200_000

    def _calculate_structural_diff(self, baseline_text: str, response_text: str) -> float:
        """
        Calculate structural difference by blending two complementary
        signals instead of relying on either alone:

        - content_diff (difflib.SequenceMatcher ratio): real longest-
          matching-blocks similarity, pure stdlib. Catches the case the old
          length+hash implementation completely missed - two same-length
          responses with totally different content used to score as if
          nothing had changed.
        - size_diff (length delta, amplified x2 exactly as the original
          implementation did): stays sensitive to "a content block was
          added/removed against a mostly-static boilerplate page" - e.g.
          boolean-based SQLi returning more/fewer result rows inside an
          otherwise-identical HTML shell. Content-similarity alone under-
          weights this case, because the large shared boilerplate dilutes
          SequenceMatcher's overall ratio even though the added/removed
          rows are a real, meaningful, exploitable difference.

        Taking the max of the two means this is never weaker than either
        signal alone: it strictly closes the "same-length-different-
        content" gap while preserving the size-delta sensitivity boolean-
        based detection already depended on.

        Args:
            baseline_text: Baseline response text
            response_text: Test response text

        Returns:
            Structural diff score (0.0-1.0, 1.0 = completely different)
        """
        if not baseline_text and not response_text:
            return 0.0
        if not baseline_text or not response_text:
            return 1.0

        baseline_cmp = baseline_text[: self._STRUCTURAL_DIFF_MAX_CHARS]
        response_cmp = response_text[: self._STRUCTURAL_DIFF_MAX_CHARS]

        if baseline_cmp == response_cmp:
            return 0.0

        similarity = difflib.SequenceMatcher(None, baseline_cmp, response_cmp).ratio()
        content_diff = max(0.0, 1.0 - similarity)

        baseline_len = len(baseline_text)
        response_len = len(response_text)
        size_diff = abs(baseline_len - response_len) / max(baseline_len, response_len, 1)
        amplified_size_diff = min(1.0, size_diff * 2)

        return min(1.0, max(content_diff, amplified_size_diff))
    
    def _calculate_signature(self, response: HTTPResponse) -> float:
        """
        Calculate signature match score using the real multi-DBMS/multi-class
        SignatureMatcher (SQL error, XSS execution, command injection, path
        traversal, XXE, template injection) instead of a hand-rolled
        substring list, so every caller of diff() gets the same signature
        coverage the SQLi error-based test already gets directly.

        Args:
            response: Response to analyze

        Returns:
            Signature score (0.0-1.0) - highest confidence among all matches
        """
        try:
            matches = self.signature_matcher.match(response)
        except Exception as e:
            self.logger.debug(f"Signature matching failed: {e}")
            return 0.0

        if not matches:
            return 0.0

        return max(match.confidence for match in matches)
    
    def _calculate_attribute_breakout(self, payload: str, response_text: str) -> float:
        """
        Detect whether a reflected payload actually broke out of the quoted
        HTML attribute it landed in, rather than just being reflected inside
        the attribute value harmlessly.

        Confirms breakout only when: (a) the payload contains a raw quote
        character, (b) that same quote character is reflected *unescaped*
        (not as &quot;/&#39;) in the response, and (c) it is immediately
        followed by either a new attribute (`whitespace + name=`) or a tag
        close (`>`) - i.e. the quote didn't just appear, it actually
        terminated the attribute value structurally. This mirrors the
        windowed-regex approach ContextClassifier._classify_html_context
        already uses for consistency, but runs on the reflected span instead
        of classifying the pre-injection page.

        Args:
            payload: Injected payload
            response_text: Response body

        Returns:
            Attribute-breakout score (0.0-1.0)
        """
        if not payload or not response_text:
            return 0.0

        quote_chars = [q for q in ('"', "'") if q in payload]
        if not quote_chars:
            return 0.0

        idx = response_text.find(payload)
        if idx == -1:
            # Payload may have been partially transformed; fall back to
            # locating the quote character itself is too noisy to be safe,
            # so without a located reflection there is nothing to confirm.
            return 0.0

        window_end = min(len(response_text), idx + len(payload) + 60)
        window = response_text[idx:window_end]

        for quote in quote_chars:
            # An unescaped quote immediately followed by whitespace + a new
            # attribute name, or by a tag close, means the attribute value
            # was structurally terminated - not just that a quote character
            # happens to be present in the reflected text.
            breakout_pattern = re.compile(
                re.escape(quote) + r'\s*(?:[a-zA-Z-]+\s*=|/?>)'
            )
            if breakout_pattern.search(window):
                return 0.9

        # Quote is reflected raw but no structural evidence it terminated
        # the attribute - weaker, partial-credit signal only.
        for quote in quote_chars:
            if quote in window:
                return 0.3

        return 0.0

    def _calculate_context_breakout(
        self,
        payload: str,
        response_text: str,
        context: Optional[str]
    ) -> float:
        """
        Detect whether a reflected payload escaped its *entire* injection
        context (not just a surrounding attribute) - e.g. broke out of a JS
        string into live HTML markup, or broke out of a CSS block. This is a
        stronger, corroborating signal than attribute_breakout and is kept
        deliberately conservative (specific escape markers only) since a
        false positive here would wrongly corroborate a non-finding.

        Args:
            payload: Injected payload
            response_text: Response body
            context: Injection context from ContextClassifier, or None if
                the caller didn't compute one (metric simply won't fire)

        Returns:
            Context-breakout score (0.0-1.0)
        """
        if not payload or not response_text or not context:
            return 0.0

        idx = response_text.find(payload)
        if idx == -1:
            return 0.0

        window_end = min(len(response_text), idx + len(payload) + 80)
        window = response_text[idx:window_end]
        window_lower = window.lower()

        if context in ("js-string", "js-code"):
            # Escaped the script block entirely into live markup.
            if "</script" in window_lower and "</script" in payload.lower():
                return 0.9
        elif context == "html-attribute":
            # Escaped past the attribute AND the tag into a brand-new
            # element (stronger than merely closing the attribute).
            if re.search(r'>\s*<(script|img|svg|iframe)', window_lower):
                return 0.9
        elif context == "css":
            if "</style" in window_lower and "</style" in payload.lower():
                return 0.9
        elif context == "json-value":
            # Unescaped quote immediately followed by JSON structural
            # punctuation means it broke out of the string value into the
            # surrounding object/array structure.
            if re.search(r'"\s*[,:}\]]', window) and '"' in payload:
                return 0.7

        return 0.0

    def _calculate_confidence(
        self,
        reflection_score: float,
        structural_diff: float,
        signature_score: float
    ) -> float:
        """
        Calculate overall confidence using weighted average.
        
        Args:
            reflection_score: Reflection score
            structural_diff: Structural diff score
            signature_score: Signature score
            
        Returns:
            Overall confidence (0.0-1.0)
        """
        # Weights: reflection 0.5, structural 0.3, signature 0.2
        confidence = (
            reflection_score * 0.5 +
            structural_diff * 0.3 +
            signature_score * 0.2
        )
        
        return min(1.0, max(0.0, confidence))
