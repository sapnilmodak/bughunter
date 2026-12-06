"""
Learning Engine - Pattern learning and adaptation

Learns from successful attacks and false positives, recognizes patterns,
and adapts thresholds. Zero hardcoded learning - all algorithmic.
"""

import json
import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, asdict

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse
from siorf.core.models import Finding


@dataclass
class LearnedPattern:
    """Represents a learned pattern"""
    pattern_id: str
    vuln_type: str
    context: str
    payload_pattern: str
    success_count: int
    failure_count: int
    confidence: float
    last_used: float
    metadata: Dict[str, Any]


class LearningEngine:
    """
    Learning engine for SIORF.
    
    Learns from attacks and adapts thresholds and payloads.
    Zero hardcoded learning - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize learning engine.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Pattern storage (algorithmic)
        self.patterns: Dict[str, List[LearnedPattern]] = {}
        
        # Threshold tuning data
        self.threshold_history: Dict[str, List[float]] = {}
        
        # Learning enabled
        self.learning_enabled = self.config.get("learning", {}).get("enabled", True)
    
    def learn_success_pattern(
        self,
        attack: Dict[str, Any],
        response: HTTPResponse
    ) -> None:
        """
        Learn from successful attack pattern.
        
        Args:
            attack: Attack configuration
            response: Response from attack
        """
        if not self.learning_enabled:
            return
        
        vuln_type = attack.get("vuln_type", "unknown")
        context = attack.get("context", "unknown")
        payload = attack.get("payload", "")
        
        # Find or create pattern
        pattern = self._find_or_create_pattern(vuln_type, context, payload)
        
        # Update success count
        pattern.success_count += 1
        pattern.last_used = time.time()
        
        # Update confidence (algorithmic)
        total = pattern.success_count + pattern.failure_count
        pattern.confidence = pattern.success_count / total if total > 0 else 0.0
        
        # Store metadata
        pattern.metadata.update({
            "last_response_status": response.status_code,
            "last_response_size": len(response.body)
        })
        
        self.logger.debug(f"Learned success pattern for {vuln_type}/{context}")
    
    def learn_false_positive(
        self,
        finding: Finding,
        verification: Dict[str, Any]
    ) -> None:
        """
        Learn from false positive.
        
        Args:
            finding: Finding that was false positive
            verification: Verification result
        """
        if not self.learning_enabled:
            return
        
        vuln_type = finding.vuln_type
        context = finding.context or "unknown"
        
        # Find patterns for this vuln_type/context
        patterns = self.patterns.get(f"{vuln_type}:{context}", [])
        
        # Update failure count for similar patterns
        for pattern in patterns:
            # Check if pattern is similar to finding
            if self._is_pattern_similar(pattern, finding):
                pattern.failure_count += 1
                
                # Update confidence
                total = pattern.success_count + pattern.failure_count
                pattern.confidence = pattern.success_count / total if total > 0 else 0.0
                
                self.logger.debug(f"Updated pattern failure count for {vuln_type}/{context}")
    
    def get_learned_patterns(
        self,
        vuln_type: str,
        context: Dict[str, Any]
    ) -> List[LearnedPattern]:
        """
        Get learned patterns for vulnerability type and context.
        
        Args:
            vuln_type: Vulnerability type
            context: Attack context
            
        Returns:
            List of learned patterns
        """
        context_type = context.get("context", "unknown")
        key = f"{vuln_type}:{context_type}"
        
        patterns = self.patterns.get(key, [])
        
        # Filter by confidence
        min_confidence = context.get("min_confidence", 0.5)
        patterns = [p for p in patterns if p.confidence >= min_confidence]
        
        # Sort by confidence (descending)
        patterns.sort(key=lambda p: p.confidence, reverse=True)
        
        return patterns
    
    def score_payload(
        self,
        payload: str,
        context: Dict[str, Any],
        learned_patterns: List[LearnedPattern]
    ) -> float:
        """
        Score payload using learned patterns (ML-lite).
        
        Args:
            payload: Payload to score
            context: Attack context
            learned_patterns: Learned patterns
            
        Returns:
            Score (0.0-1.0)
        """
        if not learned_patterns:
            return 0.5  # Neutral score
        
        # Find matching patterns
        matching_patterns = []
        for pattern in learned_patterns:
            if self._payload_matches_pattern(payload, pattern):
                matching_patterns.append(pattern)
        
        if not matching_patterns:
            return 0.5  # No match, neutral
        
        # Calculate weighted score
        total_score = 0.0
        total_weight = 0.0
        
        for pattern in matching_patterns:
            weight = pattern.confidence * pattern.success_count
            total_score += pattern.confidence * weight
            total_weight += weight
        
        if total_weight > 0:
            return min(1.0, total_score / total_weight)
        else:
            return 0.5
    
    def tune_thresholds(
        self,
        historical_data: List[Dict[str, Any]]
    ) -> Dict[str, float]:
        """
        Tune thresholds adaptively based on historical data.
        
        Args:
            historical_data: Historical detection data
            
        Returns:
            Dictionary of tuned thresholds
        """
        if not historical_data:
            return {}
        
        # Analyze historical data
        true_positives = [d for d in historical_data if d.get("verified", False) and d.get("finding", False)]
        false_positives = [d for d in historical_data if d.get("verified", False) and not d.get("finding", False)]
        
        # Calculate optimal threshold (algorithmic)
        # Use precision-recall optimization
        
        thresholds = {}
        
        if true_positives and false_positives:
            # Calculate optimal threshold for each metric
            for metric in ["reflection", "structural_diff", "signature"]:
                tp_scores = [d.get(metric, 0.0) for d in true_positives]
                fp_scores = [d.get(metric, 0.0) for d in false_positives]
                
                if tp_scores and fp_scores:
                    # Optimal threshold: maximize precision while maintaining recall
                    avg_tp = sum(tp_scores) / len(tp_scores)
                    avg_fp = sum(fp_scores) / len(fp_scores)
                    
                    # Threshold between averages
                    optimal = (avg_tp + avg_fp) / 2.0
                    thresholds[metric] = optimal
        
        return thresholds
    
    def _find_or_create_pattern(
        self,
        vuln_type: str,
        context: str,
        payload: str
    ) -> LearnedPattern:
        """
        Find or create learned pattern.
        
        Args:
            vuln_type: Vulnerability type
            context: Attack context
            payload: Payload pattern
            
        Returns:
            LearnedPattern instance
        """
        key = f"{vuln_type}:{context}"
        
        if key not in self.patterns:
            self.patterns[key] = []
        
        # Find existing pattern
        for pattern in self.patterns[key]:
            if self._payload_matches_pattern(payload, pattern):
                return pattern
        
        # Create new pattern
        pattern = LearnedPattern(
            pattern_id=f"{key}_{len(self.patterns[key])}",
            vuln_type=vuln_type,
            context=context,
            payload_pattern=self._extract_payload_pattern(payload),
            success_count=0,
            failure_count=0,
            confidence=0.0,
            last_used=time.time(),
            metadata={}
        )
        
        self.patterns[key].append(pattern)
        return pattern
    
    def _extract_payload_pattern(self, payload: str) -> str:
        """
        Extract pattern from payload (algorithmic).
        
        Args:
            payload: Full payload
            
        Returns:
            Pattern string
        """
        # Extract structural pattern (algorithmic)
        # Remove specific values, keep structure
        
        # Replace numbers with N
        import re
        pattern = re.sub(r'\d+', 'N', payload)
        
        # Replace strings with S
        pattern = re.sub(r'["\']([^"\']+)["\']', 'S', pattern)
        
        return pattern[:100]  # Limit length
    
    def _payload_matches_pattern(
        self,
        payload: str,
        pattern: LearnedPattern
    ) -> bool:
        """
        Check if payload matches pattern.
        
        Args:
            payload: Payload to check
            pattern: Learned pattern
            
        Returns:
            True if matches
        """
        payload_pattern = self._extract_payload_pattern(payload)
        return payload_pattern == pattern.payload_pattern
    
    def _is_pattern_similar(
        self,
        pattern: LearnedPattern,
        finding: Finding
    ) -> bool:
        """
        Check if pattern is similar to finding.
        
        Args:
            pattern: Learned pattern
            finding: Finding instance
            
        Returns:
            True if similar
        """
        # Simple similarity check
        return pattern.vuln_type == finding.vuln_type and pattern.context == finding.context

