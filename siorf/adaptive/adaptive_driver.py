"""
Adaptive Driver - Adaptive attack strategy driver

Drives adaptive attack flows based on responses, learns from patterns,
and adapts payload selection. Zero hardcoded strategies.
"""

from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse
from siorf.core.models import Finding
from siorf.core.agent_circuit_breaker import get_agent_circuit_breaker


@dataclass
class AdaptationResult:
    """Represents an adaptation decision"""
    strategy: str
    payload_selection: str
    mutation_depth: int
    confidence: float
    reasoning: str


class AdaptiveDriver:
    """
    Adaptive driver for SIORF.
    
    Drives adaptive attack flows based on responses and learned patterns.
    Zero hardcoded strategies - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize adaptive driver.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Learned patterns (algorithmic storage)
        self.successful_patterns: Dict[str, List[Dict[str, Any]]] = {}
        self.failed_patterns: Dict[str, List[Dict[str, Any]]] = {}
        
        # Adaptation state
        self.adaptation_enabled = self.config.get("adaptive", True)
        
        # Agent circuit breaker for failure tracking
        self.agent_circuit_breaker = get_agent_circuit_breaker()
        self.agent_name = "adaptive_driver"
    
    def adapt_strategy(
        self,
        context: Dict[str, Any],
        responses: List[HTTPResponse]
    ) -> AdaptationResult:
        """
        Adapt attack strategy based on context and responses.
        
        Args:
            context: Attack context (vuln_type, endpoint, etc.)
            responses: List of previous responses
            
        Returns:
            AdaptationResult with strategy decision
        """
        # Check if agent is enabled (not disabled due to failures)
        if not self.agent_circuit_breaker.is_agent_enabled(self.agent_name):
            self.logger.warning(f"Agent {self.agent_name} disabled due to failures, using fallback strategy")
            return AdaptationResult(
                strategy="fallback",
                payload_selection="standard",
                mutation_depth=1,
                confidence=0.3,
                reasoning="Agent disabled, using fallback strategy"
            )
        
        if not self.adaptation_enabled:
            return AdaptationResult(
                strategy="default",
                payload_selection="standard",
                mutation_depth=1,
                confidence=0.5,
                reasoning="Adaptation disabled"
            )
        
        try:
            vuln_type = context.get("vuln_type", "unknown")
            
            # Analyze responses
            response_analysis = self._analyze_responses(responses)
            
            # Get learned patterns
            learned_patterns = self.get_learned_patterns(vuln_type, context)
            
            # Select strategy
            strategy = self._select_strategy(response_analysis, learned_patterns)
            
            # Select payload approach
            payload_selection = self._select_payload_approach(context, response_analysis, learned_patterns)
            
            # Determine mutation depth
            mutation_depth = self._determine_mutation_depth(context, response_analysis, learned_patterns)
            
            # Calculate confidence
            confidence = self._calculate_confidence(response_analysis, learned_patterns)
            
            reasoning = f"Strategy: {strategy}, Payload: {payload_selection}, Depth: {mutation_depth}"
            
            return AdaptationResult(
                strategy=strategy,
                payload_selection=payload_selection,
                mutation_depth=mutation_depth,
                confidence=confidence,
                reasoning=reasoning
            )
        except Exception as e:
            self.logger.error(f"Error in adapt_strategy: {e}", exc_info=True)
            # Return fallback strategy on error
            return AdaptationResult(
                strategy="fallback",
                payload_selection="standard",
                mutation_depth=1,
                confidence=0.3,
                reasoning=f"Error in adaptation: {str(e)}"
            )
    
    def learn_pattern(
        self,
        attack: Dict[str, Any],
        response: HTTPResponse,
        finding: Optional[Finding] = None
    ) -> None:
        """
        Learn from successful attack pattern.
        
        Args:
            attack: Attack configuration
            response: Response from attack
            finding: Optional finding if vulnerability found
        """
        vuln_type = attack.get("vuln_type", "unknown")
        
        pattern = {
            "vuln_type": vuln_type,
            "payload": attack.get("payload", ""),
            "context": attack.get("context", ""),
            "response_status": response.status_code,
            "response_size": len(response.body),
            "finding": finding is not None,
            "timestamp": attack.get("timestamp")
        }
        
        if finding:
            # Successful pattern
            if vuln_type not in self.successful_patterns:
                self.successful_patterns[vuln_type] = []
            self.successful_patterns[vuln_type].append(pattern)
            self.logger.debug(f"Learned successful pattern for {vuln_type}")
        else:
            # Failed pattern
            if vuln_type not in self.failed_patterns:
                self.failed_patterns[vuln_type] = []
            self.failed_patterns[vuln_type].append(pattern)
    
    def select_payload(
        self,
        context: Dict[str, Any],
        learned_patterns: List[Dict[str, Any]]
    ) -> str:
        """
        Select payload adaptively based on context and learned patterns.
        
        Args:
            context: Attack context
            learned_patterns: Learned patterns for this context
            
        Returns:
            Payload selection strategy
        """
        if not learned_patterns:
            return "standard"
        
        # Analyze successful patterns
        successful = [p for p in learned_patterns if p.get("finding", False)]
        
        if successful:
            # Use pattern from successful attacks
            # Select most common successful pattern
            context_type = context.get("context", "html_text")
            matching = [p for p in successful if p.get("context") == context_type]
            
            if matching:
                return "pattern_based"
            else:
                return "adaptive"
        else:
            return "standard"
    
    def adjust_depth(
        self,
        context: Dict[str, Any],
        success_rate: float
    ) -> int:
        """
        Adjust mutation depth based on success rate.
        
        Args:
            context: Attack context
            success_rate: Success rate (0.0-1.0)
            
        Returns:
            Adjusted mutation depth
        """
        base_depth = context.get("mutation_depth", 1)
        
        # Adaptive depth adjustment
        if success_rate > 0.5:
            # High success: increase depth
            return min(base_depth + 2, 10)
        elif success_rate < 0.2:
            # Low success: decrease depth
            return max(base_depth - 1, 1)
        else:
            return base_depth
    
    def get_learned_patterns(
        self,
        vuln_type: str,
        context: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Get learned patterns for vulnerability type and context.
        
        Args:
            vuln_type: Vulnerability type
            context: Attack context
            
        Returns:
            List of learned patterns
        """
        patterns = []
        
        # Get successful patterns
        if vuln_type in self.successful_patterns:
            patterns.extend(self.successful_patterns[vuln_type])
        
        # Filter by context if provided
        context_type = context.get("context")
        if context_type:
            patterns = [p for p in patterns if p.get("context") == context_type]
        
        return patterns
    
    def _analyze_responses(self, responses: List[HTTPResponse]) -> Dict[str, Any]:
        """
        Analyze response characteristics.
        
        Args:
            responses: List of responses
            
        Returns:
            Analysis dictionary
        """
        if not responses:
            return {"status": "no_responses", "avg_size": 0, "avg_time": 0}
        
        avg_size = sum(len(r.body) for r in responses) / len(responses)
        avg_time = sum(r.elapsed_time for r in responses) / len(responses) if hasattr(responses[0], "elapsed_time") else 0
        
        status_codes = [r.status_code for r in responses]
        most_common_status = max(set(status_codes), key=status_codes.count) if status_codes else 200
        
        return {
            "status": "analyzed",
            "count": len(responses),
            "avg_size": avg_size,
            "avg_time": avg_time,
            "most_common_status": most_common_status
        }
    
    def _select_strategy(
        self,
        analysis: Dict[str, Any],
        learned_patterns: List[Dict[str, Any]]
    ) -> str:
        """
        Select attack strategy.
        
        Args:
            analysis: Response analysis
            learned_patterns: Learned patterns
            
        Returns:
            Strategy name
        """
        if learned_patterns:
            return "learned_pattern"
        elif analysis.get("most_common_status") == 403:
            return "waf_bypass"
        elif analysis.get("most_common_status") == 429:
            return "rate_limit_handling"
        else:
            return "standard"
    
    def _select_payload_approach(
        self,
        context: Dict[str, Any],
        analysis: Dict[str, Any],
        learned_patterns: List[Dict[str, Any]]
    ) -> str:
        """
        Select payload approach.
        
        Args:
            context: Attack context
            analysis: Response analysis
            learned_patterns: Learned patterns
            
        Returns:
            Payload approach name
        """
        if learned_patterns:
            return "pattern_based"
        elif context.get("waf_detected"):
            return "waf_bypass"
        else:
            return "standard"
    
    def _determine_mutation_depth(
        self,
        context: Dict[str, Any],
        analysis: Dict[str, Any],
        learned_patterns: List[Dict[str, Any]]
    ) -> int:
        """
        Determine mutation depth.
        
        Args:
            context: Attack context
            analysis: Response analysis
            learned_patterns: Learned patterns
            
        Returns:
            Mutation depth
        """
        base_depth = context.get("mutation_depth", 1)
        
        if learned_patterns:
            # Use depth from successful patterns
            successful = [p for p in learned_patterns if p.get("finding", False)]
            if successful:
                return min(base_depth + 1, 5)
        
        return base_depth
    
    def _calculate_confidence(
        self,
        analysis: Dict[str, Any],
        learned_patterns: List[Dict[str, Any]]
    ) -> float:
        """
        Calculate adaptation confidence.
        
        Args:
            analysis: Response analysis
            learned_patterns: Learned patterns
            
        Returns:
            Confidence score (0.0-1.0)
        """
        if learned_patterns:
            # High confidence if we have learned patterns
            return 0.8
        elif analysis.get("count", 0) > 0:
            # Medium confidence if we have response data
            return 0.5
        else:
            # Low confidence if no data
            return 0.3

