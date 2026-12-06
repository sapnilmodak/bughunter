"""
Matcher Evaluator - Boolean logic evaluator

Evaluates boolean logic (AND/OR/NOT) for matcher results.
Supports complex expressions. Zero hardcoded logic.
"""

import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.yaml_interpreter.matchers_engine import MatchResult


@dataclass
class EvaluationResult:
    """Represents a boolean evaluation result"""
    matched: bool
    confidence: float
    expression: str
    details: str


class MatcherEvaluator:
    """
    Boolean matcher evaluator for SIORF.
    
    Evaluates complex boolean expressions on matcher results.
    Zero hardcoded logic - all from YAML/config.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize matcher evaluator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def evaluate(
        self,
        matcher_results: List[MatchResult],
        logic_expression: str = "AND"
    ) -> EvaluationResult:
        """
        Evaluate boolean expression on matcher results.
        
        Args:
            matcher_results: List of MatchResult instances
            logic_expression: Logic expression (e.g., "A AND B", "(A OR B) AND C")
            
        Returns:
            EvaluationResult instance
        """
        if not matcher_results:
            return EvaluationResult(
                matched=False,
                confidence=0.0,
                expression=logic_expression,
                details="No matcher results"
            )
        
        # Parse expression
        parsed = self.parse_logic_expression(logic_expression, matcher_results)
        
        # Evaluate
        if parsed["type"] == "simple":
            # Simple operator (AND, OR, NOT)
            result = self._evaluate_simple(matcher_results, parsed["operator"])
        else:
            # Complex expression
            result = self._evaluate_complex(matcher_results, parsed)
        
        return EvaluationResult(
            matched=result["matched"],
            confidence=result["confidence"],
            expression=logic_expression,
            details=result.get("details", "")
        )
    
    def parse_logic_expression(
        self,
        expression: str,
        matcher_results: List[MatchResult]
    ) -> Dict[str, Any]:
        """
        Parse logic expression string.
        
        Args:
            expression: Logic expression string
            matcher_results: List of matcher results (for variable mapping)
            
        Returns:
            Parsed expression structure
        """
        expression = expression.strip().upper()
        
        # Check for complex expression (parentheses)
        if "(" in expression or ")" in expression:
            return self._parse_complex_expression(expression, matcher_results)
        
        # Simple expression
        if " AND " in expression:
            return {"type": "simple", "operator": "AND"}
        elif " OR " in expression:
            return {"type": "simple", "operator": "OR"}
        elif expression.startswith("NOT "):
            return {"type": "simple", "operator": "NOT"}
        else:
            # Default to AND
            return {"type": "simple", "operator": "AND"}
    
    def _parse_complex_expression(
        self,
        expression: str,
        matcher_results: List[MatchResult]
    ) -> Dict[str, Any]:
        """
        Parse complex expression with parentheses.
        
        Args:
            expression: Complex expression string
            matcher_results: List of matcher results
            
        Returns:
            Parsed expression structure
        """
        # Simple recursive descent parser for boolean expressions
        # Supports: (A AND B) OR (C AND D), A AND (B OR C), etc.
        
        # Remove spaces for easier parsing
        expr = expression.replace(" ", "")
        
        # Find top-level operator (outside parentheses)
        depth = 0
        top_level_ops = []
        
        for i, char in enumerate(expr):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif depth == 0:
                # Check for operators at top level
                if expr[i:i+3] == "AND":
                    top_level_ops.append(("AND", i))
                elif expr[i:i+2] == "OR":
                    top_level_ops.append(("OR", i))
        
        if top_level_ops:
            # Split by top-level operator
            op, pos = top_level_ops[0]  # Use first operator
            left = expr[:pos]
            right = expr[pos+len(op):]
            
            return {
                "type": "complex",
                "operator": op,
                "left": self._parse_complex_expression(left, matcher_results) if "(" in left or "AND" in left or "OR" in left else left,
                "right": self._parse_complex_expression(right, matcher_results) if "(" in right or "AND" in right or "OR" in right else right
            }
        else:
            # No top-level operator, might be parenthesized expression
            if expr.startswith("(") and expr.endswith(")"):
                return self._parse_complex_expression(expr[1:-1], matcher_results)
            else:
                # Single term
                return {"type": "term", "value": expr}
    
    def _evaluate_simple(
        self,
        matcher_results: List[MatchResult],
        operator: str
    ) -> Dict[str, Any]:
        """
        Evaluate simple boolean operator.
        
        Args:
            matcher_results: List of MatchResult instances
            operator: Operator (AND, OR, NOT)
            
        Returns:
            Evaluation result dictionary
        """
        if operator == "AND":
            return self.evaluate_and(matcher_results)
        elif operator == "OR":
            return self.evaluate_or(matcher_results)
        elif operator == "NOT":
            return self.evaluate_not(matcher_results)
        else:
            # Default to AND
            return self.evaluate_and(matcher_results)
    
    def _evaluate_complex(
        self,
        matcher_results: List[MatchResult],
        parsed: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Evaluate complex expression recursively.
        
        Args:
            matcher_results: List of MatchResult instances
            parsed: Parsed expression structure
            
        Returns:
            Evaluation result dictionary
        """
        # Map matcher results to variables (A, B, C, etc.)
        var_map = {}
        for i, result in enumerate(matcher_results):
            var_name = chr(65 + i)  # A, B, C, ...
            var_map[var_name] = result
        
        # Evaluate recursively
        return self._evaluate_parsed(parsed, var_map)
    
    def _evaluate_parsed(
        self,
        parsed: Dict[str, Any],
        var_map: Dict[str, MatchResult]
    ) -> Dict[str, Any]:
        """
        Evaluate parsed expression recursively.
        
        Args:
            parsed: Parsed expression structure
            var_map: Variable to MatchResult mapping
            
        Returns:
            Evaluation result dictionary
        """
        if parsed["type"] == "term":
            # Single variable
            var_name = parsed["value"]
            result = var_map.get(var_name)
            if result:
                return {
                    "matched": result.matched,
                    "confidence": result.confidence,
                    "details": f"Term {var_name}: {result.matched}"
                }
            else:
                return {"matched": False, "confidence": 0.0, "details": f"Unknown term {var_name}"}
        
        elif parsed["type"] == "complex":
            # Complex expression
            left_result = self._evaluate_parsed(parsed["left"], var_map)
            right_result = self._evaluate_parsed(parsed["right"], var_map)
            
            operator = parsed["operator"]
            
            if operator == "AND":
                matched = left_result["matched"] and right_result["matched"]
                confidence = (left_result["confidence"] + right_result["confidence"]) / 2.0
            elif operator == "OR":
                matched = left_result["matched"] or right_result["matched"]
                confidence = max(left_result["confidence"], right_result["confidence"])
            else:
                matched = False
                confidence = 0.0
            
            return {
                "matched": matched,
                "confidence": confidence,
                "details": f"({left_result['details']}) {operator} ({right_result['details']})"
            }
        
        else:
            return {"matched": False, "confidence": 0.0, "details": "Unknown expression type"}
    
    def evaluate_and(self, matcher_results: List[MatchResult]) -> Dict[str, Any]:
        """
        Evaluate AND logic.
        
        Args:
            matcher_results: List of MatchResult instances
            
        Returns:
            Evaluation result dictionary
        """
        if not matcher_results:
            return {"matched": False, "confidence": 0.0, "details": "No results"}
        
        matched = all(r.matched for r in matcher_results)
        confidence = sum(r.confidence for r in matcher_results) / len(matcher_results) if matcher_results else 0.0
        
        return {
            "matched": matched,
            "confidence": confidence,
            "details": f"AND: {sum(1 for r in matcher_results if r.matched)}/{len(matcher_results)} matched"
        }
    
    def evaluate_or(self, matcher_results: List[MatchResult]) -> Dict[str, Any]:
        """
        Evaluate OR logic.
        
        Args:
            matcher_results: List of MatchResult instances
            
        Returns:
            Evaluation result dictionary
        """
        if not matcher_results:
            return {"matched": False, "confidence": 0.0, "details": "No results"}
        
        matched = any(r.matched for r in matcher_results)
        confidence = max(r.confidence for r in matcher_results) if matcher_results else 0.0
        
        return {
            "matched": matched,
            "confidence": confidence,
            "details": f"OR: {sum(1 for r in matcher_results if r.matched)}/{len(matcher_results)} matched"
        }
    
    def evaluate_not(self, matcher_results: List[MatchResult]) -> Dict[str, Any]:
        """
        Evaluate NOT logic.
        
        Args:
            matcher_results: List of MatchResult instances
            
        Returns:
            Evaluation result dictionary
        """
        if not matcher_results:
            return {"matched": True, "confidence": 1.0, "details": "NOT: No results (true)"}
        
        # NOT: all must be false
        matched = not any(r.matched for r in matcher_results)
        confidence = 1.0 - (sum(r.confidence for r in matcher_results) / len(matcher_results)) if matcher_results else 1.0
        
        return {
            "matched": matched,
            "confidence": confidence,
            "details": f"NOT: {sum(1 for r in matcher_results if not r.matched)}/{len(matcher_results)} false"
        }

