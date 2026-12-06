"""
Pattern Matcher - Pattern-Based Code Matching

Matches code patterns for vulnerability detection and analysis.
"""

from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction


@dataclass
class PatternMatch:
    """Pattern match result."""
    pattern_name: str
    address: int
    instructions: List[Instruction]
    confidence: float
    metadata: Dict[str, Any]


class PatternMatcher:
    """
    Match code patterns.
    
    Identifies common code patterns for vulnerability detection.
    """
    
    def __init__(self):
        """Initialize pattern matcher."""
        self.logger = Logger.get_logger(__name__)
        self.patterns = self._load_patterns()
    
    def match_patterns(self, instructions: List[Instruction]) -> List[PatternMatch]:
        """
        Match patterns in instruction list.
        
        Args:
            instructions: List of disassembled instructions
            
        Returns:
            List of PatternMatch objects
        """
        matches = []
        
        for pattern_name, pattern_def in self.patterns.items():
            pattern_matches = self._match_pattern(instructions, pattern_name, pattern_def)
            matches.extend(pattern_matches)
        
        return matches
    
    def _match_pattern(self, instructions: List[Instruction],
                      pattern_name: str, pattern_def: Dict[str, Any]) -> List[PatternMatch]:
        """Match a specific pattern."""
        matches = []
        pattern_sequence = pattern_def.get('sequence', [])
        
        if not pattern_sequence:
            return matches
        
        for i in range(len(instructions) - len(pattern_sequence) + 1):
            if self._matches_sequence(instructions[i:i+len(pattern_sequence)], pattern_sequence):
                matches.append(PatternMatch(
                    pattern_name=pattern_name,
                    address=instructions[i].address,
                    instructions=instructions[i:i+len(pattern_sequence)],
                    confidence=pattern_def.get('confidence', 0.8),
                    metadata=pattern_def.get('metadata', {})
                ))
        
        return matches
    
    def _matches_sequence(self, instructions: List[Instruction],
                         pattern: List[Dict[str, Any]]) -> bool:
        """Check if instructions match pattern sequence."""
        if len(instructions) != len(pattern):
            return False
        
        for inst, pattern_item in zip(instructions, pattern):
            mnemonic = pattern_item.get('mnemonic')
            if mnemonic and inst.mnemonic.upper() != mnemonic.upper():
                return False
            
            # Additional checks can be added here
        
        return True
    
    def _load_patterns(self) -> Dict[str, Dict[str, Any]]:
        """Load pattern definitions."""
        return {
            "stack_buffer_overflow": {
                "sequence": [
                    {"mnemonic": "MOV"},
                    {"mnemonic": "CALL"}
                ],
                "confidence": 0.7,
                "metadata": {"type": "buffer_overflow", "location": "stack"}
            },
            "heap_buffer_overflow": {
                "sequence": [
                    {"mnemonic": "MALLOC"},
                    {"mnemonic": "MOV"},
                    {"mnemonic": "CALL"}
                ],
                "confidence": 0.7,
                "metadata": {"type": "buffer_overflow", "location": "heap"}
            },
            "format_string": {
                "sequence": [
                    {"mnemonic": "PUSH"},
                    {"mnemonic": "CALL"}
                ],
                "confidence": 0.6,
                "metadata": {"type": "format_string"}
            }
        }

