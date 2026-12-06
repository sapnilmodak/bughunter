"""
ROP Gadget Finder - ROP Gadget Discovery

Finds ROP gadgets (instruction sequences ending with RET).
"""

from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction, ROPGadget


class ROPGadgetFinder:
    """
    Find ROP gadgets in binary code.
    
    Searches for instruction sequences ending with RET.
    """
    
    def __init__(self, max_gadget_length: int = 10):
        """
        Initialize ROP gadget finder.
        
        Args:
            max_gadget_length: Maximum number of instructions in gadget
        """
        self.max_gadget_length = max_gadget_length
        self.logger = Logger.get_logger(__name__)
    
    def find_gadgets(self, instructions: List[Instruction]) -> List[ROPGadget]:
        """
        Find ROP gadgets.
        
        Args:
            instructions: List of disassembled instructions
            
        Returns:
            List of ROPGadget objects
        """
        gadgets = []
        
        # Find all RET instructions
        ret_indices = [i for i, inst in enumerate(instructions)
                      if inst.mnemonic.upper() in ["RET", "RETN", "RETQ"]]
        
        for ret_idx in ret_indices:
            # Build gadgets ending at this RET
            for start_idx in range(max(0, ret_idx - self.max_gadget_length), ret_idx + 1):
                gadget_instructions = instructions[start_idx:ret_idx + 1]
                
                if len(gadget_instructions) > 1:  # At least one instruction + RET
                    gadget = self._analyze_gadget(gadget_instructions)
                    if gadget:
                        gadgets.append(gadget)
        
        return gadgets
    
    def _analyze_gadget(self, instructions: List[Instruction]) -> Optional[ROPGadget]:
        """Analyze gadget and classify it."""
        if not instructions:
            return None
        
        # Classify gadget type
        gadget_type = self._classify_gadget(instructions)
        
        # Calculate quality score
        quality_score = self._calculate_quality_score(instructions, gadget_type)
        
        return ROPGadget(
            address=instructions[0].address,
            instructions=instructions,
            type=gadget_type,
            quality_score=quality_score
        )
    
    def _classify_gadget(self, instructions: List[Instruction]) -> str:
        """Classify gadget by type."""
        if not instructions:
            return "unknown"
        
        # Check first instruction
        first_mnemonic = instructions[0].mnemonic.upper()
        
        if first_mnemonic == "MOV":
            return "mov"
        elif first_mnemonic == "POP":
            return "pop"
        elif first_mnemonic == "ADD":
            return "add"
        elif first_mnemonic == "SUB":
            return "sub"
        elif first_mnemonic == "XOR":
            return "xor"
        elif first_mnemonic == "PUSH":
            return "push"
        elif first_mnemonic == "LEA":
            return "lea"
        else:
            return "other"
    
    def _calculate_quality_score(self, instructions: List[Instruction],
                                 gadget_type: str) -> float:
        """Calculate gadget quality score (0.0 to 1.0)."""
        score = 0.5  # Base score
        
        # Shorter gadgets are generally better
        if len(instructions) <= 3:
            score += 0.2
        elif len(instructions) <= 5:
            score += 0.1
        
        # Certain gadget types are more useful
        if gadget_type in ["pop", "mov", "add"]:
            score += 0.2
        
        # Check for side effects (lower score if many side effects)
        side_effects = sum(1 for inst in instructions[:-1]
                          if inst.mnemonic.upper() in ["CALL", "INT", "SYSCALL"])
        score -= side_effects * 0.1
        
        return min(1.0, max(0.0, score))

