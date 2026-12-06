"""
Instruction Formatter - Format disassembled instructions

Formats instructions into readable strings with prefix display.
"""

from typing import List, Optional
from siorf.binary_analysis.models import Instruction


class InstructionFormatter:
    """Format instructions for display."""
    
    def format(self, instruction: Instruction, show_prefixes: bool = True,
               syntax: str = "intel") -> str:
        """
        Format instruction as string.
        
        Args:
            instruction: Instruction object
            show_prefixes: Whether to show instruction prefixes
            syntax: Assembly syntax ("intel" or "att")
            
        Returns:
            Formatted instruction string
        """
        # Build instruction string
        parts = []
        
        # Address
        parts.append(f"{hex(instruction.address)}:")
        
        # Bytes
        byte_str = " ".join(f"{b:02X}" for b in instruction.bytes)
        parts.append(f"{byte_str:24s}")
        
        # Prefixes (if enabled)
        if show_prefixes and instruction.prefixes:
            prefix_str = " ".join(instruction.prefixes)
            parts.append(f"[{prefix_str}]")
        
        # Mnemonic
        mnemonic = instruction.mnemonic
        if syntax == "att" and mnemonic:
            # AT&T syntax uses lowercase and adds size suffix
            mnemonic = mnemonic.lower()
        parts.append(mnemonic)
        
        # Operands
        if instruction.operands:
            if syntax == "intel":
                # Intel: dest, src
                parts.append(", ".join(instruction.operands))
            else:
                # AT&T: src, dest (reversed)
                parts.append(", ".join(reversed(instruction.operands)))
        
        return " ".join(parts)
    
    def format_list(self, instructions: List[Instruction]) -> List[str]:
        """
        Format list of instructions.
        
        Args:
            instructions: List of Instruction objects
            
        Returns:
            List of formatted instruction strings
        """
        return [self.format(inst) for inst in instructions]

