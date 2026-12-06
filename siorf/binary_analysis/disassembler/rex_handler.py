"""
REX Handler - REX Prefix Handler for x64

Handles REX prefix decoding and register extension for x64 mode.
"""

from typing import Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class REXState:
    """REX prefix state."""
    present: bool = False
    w: bool = False  # 64-bit operand size
    r: bool = False  # Extends ModR/M reg field
    x: bool = False  # Extends SIB index field
    b: bool = False  # Extends ModR/M r/m or SIB base


class REXHandler:
    """
    Handle REX prefix for x64 instructions.
    
    REX prefix is a 1-byte prefix (0x40-0x4F) used in x64 mode to:
    - Extend register encodings (8 additional registers R8-R15)
    - Specify 64-bit operand size (REX.W)
    - Extend ModR/M, SIB, and opcode register fields
    """
    
    REX_START = 0x40
    REX_END = 0x4F
    
    def __init__(self):
        """Initialize REX handler."""
        self.logger = Logger.get_logger(__name__)
    
    def decode_rex(self, rex_byte: int) -> REXState:
        """
        Decode REX prefix byte.
        
        Args:
            rex_byte: REX prefix byte (0x40-0x4F)
            
        Returns:
            REXState object
        """
        if not (self.REX_START <= rex_byte <= self.REX_END):
            return REXState(present=False)
        
        return REXState(
            present=True,
            w=(rex_byte & 0x08) != 0,  # Bit 3
            r=(rex_byte & 0x04) != 0,  # Bit 2
            x=(rex_byte & 0x02) != 0,  # Bit 1
            b=(rex_byte & 0x01) != 0   # Bit 0
        )
    
    def extend_register(self, reg: int, rex_state: REXState, field: str = "reg") -> int:
        """
        Extend register encoding with REX bits.
        
        Args:
            reg: Base register encoding (0-7)
            rex_state: REX prefix state
            field: Which field to extend ("reg", "rm", "index", "base")
            
        Returns:
            Extended register encoding (0-15)
        """
        if not rex_state.present:
            return reg
        
        if field == "reg" and rex_state.r:
            return reg + 8
        elif field == "rm" and rex_state.b:
            return reg + 8
        elif field == "index" and rex_state.x:
            return reg + 8
        elif field == "base" and rex_state.b:
            return reg + 8
        
        return reg
    
    def get_operand_size(self, default_size: int, rex_state: REXState) -> int:
        """
        Get operand size based on REX.W.
        
        Args:
            default_size: Default operand size (16, 32, or 64)
            rex_state: REX prefix state
            
        Returns:
            Operand size in bits
        """
        if rex_state.present and rex_state.w:
            return 64
        return default_size
    
    def is_64bit_mode(self, rex_state: REXState) -> bool:
        """
        Check if instruction is in 64-bit mode.
        
        Args:
            rex_state: REX prefix state
            
        Returns:
            True if 64-bit mode
        """
        return rex_state.present and rex_state.w

