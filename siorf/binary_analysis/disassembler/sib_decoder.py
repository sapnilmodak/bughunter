"""
SIB Decoder - Complete SIB (Scale-Index-Base) Byte Decoder

Handles all SIB addressing modes.
"""

from typing import Optional, Any
from dataclasses import dataclass


@dataclass
class SIBDecode:
    """Decoded SIB information."""
    scale: int           # 2 bits: 1, 2, 4, or 8
    index: int           # 3 bits: index register
    base: int            # 3 bits: base register
    index_register: Optional[str] = None
    base_register: Optional[str] = None
    has_base: bool = True


class SIBDecoder:
    """Decode SIB byte."""
    
    SCALE_VALUES = {0: 1, 1: 2, 2: 4, 3: 8}
    
    # Index register names
    INDEX32_NAMES = {
        0: "EAX", 1: "ECX", 2: "EDX", 3: "EBX",
        4: None, 5: "EBP", 6: "ESI", 7: "EDI"
    }
    
    INDEX64_NAMES = {
        0: "RAX", 1: "RCX", 2: "RDX", 3: "RBX",
        4: None, 5: "RBP", 6: "RSI", 7: "RDI",
        8: "R8", 9: "R9", 10: "R10", 11: "R11",
        12: "R12", 13: "R13", 14: "R14", 15: "R15"
    }
    
    # Base register names
    BASE32_NAMES = {
        0: "EAX", 1: "ECX", 2: "EDX", 3: "EBX",
        4: "ESP", 5: "EBP", 6: "ESI", 7: "EDI"
    }
    
    BASE64_NAMES = {
        0: "RAX", 1: "RCX", 2: "RDX", 3: "RBX",
        4: "RSP", 5: "RBP", 6: "RSI", 7: "RDI",
        8: "R8", 9: "R9", 10: "R10", 11: "R11",
        12: "R12", 13: "R13", 14: "R14", 15: "R15"
    }
    
    def decode(self, sib_byte: int, rex: Optional[Any] = None,
               is_64bit: bool = False) -> SIBDecode:
        """
        Decode SIB byte.
        
        Args:
            sib_byte: SIB byte value
            rex: REX prefix state
            is_64bit: 64-bit mode
            
        Returns:
            SIBDecode object
        """
        scale = (sib_byte >> 6) & 0x03
        index = (sib_byte >> 3) & 0x07
        base = sib_byte & 0x07
        
        # Apply REX extensions
        if rex:
            if rex.rex_x:
                index += 8
            if rex.rex_b:
                base += 8
        
        decode_result = SIBDecode(
            scale=self.SCALE_VALUES[scale],
            index=index,
            base=base,
            has_base=True
        )
        
        # Get register names
        if is_64bit:
            decode_result.index_register = self.INDEX64_NAMES.get(index)
            decode_result.base_register = self.BASE64_NAMES.get(base)
        else:
            decode_result.index_register = self.INDEX32_NAMES.get(index)
            decode_result.base_register = self.BASE32_NAMES.get(base)
        
        # Special case: index = 4 (no index) in 32-bit mode
        if not is_64bit and index == 4:
            decode_result.index_register = None
        
        # Special case: base = 5 means no base (when mod=00)
        # This is handled by ModR/M decoder
        
        return decode_result

