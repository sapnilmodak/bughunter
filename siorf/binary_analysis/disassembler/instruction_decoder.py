"""
Instruction Decoder - Instruction Decoding Utilities

Utility functions for instruction decoding operations.
"""

from typing import Optional, Tuple, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction


@dataclass
class DecodedInstruction:
    """Decoded instruction information."""
    opcode: int
    mnemonic: str
    operands: List[str]
    length: int
    prefixes: List[str]
    modrm: Optional[int] = None
    sib: Optional[int] = None
    displacement: Optional[int] = None
    immediate: Optional[int] = None


class InstructionDecoder:
    """
    Instruction decoding utilities.
    
    Provides helper functions for instruction decoding operations.
    """
    
    def __init__(self):
        """Initialize instruction decoder."""
        self.logger = Logger.get_logger(__name__)
    
    def decode_opcode(self, instruction_bytes: bytes, offset: int = 0) -> Tuple[int, int]:
        """
        Decode opcode from instruction bytes.
        
        Args:
            instruction_bytes: Instruction byte sequence
            offset: Starting offset
            
        Returns:
            (opcode, new_offset) tuple
        """
        if offset >= len(instruction_bytes):
            raise ValueError("Offset beyond instruction bytes")
        
        opcode = instruction_bytes[offset]
        new_offset = offset + 1
        
        # Check for extended opcodes
        if opcode == 0x0F:
            if new_offset >= len(instruction_bytes):
                return (opcode, new_offset)
            
            second_byte = instruction_bytes[new_offset]
            new_offset += 1
            
            # Check for 3-byte opcodes
            if second_byte == 0x38 or second_byte == 0x3A:
                if new_offset >= len(instruction_bytes):
                    return (opcode, new_offset)
                third_byte = instruction_bytes[new_offset]
                new_offset += 1
                # Return combined opcode
                return ((opcode << 16) | (second_byte << 8) | third_byte, new_offset)
            else:
                # 2-byte opcode
                return ((opcode << 8) | second_byte, new_offset)
        
        return (opcode, new_offset)
    
    def extract_immediate(self, instruction_bytes: bytes, offset: int,
                         size: int, signed: bool = True) -> Tuple[int, int]:
        """
        Extract immediate value from instruction.
        
        Args:
            instruction_bytes: Instruction byte sequence
            offset: Offset to immediate
            size: Size in bytes (1, 2, 4, 8)
            signed: Whether value is signed
            
        Returns:
            (value, new_offset) tuple
        """
        import struct
        
        if offset + size > len(instruction_bytes):
            raise ValueError("Not enough bytes for immediate")
        
        if size == 1:
            if signed:
                value = struct.unpack('<b', instruction_bytes[offset:offset+1])[0]
            else:
                value = struct.unpack('<B', instruction_bytes[offset:offset+1])[0]
        elif size == 2:
            if signed:
                value = struct.unpack('<h', instruction_bytes[offset:offset+2])[0]
            else:
                value = struct.unpack('<H', instruction_bytes[offset:offset+2])[0]
        elif size == 4:
            if signed:
                value = struct.unpack('<i', instruction_bytes[offset:offset+4])[0]
            else:
                value = struct.unpack('<I', instruction_bytes[offset:offset+4])[0]
        elif size == 8:
            if signed:
                value = struct.unpack('<q', instruction_bytes[offset:offset+8])[0]
            else:
                value = struct.unpack('<Q', instruction_bytes[offset:offset+8])[0]
        else:
            raise ValueError(f"Invalid immediate size: {size}")
        
        return (value, offset + size)
    
    def calculate_instruction_length(self, instruction_bytes: bytes,
                                    offset: int = 0) -> int:
        """
        Calculate instruction length.
        
        Args:
            instruction_bytes: Instruction byte sequence
            offset: Starting offset
            
        Returns:
            Instruction length in bytes
        """
        # This is a simplified calculation
        # Real implementation would decode prefixes, opcode, ModR/M, SIB, etc.
        if offset >= len(instruction_bytes):
            return 0
        
        # Minimum 1 byte
        length = 1
        
        # Check for prefixes (up to 15 bytes)
        pos = offset
        while pos < len(instruction_bytes) and pos - offset < 15:
            byte = instruction_bytes[pos]
            # Check if it's a prefix
            if byte in [0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65]:
                length += 1
                pos += 1
            elif 0x40 <= byte <= 0x4F:  # REX prefix
                length += 1
                pos += 1
            elif byte == 0xC5 or byte == 0xC4:  # VEX prefix
                if byte == 0xC5:
                    length += 2
                    pos += 2
                else:
                    length += 3
                    pos += 3
            elif byte == 0x62:  # EVEX prefix
                length += 4
                pos += 4
            else:
                break
        
        # Add opcode bytes
        if pos < len(instruction_bytes):
            opcode = instruction_bytes[pos]
            if opcode == 0x0F:
                length += 1
                if pos + 1 < len(instruction_bytes):
                    second = instruction_bytes[pos + 1]
                    if second in [0x38, 0x3A]:
                        length += 1
        
        # Add ModR/M, SIB, displacement, immediate (simplified)
        # Real implementation would decode these properly
        length += 1  # Assume ModR/M present
        
        return min(length, len(instruction_bytes) - offset)

