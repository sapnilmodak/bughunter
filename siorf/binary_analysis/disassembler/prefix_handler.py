"""
Prefix Handler - Complete x86/x64 Prefix Support

Handles all prefix types: Legacy, REX, VEX, EVEX
"""

from typing import Tuple, Optional
from dataclasses import dataclass


@dataclass
class PrefixState:
    """Prefix state during instruction decoding."""
    # Legacy prefixes
    segment_override: Optional[str] = None  # "CS", "DS", "ES", "FS", "GS", "SS"
    operand_size_override: bool = False    # 66h prefix
    address_size_override: bool = False     # 67h prefix
    lock_prefix: bool = False              # F0h prefix
    rep_prefix: Optional[str] = None        # F3h (REP/REPE), F2h (REPNE)
    
    # REX prefix (x64, 40h-4Fh)
    rex_present: bool = False
    rex_w: bool = False  # 64-bit operand size
    rex_r: bool = False  # Extends ModR/M reg field
    rex_x: bool = False  # Extends SIB index field
    rex_b: bool = False  # Extends ModR/M r/m or SIB base
    
    # VEX prefix (AVX/AVX2)
    vex_present: bool = False
    vex_type: Optional[str] = None  # "C4" (3-byte) or "C5" (2-byte)
    vex_r: bool = False
    vex_x: bool = False
    vex_b: bool = False
    vex_w: bool = False
    vex_l: bool = False  # Vector length (128 or 256)
    vex_pp: int = 0      # 0=66, 1=F3, 2=F2, 3=None
    vex_vvvv: int = 0    # Source register specifier
    vex_map_select: int = 0  # Opcode map selector
    
    # EVEX prefix (AVX-512, 4-byte)
    evex_present: bool = False
    evex_r: bool = False
    evex_x: bool = False
    evex_b: bool = False
    evex_r2: bool = False
    evex_mm: int = 0     # Opcode map (0-3)
    evex_w: bool = False
    evex_vvvv: int = 0
    evex_pp: int = 0     # 0=66, 1=F3, 2=F2, 3=None
    evex_z: bool = False # Zeroing/masking
    evex_aaa: int = 0    # Write mask register
    evex_b2: bool = False # Broadcast/RC/SAE context
    evex_v: bool = False # Vector length (EVEX.L'L)
    evex_ll: int = 0     # Vector length encoding


class PrefixHandler:
    """Handle all x86/x64 prefix types."""
    
    # Legacy prefix opcodes
    PREFIX_SEGMENT_CS = 0x2E
    PREFIX_SEGMENT_DS = 0x3E
    PREFIX_SEGMENT_ES = 0x26
    PREFIX_SEGMENT_FS = 0x64
    PREFIX_SEGMENT_GS = 0x65
    PREFIX_SEGMENT_SS = 0x36
    PREFIX_OPERAND_SIZE = 0x66
    PREFIX_ADDRESS_SIZE = 0x67
    PREFIX_LOCK = 0xF0
    PREFIX_REP = 0xF3
    PREFIX_REPNE = 0xF2
    
    # REX prefix range
    REX_START = 0x40
    REX_END = 0x4F
    
    # VEX prefixes
    VEX_2BYTE = 0xC5
    VEX_3BYTE = 0xC4
    
    # EVEX prefix
    EVEX_PREFIX = 0x62
    
    def decode_prefixes(self, instruction_bytes: bytes, offset: int = 0) -> Tuple[PrefixState, int]:
        """
        Decode all prefixes from instruction bytes.
        
        Args:
            instruction_bytes: Instruction byte sequence
            offset: Starting offset
            
        Returns:
            (PrefixState, new_offset) - Prefix state and offset after prefixes
        """
        state = PrefixState()
        pos = offset
        max_prefixes = 15  # Maximum prefix bytes
        
        # Decode prefixes
        while pos < len(instruction_bytes) and pos - offset < max_prefixes:
            byte = instruction_bytes[pos]
            
            # Check for EVEX prefix (must be first)
            if byte == self.EVEX_PREFIX and pos == offset:
                state.evex_present = True
                # Decode EVEX (4 bytes total)
                if pos + 3 >= len(instruction_bytes):
                    break
                evex_bytes = instruction_bytes[pos:pos+4]
                state = self._decode_evex(evex_bytes, state)
                pos += 4
                break  # EVEX is last prefix
            
            # Check for VEX prefix (must be before REX)
            elif byte in [self.VEX_2BYTE, self.VEX_3BYTE] and not state.rex_present:
                state.vex_present = True
                if byte == self.VEX_2BYTE:
                    # 2-byte VEX
                    if pos + 1 >= len(instruction_bytes):
                        break
                    state.vex_type = "C5"
                    state = self._decode_vex_2byte(instruction_bytes[pos:pos+2], state)
                    pos += 2
                else:
                    # 3-byte VEX
                    if pos + 2 >= len(instruction_bytes):
                        break
                    state.vex_type = "C4"
                    state = self._decode_vex_3byte(instruction_bytes[pos:pos+3], state)
                    pos += 3
                break  # VEX is last prefix (except EVEX)
            
            # Check for REX prefix (x64, 40h-4Fh)
            elif self.REX_START <= byte <= self.REX_END and not state.vex_present:
                state.rex_present = True
                state.rex_w = (byte & 0x08) != 0
                state.rex_r = (byte & 0x04) != 0
                state.rex_x = (byte & 0x02) != 0
                state.rex_b = (byte & 0x01) != 0
                pos += 1
                continue
            
            # Legacy prefixes
            elif byte == self.PREFIX_OPERAND_SIZE:
                state.operand_size_override = True
                pos += 1
            elif byte == self.PREFIX_ADDRESS_SIZE:
                state.address_size_override = True
                pos += 1
            elif byte == self.PREFIX_LOCK:
                state.lock_prefix = True
                pos += 1
            elif byte == self.PREFIX_REP:
                state.rep_prefix = "REP"
                pos += 1
            elif byte == self.PREFIX_REPNE:
                state.rep_prefix = "REPNE"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_CS:
                state.segment_override = "CS"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_DS:
                state.segment_override = "DS"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_ES:
                state.segment_override = "ES"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_FS:
                state.segment_override = "FS"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_GS:
                state.segment_override = "GS"
                pos += 1
            elif byte == self.PREFIX_SEGMENT_SS:
                state.segment_override = "SS"
                pos += 1
            else:
                # Not a prefix, stop
                break
        
        return state, pos
    
    def _decode_vex_2byte(self, bytes_data: bytes, state: PrefixState) -> PrefixState:
        """Decode 2-byte VEX prefix (C5)."""
        if len(bytes_data) < 2:
            return state
        
        # Format: C5 R vvvv L pp
        byte1 = bytes_data[1]
        state.vex_r = (byte1 & 0x80) == 0  # Inverted
        state.vex_vvvv = (~byte1 & 0x78) >> 3  # Inverted, 4 bits
        state.vex_l = (byte1 & 0x04) != 0
        state.vex_pp = byte1 & 0x03
        return state
    
    def _decode_vex_3byte(self, bytes_data: bytes, state: PrefixState) -> PrefixState:
        """Decode 3-byte VEX prefix (C4)."""
        if len(bytes_data) < 3:
            return state
        
        # Format: C4 R X B mmmmm W vvvv L pp
        byte1 = bytes_data[1]
        byte2 = bytes_data[2]
        state.vex_r = (byte1 & 0x80) == 0  # Inverted
        state.vex_x = (byte1 & 0x40) == 0  # Inverted
        state.vex_b = (byte1 & 0x20) == 0  # Inverted
        state.vex_map_select = byte1 & 0x1F  # mmmmm
        state.vex_w = (byte2 & 0x80) != 0
        state.vex_vvvv = (~byte2 & 0x78) >> 3  # Inverted, 4 bits
        state.vex_l = (byte2 & 0x04) != 0
        state.vex_pp = byte2 & 0x03
        return state
    
    def _decode_evex(self, bytes_data: bytes, state: PrefixState) -> PrefixState:
        """Decode 4-byte EVEX prefix (62)."""
        if len(bytes_data) < 4:
            return state
        
        # Format: 62 R X B R' mmmm W vvvv z aaa e p
        byte1 = bytes_data[1]
        byte2 = bytes_data[2]
        byte3 = bytes_data[3]
        state.evex_r = (byte1 & 0x80) == 0  # Inverted
        state.evex_x = (byte1 & 0x40) == 0  # Inverted
        state.evex_b = (byte1 & 0x20) == 0  # Inverted
        state.evex_r2 = (byte1 & 0x10) == 0  # Inverted
        state.evex_mm = byte1 & 0x03  # mmmm (2 bits)
        state.evex_w = (byte2 & 0x80) != 0
        state.evex_vvvv = (~byte2 & 0x78) >> 3  # Inverted, 4 bits
        state.evex_pp = (byte2 >> 1) & 0x03
        state.evex_z = (byte2 & 0x01) != 0
        state.evex_aaa = byte3 & 0x07  # Write mask
        state.evex_b2 = (byte3 & 0x08) != 0  # Broadcast/RC/SAE
        state.evex_v = (byte3 & 0x10) != 0  # Vector length high bit
        state.evex_ll = (byte3 >> 5) & 0x03  # Vector length encoding
        return state

