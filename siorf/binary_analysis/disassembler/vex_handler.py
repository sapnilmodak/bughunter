"""
VEX Handler - VEX Prefix Handler for AVX/AVX2

Handles VEX prefix decoding for AVX and AVX2 instructions.
"""

from typing import Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class VEXState:
    """VEX prefix state."""
    present: bool = False
    type: Optional[str] = None  # "C4" (3-byte) or "C5" (2-byte)
    r: bool = False
    x: bool = False
    b: bool = False
    w: bool = False
    l: bool = False  # Vector length (128 or 256)
    pp: int = 0      # 0=66, 1=F3, 2=F2, 3=None
    vvvv: int = 0    # Source register specifier
    map_select: int = 0  # Opcode map selector


class VEXHandler:
    """
    Handle VEX prefix for AVX/AVX2 instructions.
    
    VEX prefix is a 2-byte (C5) or 3-byte (C4) prefix used for:
    - AVX (Advanced Vector Extensions) instructions
    - AVX2 instructions
    - Vector length specification (128-bit or 256-bit)
    - Opcode map selection
    """
    
    VEX_2BYTE = 0xC5
    VEX_3BYTE = 0xC4
    
    def __init__(self):
        """Initialize VEX handler."""
        self.logger = Logger.get_logger(__name__)
    
    def decode_vex_2byte(self, bytes_data: bytes) -> Optional[VEXState]:
        """
        Decode 2-byte VEX prefix (C5).
        
        Format: C5 R vvvv L pp
        
        Args:
            bytes_data: 2-byte VEX prefix
            
        Returns:
            VEXState object or None if invalid
        """
        if len(bytes_data) < 2 or bytes_data[0] != self.VEX_2BYTE:
            return None
        
        byte1 = bytes_data[1]
        
        return VEXState(
            present=True,
            type="C5",
            r=(byte1 & 0x80) == 0,  # Inverted
            vvvv=(~byte1 & 0x78) >> 3,  # Inverted, 4 bits
            l=(byte1 & 0x04) != 0,
            pp=byte1 & 0x03,
            map_select=1  # Default map for 2-byte VEX
        )
    
    def decode_vex_3byte(self, bytes_data: bytes) -> Optional[VEXState]:
        """
        Decode 3-byte VEX prefix (C4).
        
        Format: C4 R X B mmmmm W vvvv L pp
        
        Args:
            bytes_data: 3-byte VEX prefix
            
        Returns:
            VEXState object or None if invalid
        """
        if len(bytes_data) < 3 or bytes_data[0] != self.VEX_3BYTE:
            return None
        
        byte1 = bytes_data[1]
        byte2 = bytes_data[2]
        
        return VEXState(
            present=True,
            type="C4",
            r=(byte1 & 0x80) == 0,  # Inverted
            x=(byte1 & 0x40) == 0,  # Inverted
            b=(byte1 & 0x20) == 0,  # Inverted
            map_select=byte1 & 0x1F,  # mmmmm (5 bits)
            w=(byte2 & 0x80) != 0,
            vvvv=(~byte2 & 0x78) >> 3,  # Inverted, 4 bits
            l=(byte2 & 0x04) != 0,
            pp=byte2 & 0x03
        )
    
    def get_vector_length(self, vex_state: VEXState) -> int:
        """
        Get vector length from VEX.L bit.
        
        Args:
            vex_state: VEX prefix state
            
        Returns:
            Vector length in bits (128 or 256)
        """
        if not vex_state.present:
            return 128  # Default
        
        return 256 if vex_state.l else 128
    
    def get_prefix_byte(self, vex_state: VEXState) -> Optional[int]:
        """
        Get legacy prefix byte equivalent from VEX.pp.
        
        Args:
            vex_state: VEX prefix state
            
        Returns:
            Prefix byte (0x66, 0xF3, 0xF2, or None)
        """
        if not vex_state.present:
            return None
        
        pp_map = {
            0: 0x66,  # 66 prefix
            1: 0xF3,  # F3 prefix
            2: 0xF2,  # F2 prefix
            3: None   # No prefix
        }
        return pp_map.get(vex_state.pp)
    
    def get_source_register(self, vex_state: VEXState) -> int:
        """
        Get source register from VEX.vvvv field.
        
        Args:
            vex_state: VEX prefix state
            
        Returns:
            Source register encoding (0-15)
        """
        if not vex_state.present:
            return 0
        return vex_state.vvvv

