"""
EVEX Handler - EVEX Prefix Handler for AVX-512

Handles EVEX prefix decoding for AVX-512 instructions.
"""

from typing import Optional
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class EVEXState:
    """EVEX prefix state."""
    present: bool = False
    r: bool = False
    x: bool = False
    b: bool = False
    r2: bool = False
    mm: int = 0     # Opcode map (0-3)
    w: bool = False
    vvvv: int = 0
    pp: int = 0     # 0=66, 1=F3, 2=F2, 3=None
    z: bool = False # Zeroing/masking
    aaa: int = 0    # Write mask register
    b2: bool = False # Broadcast/RC/SAE context
    v: bool = False # Vector length high bit
    ll: int = 0     # Vector length encoding


class EVEXHandler:
    """
    Handle EVEX prefix for AVX-512 instructions.
    
    EVEX prefix is a 4-byte prefix (0x62) used for:
    - AVX-512 (Advanced Vector Extensions 512-bit) instructions
    - 512-bit vector length support
    - Opcode map selection (0-3)
    - Write mask registers (k0-k7)
    - Zeroing and merging modes
    - Broadcast, rounding control, and SAE (Suppress All Exceptions)
    """
    
    EVEX_PREFIX = 0x62
    
    def __init__(self):
        """Initialize EVEX handler."""
        self.logger = Logger.get_logger(__name__)
    
    def decode_evex(self, bytes_data: bytes) -> Optional[EVEXState]:
        """
        Decode 4-byte EVEX prefix (62).
        
        Format: 62 R X B R' mmmm W vvvv z aaa e p
        
        Args:
            bytes_data: 4-byte EVEX prefix
            
        Returns:
            EVEXState object or None if invalid
        """
        if len(bytes_data) < 4 or bytes_data[0] != self.EVEX_PREFIX:
            return None
        
        byte1 = bytes_data[1]
        byte2 = bytes_data[2]
        byte3 = bytes_data[3]
        
        return EVEXState(
            present=True,
            r=(byte1 & 0x80) == 0,  # Inverted
            x=(byte1 & 0x40) == 0,  # Inverted
            b=(byte1 & 0x20) == 0,  # Inverted
            r2=(byte1 & 0x10) == 0,  # Inverted
            mm=byte1 & 0x03,  # mmmm (2 bits)
            w=(byte2 & 0x80) != 0,
            vvvv=(~byte2 & 0x78) >> 3,  # Inverted, 4 bits
            pp=(byte2 >> 1) & 0x03,
            z=(byte2 & 0x01) != 0,
            aaa=byte3 & 0x07,  # Write mask (3 bits)
            b2=(byte3 & 0x08) != 0,  # Broadcast/RC/SAE
            v=(byte3 & 0x10) != 0,  # Vector length high bit
            ll=(byte3 >> 5) & 0x03  # Vector length encoding (2 bits)
        )
    
    def get_vector_length(self, evex_state: EVEXState) -> int:
        """
        Get vector length from EVEX.LL encoding.
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            Vector length in bits (128, 256, or 512)
        """
        if not evex_state.present:
            return 128  # Default
        
        # EVEX.LL encoding:
        # 00 = 128-bit
        # 01 = 256-bit
        # 10 = 512-bit
        # 11 = reserved
        ll_map = {
            0: 128,
            1: 256,
            2: 512,
            3: 128  # Reserved, default to 128
        }
        return ll_map.get(evex_state.ll, 128)
    
    def get_write_mask(self, evex_state: EVEXState) -> Optional[int]:
        """
        Get write mask register from EVEX.aaa.
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            Write mask register (0-7) or None if no mask
        """
        if not evex_state.present:
            return None
        
        # aaa = 0 means no mask
        if evex_state.aaa == 0:
            return None
        
        return evex_state.aaa
    
    def is_zeroing_mode(self, evex_state: EVEXState) -> bool:
        """
        Check if zeroing mode is enabled (EVEX.Z).
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            True if zeroing mode, False if merging mode
        """
        if not evex_state.present:
            return False
        return evex_state.z
    
    def get_prefix_byte(self, evex_state: EVEXState) -> Optional[int]:
        """
        Get legacy prefix byte equivalent from EVEX.pp.
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            Prefix byte (0x66, 0xF3, 0xF2, or None)
        """
        if not evex_state.present:
            return None
        
        pp_map = {
            0: 0x66,  # 66 prefix
            1: 0xF3,  # F3 prefix
            2: 0xF2,  # F2 prefix
            3: None   # No prefix
        }
        return pp_map.get(evex_state.pp)
    
    def get_source_register(self, evex_state: EVEXState) -> int:
        """
        Get source register from EVEX.vvvv field.
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            Source register encoding (0-31, extended by EVEX.v)
        """
        if not evex_state.present:
            return 0
        
        # EVEX.v extends vvvv to 5 bits (0-31)
        base_reg = evex_state.vvvv
        if evex_state.v:
            base_reg += 16
        return base_reg
    
    def get_opcode_map(self, evex_state: EVEXState) -> int:
        """
        Get opcode map selector from EVEX.mm.
        
        Args:
            evex_state: EVEX prefix state
            
        Returns:
            Opcode map number (0-3)
        """
        if not evex_state.present:
            return 0
        return evex_state.mm

