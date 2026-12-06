"""
ModR/M Decoder - Complete ModR/M Byte Decoder

Handles all addressing modes and register encodings.
"""

from typing import Optional, Any
from dataclasses import dataclass


@dataclass
class ModRMDecode:
    """Decoded ModR/M information."""
    mod: int          # 2 bits: 00, 01, 10, 11
    reg: int          # 3 bits: register field
    rm: int           # 3 bits: r/m field
    addressing_mode: str  # "REGISTER", "INDIRECT", "INDIRECT_DISP8", "INDIRECT_DISP32", "SIB", "RIP_RELATIVE"
    base_register: Optional[str] = None
    index_register: Optional[str] = None
    scale: Optional[int] = None
    displacement: Optional[int] = None
    displacement_size: int = 0  # 0, 1, or 4 bytes


class ModRMDecoder:
    """Decode ModR/M byte with all addressing modes."""
    
    # Register names for different operand sizes
    REG8_NAMES = ["AL", "CL", "DL", "BL", "AH", "CH", "DH", "BH"]
    REG16_NAMES = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"]
    REG32_NAMES = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
    REG64_NAMES = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"]
    
    # Base register names for addressing (16-bit)
    BASE16_NAMES = {
        0: "BX+SI", 1: "BX+DI", 2: "BP+SI", 3: "BP+DI",
        4: "SI", 5: "DI", 6: "BP", 7: "BX"
    }
    
    # Base register names for addressing (32-bit)
    BASE32_NAMES = {
        0: "EAX", 1: "ECX", 2: "EDX", 3: "EBX",
        4: "ESP", 5: "EBP", 6: "ESI", 7: "EDI"
    }
    
    # Base register names for addressing (64-bit)
    BASE64_NAMES = {
        0: "RAX", 1: "RCX", 2: "RDX", 3: "RBX",
        4: "RSP", 5: "RBP", 6: "RSI", 7: "RDI",
        8: "R8", 9: "R9", 10: "R10", 11: "R11",
        12: "R12", 13: "R13", 14: "R14", 15: "R15"
    }
    
    def decode(self, modrm_byte: int, rex: Optional[Any] = None, 
               address_size_override: bool = False, 
               is_64bit: bool = False) -> ModRMDecode:
        """
        Decode ModR/M byte.
        
        Args:
            modrm_byte: ModR/M byte value
            rex: REX prefix state (if present)
            address_size_override: 67h prefix present
            is_64bit: 64-bit mode
            
        Returns:
            ModRMDecode object
        """
        mod = (modrm_byte >> 6) & 0x03
        reg = (modrm_byte >> 3) & 0x07
        rm = modrm_byte & 0x07
        
        # Apply REX extensions
        if rex:
            if rex.rex_r:
                reg += 8
            if rex.rex_b:
                rm += 8
        
        decode_result = ModRMDecode(
            mod=mod,
            reg=reg,
            rm=rm,
            addressing_mode="",
            displacement_size=0
        )
        
        # Determine addressing mode based on mod and rm
        if mod == 0b11:
            # Register addressing mode
            decode_result.addressing_mode = "REGISTER"
        elif mod == 0b00:
            # Indirect addressing (no displacement)
            if rm == 0b100:
                # SIB byte follows
                decode_result.addressing_mode = "SIB"
            elif rm == 0b101:
                if is_64bit:
                    # RIP-relative addressing
                    decode_result.addressing_mode = "RIP_RELATIVE"
                    decode_result.displacement_size = 4
                else:
                    # Direct addressing (32-bit displacement)
                    decode_result.addressing_mode = "INDIRECT_DISP32"
                    decode_result.displacement_size = 4
            else:
                # Indirect addressing
                decode_result.addressing_mode = "INDIRECT"
                if address_size_override:
                    decode_result.base_register = self.BASE16_NAMES.get(rm)
                else:
                    if is_64bit:
                        decode_result.base_register = self.BASE64_NAMES.get(rm)
                    else:
                        decode_result.base_register = self.BASE32_NAMES.get(rm)
        elif mod == 0b01:
            # Indirect addressing with 8-bit displacement
            decode_result.addressing_mode = "INDIRECT_DISP8"
            decode_result.displacement_size = 1
            if rm == 0b100:
                # SIB byte follows
                decode_result.addressing_mode = "SIB_DISP8"
            else:
                if address_size_override:
                    decode_result.base_register = self.BASE16_NAMES.get(rm)
                else:
                    if is_64bit:
                        decode_result.base_register = self.BASE64_NAMES.get(rm)
                    else:
                        decode_result.base_register = self.BASE32_NAMES.get(rm)
        elif mod == 0b10:
            # Indirect addressing with 32-bit displacement
            decode_result.addressing_mode = "INDIRECT_DISP32"
            decode_result.displacement_size = 4
            if rm == 0b100:
                # SIB byte follows
                decode_result.addressing_mode = "SIB_DISP32"
            else:
                if address_size_override:
                    decode_result.base_register = self.BASE16_NAMES.get(rm)
                else:
                    if is_64bit:
                        decode_result.base_register = self.BASE64_NAMES.get(rm)
                    else:
                        decode_result.base_register = self.BASE32_NAMES.get(rm)
        
        return decode_result
    
    def get_register_name(self, reg: int, operand_size: int, rex: Optional[Any] = None) -> str:
        """
        Get register name for reg field.
        
        Args:
            reg: Register field value (0-7, or 0-15 with REX)
            operand_size: Operand size in bits (8, 16, 32, 64)
            rex: REX prefix state
            
        Returns:
            Register name string
        """
        if rex and rex.rex_r:
            reg += 8
        
        if operand_size == 8:
            return self.REG8_NAMES[reg % 8] if reg < 8 else f"R{reg}B"
        elif operand_size == 16:
            return self.REG16_NAMES[reg % 8] if reg < 8 else f"R{reg}W"
        elif operand_size == 32:
            return self.REG32_NAMES[reg % 8] if reg < 8 else f"R{reg}D"
        else:  # 64-bit
            return self.REG64_NAMES[reg % 8] if reg < 8 else f"R{reg}"

