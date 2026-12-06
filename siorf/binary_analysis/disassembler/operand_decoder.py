"""
Operand Decoder - Complete Operand Decoding

Decodes all operand types: registers, memory, immediates, relative offsets.
"""

from typing import Optional, List, Tuple, Dict, Any
from dataclasses import dataclass
import struct

from .prefix_handler import PrefixState
from .modrm_decoder import ModRMDecode
from .sib_decoder import SIBDecode


@dataclass
class Operand:
    """Decoded operand."""
    type: str  # "REGISTER", "MEMORY", "IMMEDIATE", "RELATIVE"
    value: Optional[Any] = None
    size: int = 0  # Size in bits
    string_representation: str = ""


class OperandDecoder:
    """Decode instruction operands."""
    
    def decode_operands(self, instruction_bytes: bytes, offset: int,
                       opcode_info: Dict[str, Any], prefix_state: PrefixState,
                       modrm: Optional[ModRMDecode] = None,
                       sib: Optional[SIBDecode] = None,
                       is_64bit: bool = False,
                       instruction_start_address: int = 0) -> List[Operand]:
        """
        Decode instruction operands.
        
        Args:
            instruction_bytes: Full instruction bytes
            offset: Current offset in instruction
            opcode_info: Opcode information dict
            prefix_state: Prefix state
            modrm: Decoded ModR/M (if present)
            sib: Decoded SIB (if present)
            is_64bit: 64-bit mode
            
        Returns:
            List of Operand objects
        """
        operands = []
        operand_specs = opcode_info.get('operands', [])
        
        for operand_spec in operand_specs:
            operand_type = operand_spec.get('type', '')
            
            if operand_type == 'REGISTER':
                operand = self._decode_register_operand(
                    operand_spec, prefix_state, modrm, is_64bit
                )
            elif operand_type == 'MEMORY':
                operand = self._decode_memory_operand(
                    operand_spec, prefix_state, modrm, sib, is_64bit
                )
            elif operand_type == 'IMMEDIATE':
                operand = self._decode_immediate_operand(
                    instruction_bytes, offset, operand_spec, prefix_state
                )
                if operand:
                    offset += operand.size // 8
            elif operand_type == 'RELATIVE':
                operand = self._decode_relative_operand(
                    instruction_bytes, offset, operand_spec, prefix_state,
                    instruction_start_address
                )
                if operand:
                    offset += operand.size // 8
            else:
                operand = Operand(type=operand_type, string_representation="")
            
            if operand:
                operands.append(operand)
        
        return operands
    
    def _decode_register_operand(self, operand_spec: Dict[str, Any],
                                 prefix_state: PrefixState,
                                 modrm: Optional[ModRMDecode],
                                 is_64bit: bool) -> Operand:
        """Decode register operand."""
        size = operand_spec.get('size', 32)
        
        # Determine operand size based on prefixes
        if prefix_state.rex_present and prefix_state.rex_w:
            size = 64
        elif prefix_state.operand_size_override:
            if size == 32:
                size = 16
            elif size == 64:
                size = 32
        
        # Get register from ModR/M or opcode
        reg_field = operand_spec.get('reg_field', 'modrm_reg')
        
        if reg_field == 'modrm_reg' and modrm:
            reg_num = modrm.reg
            reg_name = self._get_register_name(reg_num, size, prefix_state, is_64bit)
        elif reg_field == 'modrm_rm' and modrm:
            reg_num = modrm.rm
            reg_name = self._get_register_name(reg_num, size, prefix_state, is_64bit)
        else:
            # Register encoded in opcode
            reg_num = operand_spec.get('reg_value', 0)
            reg_name = self._get_register_name(reg_num, size, prefix_state, is_64bit)
        
        return Operand(
            type="REGISTER",
            value=reg_name,
            size=size,
            string_representation=reg_name
        )
    
    def _decode_memory_operand(self, operand_spec: Dict[str, Any],
                              prefix_state: PrefixState,
                              modrm: Optional[ModRMDecode],
                              sib: Optional[SIBDecode],
                              is_64bit: bool) -> Operand:
        """Decode memory operand."""
        if not modrm:
            return Operand(type="MEMORY", string_representation="[?]")
        
        size = operand_spec.get('size', 32)
        if prefix_state.operand_size_override and size == 32:
            size = 16
        
        # Build memory expression
        mem_expr = "["
        parts = []
        
        if modrm.addressing_mode == "SIB" or modrm.addressing_mode.startswith("SIB"):
            # SIB addressing
            if sib:
                if sib.base_register:
                    parts.append(sib.base_register)
                if sib.index_register:
                    scale_str = f"*{sib.scale}" if sib.scale > 1 else ""
                    parts.append(f"{sib.index_register}{scale_str}")
        elif modrm.base_register:
            parts.append(modrm.base_register)
        
        if modrm.displacement is not None:
            if modrm.displacement > 0:
                parts.append(f"+{hex(modrm.displacement)}")
            elif modrm.displacement < 0:
                parts.append(f"{hex(modrm.displacement)}")
        
        mem_expr += "+".join(parts) if parts else ""
        mem_expr += "]"
        
        # Add size prefix
        size_prefix = {
            8: "BYTE PTR",
            16: "WORD PTR",
            32: "DWORD PTR",
            64: "QWORD PTR"
        }.get(size, "")
        
        if size_prefix:
            mem_expr = f"{size_prefix} {mem_expr}"
        
        return Operand(
            type="MEMORY",
            value=mem_expr,
            size=size,
            string_representation=mem_expr
        )
    
    def _decode_immediate_operand(self, instruction_bytes: bytes, offset: int,
                                  operand_spec: Dict[str, Any],
                                  prefix_state: PrefixState) -> Optional[Operand]:
        """Decode immediate operand."""
        size = operand_spec.get('size', 32)
        
        # Sign-extend for smaller immediates
        if size == 8:
            if offset >= len(instruction_bytes):
                return None
            value = struct.unpack('<b', instruction_bytes[offset:offset+1])[0]
        elif size == 16:
            if offset + 2 > len(instruction_bytes):
                return None
            value = struct.unpack('<h', instruction_bytes[offset:offset+2])[0]
        elif size == 32:
            if offset + 4 > len(instruction_bytes):
                return None
            value = struct.unpack('<i', instruction_bytes[offset:offset+4])[0]
        elif size == 64:
            if offset + 8 > len(instruction_bytes):
                return None
            value = struct.unpack('<q', instruction_bytes[offset:offset+8])[0]
        else:
            return None
        
        # Format as hex
        if value >= 0:
            str_repr = hex(value)
        else:
            str_repr = f"-{hex(-value)}"
        
        return Operand(
            type="IMMEDIATE",
            value=value,
            size=size,
            string_representation=str_repr
        )
    
    def _decode_relative_operand(self, instruction_bytes: bytes, offset: int,
                                 operand_spec: Dict[str, Any],
                                 prefix_state: PrefixState,
                                 instruction_start_address: int = 0) -> Optional[Operand]:
        """
        Decode relative offset operand.
        
        Args:
            instruction_bytes: Full instruction bytes
            offset: Offset to relative operand in instruction
            operand_spec: Operand specification
            prefix_state: Prefix state
            instruction_start_address: Starting address of instruction (for absolute calculation)
            
        Returns:
            Operand object or None
        """
        size = operand_spec.get('size', 32)
        
        if size == 8:
            if offset >= len(instruction_bytes):
                return None
            rel_offset = struct.unpack('<b', instruction_bytes[offset:offset+1])[0]
        elif size == 32:
            if offset + 4 > len(instruction_bytes):
                return None
            rel_offset = struct.unpack('<i', instruction_bytes[offset:offset+4])[0]
        else:
            return None
        
        # Calculate absolute address: instruction_start + instruction_length + rel_offset
        # instruction_length includes the relative offset itself
        instruction_length = offset + (size // 8)
        abs_addr = instruction_start_address + instruction_length + rel_offset
        
        return Operand(
            type="RELATIVE",
            value=abs_addr,
            size=size,
            string_representation=hex(abs_addr)
        )
    
    def _get_register_name(self, reg_num: int, size: int,
                          prefix_state: PrefixState, is_64bit: bool) -> str:
        """
        Get register name with REX extension support.
        
        Args:
            reg_num: Register number (0-15 with REX)
            size: Register size in bits (8, 16, 32, 64)
            prefix_state: Prefix state (for REX extensions)
            is_64bit: True if 64-bit mode
            
        Returns:
            Register name string
        """
        # Apply REX extension if present
        if prefix_state and prefix_state.rex_present:
            if hasattr(prefix_state, 'rex_r') and prefix_state.rex_r:
                # REX.R extends reg field - handled by caller
                pass
            if hasattr(prefix_state, 'rex_b') and prefix_state.rex_b:
                # REX.B extends r/m field - handled by caller
                pass
        
        if size == 8:
            regs_8 = ["AL", "CL", "DL", "BL", "AH", "CH", "DH", "BH"]
            if reg_num < 8:
                return regs_8[reg_num]
            elif is_64bit and reg_num < 16:
                # R8-R15 8-bit registers
                return f"R{reg_num}B"
            else:
                return f"R{reg_num}B"
        elif size == 16:
            regs_16 = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"]
            if reg_num < 8:
                return regs_16[reg_num]
            elif is_64bit and reg_num < 16:
                # R8-R15 16-bit registers
                return f"R{reg_num}W"
            else:
                return f"R{reg_num}W"
        elif size == 32:
            regs_32 = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
            if reg_num < 8:
                return regs_32[reg_num]
            elif is_64bit and reg_num < 16:
                # R8-R15 32-bit registers
                return f"R{reg_num}D"
            else:
                return f"R{reg_num}D"
        else:  # 64-bit
            regs_64 = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"]
            if reg_num < 8:
                return regs_64[reg_num]
            elif is_64bit and reg_num < 16:
                # R8-R15 64-bit registers
                return f"R{reg_num}"
            else:
                return f"R{reg_num}"

