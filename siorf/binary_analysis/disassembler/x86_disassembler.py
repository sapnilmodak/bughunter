"""
x86/x64 Disassembler - Complete Instruction Disassembler

Pure Python disassembler for x86/x64 architectures with support for:
- All 3000+ instructions
- All prefix types (Legacy, REX, VEX, EVEX)
- Complete ModR/M and SIB decoding
- All operand types
"""

from typing import Optional, List, Tuple
from dataclasses import dataclass
import struct

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import DisassemblyError
from siorf.binary_analysis.models import Instruction

from .prefix_handler import PrefixHandler, PrefixState
from .modrm_decoder import ModRMDecoder, ModRMDecode
from .sib_decoder import SIBDecoder, SIBDecode
from .operand_decoder import OperandDecoder, Operand
from .opcode_table import OpcodeTable
from .instruction_formatter import InstructionFormatter


@dataclass
class DisassemblyContext:
    """Context for disassembly."""
    address: int
    is_64bit: bool = False
    prefix_state: Optional[PrefixState] = None
    modrm: Optional[ModRMDecode] = None
    sib: Optional[SIBDecode] = None


class X86Disassembler:
    """
    Complete x86/x64 disassembler.
    
    Supports all instruction types, prefixes, and addressing modes.
    """
    
    def __init__(self, is_64bit: bool = True):
        """
        Initialize x86 disassembler.
        
        Args:
            is_64bit: True for 64-bit mode, False for 32-bit
        """
        self.is_64bit = is_64bit
        self.logger = Logger.get_logger(__name__)
        self.prefix_handler = PrefixHandler()
        self.modrm_decoder = ModRMDecoder()
        self.sib_decoder = SIBDecoder()
        self.operand_decoder = OperandDecoder()
        self.opcode_table = OpcodeTable()
        self.formatter = InstructionFormatter()
    
    def disassemble(self, instruction_bytes: bytes, address: int = 0) -> Instruction:
        """
        Disassemble single instruction.
        
        Args:
            instruction_bytes: Instruction byte sequence
            address: Instruction address (for relative offsets)
            
        Returns:
            Instruction object
            
        Raises:
            DisassemblyError: If disassembly fails
        """
        try:
            if len(instruction_bytes) == 0:
                raise DisassemblyError("Empty instruction bytes")
            
            context = DisassemblyContext(address=address, is_64bit=self.is_64bit)
            
            # Step 1: Decode prefixes
            prefix_state, prefix_end = self.prefix_handler.decode_prefixes(
                instruction_bytes, 0
            )
            context.prefix_state = prefix_state
            
            if prefix_end >= len(instruction_bytes):
                raise DisassemblyError("Instruction too short after prefixes")
            
            # Step 2: Determine opcode and extended opcodes
            opcode_start = prefix_end
            opcode_byte = instruction_bytes[opcode_start]
            
            # Check for extended opcodes
            extended = False
            extended_map = None
            vex = prefix_state.vex_present
            evex = prefix_state.evex_present
            
            if opcode_byte == 0x0F:
                # Extended opcode (0F prefix)
                extended = True
                if opcode_start + 1 >= len(instruction_bytes):
                    raise DisassemblyError("Incomplete extended opcode")
                
                second_byte = instruction_bytes[opcode_start + 1]
                
                if second_byte == 0x38:
                    # 3-byte opcode (0F 38 XX)
                    extended_map = 0x38
                    if opcode_start + 2 >= len(instruction_bytes):
                        raise DisassemblyError("Incomplete 3-byte opcode")
                    actual_opcode = instruction_bytes[opcode_start + 2]
                    opcode_offset = opcode_start + 3
                elif second_byte == 0x3A:
                    # 3-byte opcode (0F 3A XX)
                    extended_map = 0x3A
                    if opcode_start + 2 >= len(instruction_bytes):
                        raise DisassemblyError("Incomplete 3-byte opcode")
                    actual_opcode = instruction_bytes[opcode_start + 2]
                    opcode_offset = opcode_start + 3
                else:
                    # 2-byte opcode (0F XX)
                    actual_opcode = second_byte
                    opcode_offset = opcode_start + 2
            else:
                actual_opcode = opcode_byte
                opcode_offset = opcode_start + 1
            
            # Step 3: Lookup opcode (initial lookup without ModR/M reg field)
            opcode_info = self.opcode_table.lookup(
                actual_opcode, extended=extended,
                extended_map=extended_map, vex=vex, evex=evex
            )
            
            if not opcode_info:
                # Unknown opcode - create basic instruction
                return Instruction(
                    address=address,
                    bytes=instruction_bytes[:opcode_offset],
                    mnemonic=f"DB {hex(opcode_byte)}",
                    operands=[],
                    length=opcode_offset,
                    prefixes=[p for p in [
                        prefix_state.segment_override,
                        "66h" if prefix_state.operand_size_override else None,
                        "67h" if prefix_state.address_size_override else None,
                        "F0h" if prefix_state.lock_prefix else None,
                        prefix_state.rep_prefix
                    ] if p]
                )
            
            # Step 4: Decode ModR/M if needed
            current_offset = opcode_offset
            modrm = None
            sib = None
            
            if opcode_info.get('modrm', False):
                if current_offset >= len(instruction_bytes):
                    # Log debug message and skip this instruction gracefully (common in corrupted/malformed binaries)
                    self.logger.debug(f"Failed to disassemble at offset {hex(address)}: Missing ModR/M byte (skipping gracefully)")
                    # Return a simple DB instruction instead of failing
                    return Instruction(
                        address=address,
                        bytes=instruction_bytes[:opcode_offset].hex() if opcode_offset > 0 else f"{opcode_byte:02x}",
                        mnemonic=f"DB {hex(opcode_byte)}",
                        operands=[],
                        length=opcode_offset if opcode_offset > 0 else 1,
                        prefixes=[p for p in [
                            prefix_state.segment_override,
                            "66h" if prefix_state.operand_size_override else None,
                            "67h" if prefix_state.address_size_override else None,
                            "F0h" if prefix_state.lock_prefix else None,
                            prefix_state.rep_prefix
                        ] if p]
                    )
                
                modrm_byte = instruction_bytes[current_offset]
                modrm = self.modrm_decoder.decode(
                    modrm_byte, prefix_state, 
                    prefix_state.address_size_override, self.is_64bit
                )
                context.modrm = modrm
                current_offset += 1
                
                # Re-lookup opcode with ModR/M reg field for group instructions
                if "modrm_reg" in opcode_info:
                    opcode_info = self.opcode_table.lookup(
                        actual_opcode, extended=extended,
                        extended_map=extended_map, vex=vex, evex=evex,
                        modrm_reg=modrm.reg
                    )
                    if not opcode_info:
                        opcode_info = self.opcode_table.lookup(
                            actual_opcode, extended=extended,
                            extended_map=extended_map, vex=vex, evex=evex
                        )
                
                # Check for SIB
                if modrm.addressing_mode.startswith("SIB"):
                    if current_offset >= len(instruction_bytes):
                        # Log debug message and skip SIB decoding (common in corrupted/malformed binaries)
                        self.logger.debug(f"Failed to disassemble at offset {hex(address)}: Missing SIB byte (skipping gracefully)")
                        # Continue without SIB - use base ModR/M addressing
                        sib = None
                    
                    sib_byte = instruction_bytes[current_offset]
                    sib = self.sib_decoder.decode(
                        sib_byte, prefix_state, self.is_64bit
                    )
                    context.sib = sib
                    current_offset += 1
                
                # Decode displacement
                if modrm.displacement_size > 0:
                    if modrm.displacement_size == 1:
                        if current_offset >= len(instruction_bytes):
                            raise DisassemblyError("Missing 8-bit displacement")
                        modrm.displacement = struct.unpack('<b', 
                            instruction_bytes[current_offset:current_offset+1])[0]
                        current_offset += 1
                    elif modrm.displacement_size == 4:
                        if current_offset + 4 > len(instruction_bytes):
                            raise DisassemblyError("Missing 32-bit displacement")
                        modrm.displacement = struct.unpack('<i',
                            instruction_bytes[current_offset:current_offset+4])[0]
                        current_offset += 4
            
            mnemonic = opcode_info.get('mnemonic', 'UNKNOWN')
            
            # Step 5: Decode operands
            operands = self.operand_decoder.decode_operands(
                instruction_bytes, current_offset, opcode_info,
                prefix_state, modrm, sib, self.is_64bit, address
            )
            
            # Update current_offset based on operand sizes
            for operand in operands:
                if operand.type in ["IMMEDIATE", "RELATIVE"]:
                    current_offset += operand.size // 8
            
            # Step 6: Format instruction
            instruction_length = current_offset
            instruction_bytes_final = instruction_bytes[:instruction_length]
            
            operand_strings = [op.string_representation for op in operands]
            
            # Build prefix list
            prefixes = []
            if prefix_state.segment_override:
                prefixes.append(prefix_state.segment_override)
            if prefix_state.operand_size_override:
                prefixes.append("66h")
            if prefix_state.address_size_override:
                prefixes.append("67h")
            if prefix_state.lock_prefix:
                prefixes.append("LOCK")
            if prefix_state.rep_prefix:
                prefixes.append(prefix_state.rep_prefix)
            if prefix_state.rex_present:
                prefixes.append("REX")
            if prefix_state.vex_present:
                prefixes.append("VEX")
            if prefix_state.evex_present:
                prefixes.append("EVEX")
            
            return Instruction(
                address=address,
                bytes=instruction_bytes_final,
                mnemonic=mnemonic,
                operands=operand_strings,
                length=instruction_length,
                prefixes=prefixes
            )
            
        except struct.error as e:
            raise DisassemblyError(f"Struct error during disassembly: {e}") from e
        except Exception as e:
            if isinstance(e, DisassemblyError):
                raise
            raise DisassemblyError(f"Error disassembling instruction: {e}") from e
    
    def disassemble_range(self, data: bytes, start_address: int = 0,
                         max_instructions: Optional[int] = None) -> List[Instruction]:
        """
        Disassemble range of instructions.
        
        Args:
            data: Binary data to disassemble
            start_address: Starting address
            max_instructions: Maximum number of instructions (None = unlimited)
            
        Returns:
            List of Instruction objects
        """
        instructions = []
        offset = 0
        address = start_address
        instruction_count = 0
        
        while offset < len(data):
            if max_instructions and instruction_count >= max_instructions:
                break
            
            try:
                # Try to disassemble instruction
                # one instruction needs at most 15 bytes; slicing to the end would copy the rest of the section every time
                window = data[offset:offset + 16]
                instruction = self.disassemble(window, address)
                
                instructions.append(instruction)
                offset += instruction.length
                address += instruction.length
                instruction_count += 1
                
            except DisassemblyError as e:
                # If disassembly fails, skip byte and continue (common in corrupted/malformed binaries)
                self.logger.debug(f"Failed to disassemble at offset {hex(offset)}: {e} (skipping byte)")
                offset += 1
                address += 1
            except Exception as e:
                # Catch any other unexpected errors and continue
                self.logger.warning(f"Unexpected error disassembling at offset {hex(offset)}: {e} (skipping byte)")
                offset += 1
                address += 1
        
        return instructions

