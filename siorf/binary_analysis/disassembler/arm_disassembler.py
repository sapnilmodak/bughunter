"""
ARM Disassembler - Pure Python ARM/ARM64 Disassembler

Basic ARM and ARM64 instruction disassembly.
"""

from typing import Optional, List
import struct

from siorf.utils.logger import Logger
from siorf.binary_analysis.exceptions import DisassemblyError
from siorf.binary_analysis.models import Instruction


class ARMDisassembler:
    """
    ARM/ARM64 disassembler.
    
    Supports ARM (32-bit) and ARM64 (64-bit) instruction sets.
    """
    
    def __init__(self, is_arm64: bool = False):
        """
        Initialize ARM disassembler.
        
        Args:
            is_arm64: True for ARM64, False for ARM (32-bit)
        """
        self.is_arm64 = is_arm64
        self.logger = Logger.get_logger(__name__)
    
    def disassemble(self, instruction_bytes: bytes, address: int = 0) -> Instruction:
        """
        Disassemble single ARM instruction.
        
        Args:
            instruction_bytes: Instruction byte sequence
            address: Instruction address
            
        Returns:
            Instruction object
            
        Raises:
            DisassemblyError: If disassembly fails
        """
        try:
            if self.is_arm64:
                if len(instruction_bytes) < 4:
                    raise DisassemblyError("ARM64 instruction must be 4 bytes")
                
                instruction_word = struct.unpack('<I', instruction_bytes[:4])[0]
                return self._disassemble_arm64(instruction_word, address)
            else:
                if len(instruction_bytes) < 2:
                    raise DisassemblyError("ARM instruction must be at least 2 bytes")
                
                # Check for Thumb mode (16-bit or 32-bit)
                if len(instruction_bytes) >= 4:
                    # Try 32-bit Thumb instruction
                    instruction_word = struct.unpack('<I', instruction_bytes[:4])[0]
                    if (instruction_word >> 11) & 0x1F in [0x1E, 0x1F]:
                        # 32-bit Thumb instruction
                        return self._disassemble_thumb32(instruction_word, address)
                
                # 16-bit Thumb or ARM instruction
                if len(instruction_bytes) >= 2:
                    instruction_half = struct.unpack('<H', instruction_bytes[:2])[0]
                    return self._disassemble_thumb16(instruction_half, address)
                
                raise DisassemblyError("Insufficient bytes for ARM instruction")
                
        except struct.error as e:
            raise DisassemblyError(f"Struct error: {e}") from e
        except Exception as e:
            if isinstance(e, DisassemblyError):
                raise
            raise DisassemblyError(f"Error disassembling ARM instruction: {e}") from e
    
    def _disassemble_arm64(self, instruction: int, address: int) -> Instruction:
        """Disassemble ARM64 instruction."""
        # Extract opcode bits
        opcode = (instruction >> 26) & 0x3F
        
        # Basic ARM64 instruction decoding
        mnemonic = "UNKNOWN"
        operands = []
        
        # Common ARM64 instructions
        if opcode == 0b100010:  # ADD (immediate)
            mnemonic = "ADD"
            rd = (instruction >> 0) & 0x1F
            rn = (instruction >> 5) & 0x1F
            imm12 = (instruction >> 10) & 0xFFF
            operands = [f"X{rd}", f"X{rn}", f"#{imm12}"]
        elif opcode == 0b101010:  # MOV (immediate)
            mnemonic = "MOV"
            rd = (instruction >> 0) & 0x1F
            imm16 = (instruction >> 5) & 0xFFFF
            operands = [f"X{rd}", f"#{imm16}"]
        elif (instruction >> 24) == 0b01010100:  # B (branch)
            mnemonic = "B"
            imm26 = instruction & 0x3FFFFFF
            # Sign extend
            if imm26 & 0x2000000:
                imm26 |= 0xFC000000
            target = address + (imm26 << 2)
            operands = [hex(target)]
        elif (instruction >> 24) == 0b01010101:  # BL (branch with link)
            mnemonic = "BL"
            imm26 = instruction & 0x3FFFFFF
            if imm26 & 0x2000000:
                imm26 |= 0xFC000000
            target = address + (imm26 << 2)
            operands = [hex(target)]
        elif (instruction >> 21) == 0b111010101:  # RET
            mnemonic = "RET"
            rn = (instruction >> 5) & 0x1F
            if rn == 0x1E:  # X30 (LR)
                operands = []
            else:
                operands = [f"X{rn}"]
        
        return Instruction(
            address=address,
            bytes=struct.pack('<I', instruction),
            mnemonic=mnemonic,
            operands=operands,
            length=4,
            prefixes=[]
        )
    
    def _disassemble_thumb32(self, instruction: int, address: int) -> Instruction:
        """Disassemble 32-bit Thumb instruction."""
        # Extract opcode
        opcode = (instruction >> 11) & 0x1F
        
        mnemonic = "UNKNOWN"
        operands = []
        
        # Common Thumb-2 instructions
        if opcode == 0b11101:  # BL
            mnemonic = "BL"
            # Calculate target address
            s = (instruction >> 26) & 1
            imm10 = (instruction >> 16) & 0x3FF
            imm11 = instruction & 0x7FF
            imm32 = (s << 24) | (imm10 << 15) | (imm11 << 1)
            if s:
                imm32 |= 0xFE000000  # Sign extend
            target = address + 4 + imm32
            operands = [hex(target)]
        
        return Instruction(
            address=address,
            bytes=struct.pack('<I', instruction),
            mnemonic=mnemonic,
            operands=operands,
            length=4,
            prefixes=[]
        )
    
    def _disassemble_thumb16(self, instruction: int, address: int) -> Instruction:
        """Disassemble 16-bit Thumb instruction."""
        opcode = (instruction >> 10) & 0x3F
        
        mnemonic = "UNKNOWN"
        operands = []
        
        # Common Thumb instructions
        if opcode == 0b000111:  # ADD (immediate)
            mnemonic = "ADD"
            rd = instruction & 0x7
            imm3 = (instruction >> 6) & 0x7
            operands = [f"R{rd}", f"R{rd}", f"#{imm3}"]
        elif opcode == 0b001000:  # MOV (immediate)
            mnemonic = "MOV"
            rd = (instruction >> 8) & 0x7
            imm8 = instruction & 0xFF
            operands = [f"R{rd}", f"#{imm8}"]
        elif (instruction >> 11) == 0b11100:  # B (conditional)
            mnemonic = "B"
            cond = (instruction >> 8) & 0xF
            imm8 = instruction & 0xFF
            # Sign extend
            if imm8 & 0x80:
                imm8 |= 0xFFFFFF00
            target = address + 4 + (imm8 << 1)
            operands = [hex(target)]
        
        return Instruction(
            address=address,
            bytes=struct.pack('<H', instruction),
            mnemonic=mnemonic,
            operands=operands,
            length=2,
            prefixes=[]
        )
    
    def disassemble_range(self, data: bytes, start_address: int = 0,
                         max_instructions: Optional[int] = None) -> List[Instruction]:
        """
        Disassemble range of ARM instructions.
        
        Args:
            data: Binary data to disassemble
            start_address: Starting address
            max_instructions: Maximum number of instructions
            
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
                # an ARM or Thumb instruction is at most 4 bytes; slicing to the end would copy the rest of the section every time
                window = data[offset:offset + 4]
                instruction = self.disassemble(window, address)
                
                instructions.append(instruction)
                offset += instruction.length
                address += instruction.length
                instruction_count += 1
                
            except DisassemblyError as e:
                self.logger.warning(f"Failed to disassemble at offset {hex(offset)}: {e}")
                offset += 2 if not self.is_arm64 else 4
                address += 2 if not self.is_arm64 else 4
        
        return instructions

