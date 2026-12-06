"""
Function Analyzer - Function Detection and Analysis

Detects function prologues/epilogues and analyzes calling conventions.
"""

from typing import List, Optional, Dict, Any
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Function, Instruction
from siorf.binary_analysis.disassembler.x86_disassembler import X86Disassembler
from siorf.binary_analysis.disassembler.arm_disassembler import ARMDisassembler


@dataclass
class FunctionInfo:
    """Function information."""
    address: int
    name: Optional[str]
    size: int
    calling_convention: str
    stack_frame_size: int
    local_vars: List[Dict[str, Any]]
    parameters: List[Dict[str, Any]]


class FunctionAnalyzer:
    """
    Analyze functions in binary code.
    
    Detects function prologues/epilogues and identifies calling conventions.
    """
    
    def __init__(self, architecture: str = "x64"):
        """
        Initialize function analyzer.
        
        Args:
            architecture: Target architecture ("x86", "x64", "arm", "arm64")
        """
        self.architecture = architecture
        self.logger = Logger.get_logger(__name__)
        
        if architecture in ["x86", "x64"]:
            self.disassembler = X86Disassembler(is_64bit=(architecture == "x64"))
        else:
            self.disassembler = ARMDisassembler(is_arm64=(architecture == "arm64"))
    
    def find_functions(self, instructions: List[Instruction]) -> List[Function]:
        """
        Find functions in instruction list.
        
        Args:
            instructions: List of disassembled instructions
            
        Returns:
            List of Function objects
        """
        functions = []
        seen_addresses = set()
        
        for i, inst in enumerate(instructions):
            next_inst = [instructions[i+1]] if i+1 < len(instructions) else []
            if self._is_function_prologue(inst, next_inst):
                # Found function start
                func_end = self._find_function_end(instructions, i)
                
                if func_end > i:
                    func_instructions = instructions[i:func_end]
                    function = self._analyze_function(func_instructions, inst.address)
                    functions.append(function)
                    seen_addresses.add(inst.address)

        # Fallback: infer functions from direct CALL targets and binary entry region
        # This helps PE binaries that don't use a textbook prologue sequence.
        # First mapping wins so duplicate VA keys (storage/import quirks) do not hide entry.
        address_to_index: Dict[int, int] = {}
        for index, inst in enumerate(instructions):
            if inst.address not in address_to_index:
                address_to_index[inst.address] = index
        inferred_starts = set()

        if instructions:
            inferred_starts.add(instructions[0].address)

        for inst in instructions:
            if inst.mnemonic.upper() == "CALL" and inst.operands:
                target = self._extract_call_target(inst.operands[0])
                if target is not None and target in address_to_index:
                    inferred_starts.add(target)

        for start_address in sorted(inferred_starts):
            if start_address in seen_addresses:
                continue

            start_idx = address_to_index.get(start_address)
            if start_idx is None:
                continue

            func_end = self._find_function_end(instructions, start_idx)
            if func_end <= start_idx:
                continue

            func_instructions = instructions[start_idx:func_end]
            if not func_instructions:
                continue

            function = self._analyze_function(func_instructions, start_address)
            function.name = f"sub_{start_address:x}"
            functions.append(function)
            seen_addresses.add(start_address)

        # Last resort: one synthetic function over the full disassembled stream so UIs are not empty.
        if not functions and instructions:
            fn = self._analyze_function(instructions, instructions[0].address)
            fn.name = f"sub_{instructions[0].address:x}_text"
            functions.append(fn)

        return functions

    def _extract_call_target(self, operand: str) -> Optional[int]:
        """Best-effort direct call target parser."""
        if not operand:
            return None

        token = str(operand).strip().split()[0].strip("[](),")
        try:
            if token.startswith(("0x", "0X")):
                return int(token, 16)
            return int(token)
        except ValueError:
            return None
    
    def _is_function_prologue(self, inst: Instruction, next_insts: List[Instruction]) -> bool:
        """Check if instruction is function prologue."""
        mnemonic = inst.mnemonic.upper()
        
        if self.architecture in ["x86", "x64"]:
            # x86/x64 prologues
            # push rbp; mov rbp, rsp (x64)
            # push ebp; mov ebp, esp (x86)
            if mnemonic == "PUSH" and inst.operands:
                if len(next_insts) > 0:
                    next_mnemonic = next_insts[0].mnemonic.upper()
                    if next_mnemonic == "MOV":
                        # Check if it's mov rbp, rsp or mov ebp, esp
                        if len(next_insts[0].operands) >= 2:
                            if ("RBP" in next_insts[0].operands[0] or "EBP" in next_insts[0].operands[0]) and \
                               ("RSP" in next_insts[0].operands[1] or "ESP" in next_insts[0].operands[1]):
                                return True
        else:
            # ARM prologues
            # push {fp, lr}; mov fp, sp
            if mnemonic == "PUSH" or mnemonic == "STP":
                if len(next_insts) > 0:
                    next_mnemonic = next_insts[0].mnemonic.upper()
                    if next_mnemonic == "MOV":
                        return True
        
        return False
    
    def _instruction_is_function_return(self, inst: Instruction) -> bool:
        """Detect end-of-function control flow (x86 + common ARM Capstone mnemonics)."""
        m = inst.mnemonic.upper()
        if m in ("RET", "RETN", "RETQ", "RETW", "RETF", "IRET", "IRETD", "IRETQ"):
            return True
        if m in ("BX", "BXL", "BXJ"):
            op0 = str(inst.operands[0]).upper() if inst.operands else ""
            if "LR" in op0:
                return True
        return False

    def _find_function_end(self, instructions: List[Instruction], start_idx: int) -> int:
        """Find function end at a return-like instruction."""
        for i in range(start_idx + 1, len(instructions)):
            if self._instruction_is_function_return(instructions[i]):
                return i + 1

        return len(instructions)
    
    def _analyze_function(self, func_instructions: List[Instruction],
                         start_address: int) -> Function:
        """Analyze function and extract information."""
        # Determine calling convention
        calling_convention = self._detect_calling_convention(func_instructions)
        
        # Calculate stack frame size
        stack_frame_size = self._calculate_stack_frame_size(func_instructions)
        
        # Extract local variables (simplified)
        local_vars = self._extract_local_variables(func_instructions)
        
        # Extract parameters (simplified)
        parameters = self._extract_parameters(func_instructions, calling_convention)
        
        return Function(
            address=start_address,
            name=None,  # Would need symbol table for names
            size=sum(inst.length for inst in func_instructions),
            calling_convention=calling_convention,
            stack_frame_size=stack_frame_size,
            local_vars=local_vars,
            parameters=parameters
        )
    
    def _detect_calling_convention(self, instructions: List[Instruction]) -> str:
        """Detect calling convention."""
        if self.architecture == "x64":
            # x64 uses fastcall-like convention
            return "x64_abi"
        elif self.architecture == "x86":
            # Check for stdcall, cdecl, etc.
            # Simplified detection
            return "cdecl"
        else:
            return "arm_abi"
    
    def _calculate_stack_frame_size(self, instructions: List[Instruction]) -> int:
        """Calculate stack frame size."""
        frame_size = 0
        
        for inst in instructions:
            mnemonic = inst.mnemonic.upper()
            
            if mnemonic == "SUB":
                # Look for sub rsp, imm or sub esp, imm
                if len(inst.operands) >= 2:
                    if ("RSP" in inst.operands[0] or "ESP" in inst.operands[0]):
                        # Extract immediate value
                        try:
                            for op in inst.operands[1:]:
                                if op.startswith("0x") or op.startswith("-0x"):
                                    imm = int(op, 16)
                                    frame_size = max(frame_size, imm)
                        except ValueError:
                            pass
        
        return frame_size
    
    def _extract_local_variables(self, instructions: List[Instruction]) -> List[Dict[str, Any]]:
        """Extract local variable information (simplified)."""
        # This would require more sophisticated analysis
        return []
    
    def _extract_parameters(self, instructions: List[Instruction],
                           calling_convention: str) -> List[Dict[str, Any]]:
        """Extract function parameters (simplified)."""
        # This would require more sophisticated analysis
        return []

