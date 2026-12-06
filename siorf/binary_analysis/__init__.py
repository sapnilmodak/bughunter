"""
Binary Analysis Module

Comprehensive binary analysis capabilities including static and dynamic analysis,
fuzzing, shellcode generation, and exploit development.
"""

# Main engine
from .engine import BinaryAnalysisEngine

# Parsers
from .parsers.pe_parser import PEParser, PEData
from .parsers.elf_parser import ELFParser, ELFData
from .parsers.apk_parser import APKParser, APKData
from .parsers.pkg_parser import PKGParser, PKGData
from .parsers.universal_parser import UniversalArtifactParser
from .parsers.binary_detector import BinaryDetector, BinaryFormat
from .models import UniversalArtifactData

# Disassemblers
from .disassembler.x86_disassembler import X86Disassembler, Instruction
from .disassembler.arm_disassembler import ARMDisassembler

# Static analyzers
from .static_analyzer.function_analyzer import FunctionAnalyzer, Function
from .static_analyzer.cfg_builder import CFGBuilder, CFG
from .static_analyzer.vulnerability_scanner import VulnerabilityScanner, Vulnerability
from .static_analyzer.rop_gadget_finder import ROPGadgetFinder, ROPGadget

# Dynamic emulators
from .dynamic_emulator.cpu_emulator import CPUEmulator, ExecutionState
from .dynamic_emulator.memory_manager import MemoryManager, MemoryRegion
from .dynamic_emulator.syscall_handler import SyscallHandler, SyscallResult
from .dynamic_emulator.execution_tracer import ExecutionTracer, TraceEntry

# Fuzzers
from .fuzzer.register_fuzzer import RegisterFuzzer
from .fuzzer.instruction_breaker import InstructionBreaker
from .fuzzer.function_breaker import FunctionBreaker
from .fuzzer.mutation_engine import MutationEngine

# Shellcode
from .shellcode.generator import ShellcodeGenerator, Shellcode
from .shellcode.encoder import ShellcodeEncoder

# Exploit
from .exploit.exploit_builder import ExploitBuilder, Exploit
from .exploit.rop_chain_builder import ROPChainBuilder, ROPChain
from .exploit.payload_crafter import PayloadCrafter, Payload
from .exploit.poc_generator import PoCGenerator, PoC

__all__ = [
    # Main engine
    "BinaryAnalysisEngine",
    # Parsers
    "PEParser", "PEData",
    "ELFParser", "ELFData",
    "APKParser", "APKData",
    "PKGParser", "PKGData",
    "UniversalArtifactParser", "UniversalArtifactData",
    "BinaryDetector", "BinaryFormat",
    # Disassemblers
    "X86Disassembler", "Instruction",
    "ARMDisassembler",
    # Static analyzers
    "FunctionAnalyzer", "Function",
    "CFGBuilder", "CFG",
    "VulnerabilityScanner", "Vulnerability",
    "ROPGadgetFinder", "ROPGadget",
    # Dynamic emulators
    "CPUEmulator", "ExecutionState",
    "MemoryManager", "MemoryRegion",
    "SyscallHandler", "SyscallResult",
    "ExecutionTracer", "TraceEntry",
    # Fuzzers
    "RegisterFuzzer",
    "InstructionBreaker",
    "FunctionBreaker",
    "MutationEngine",
    # Shellcode
    "ShellcodeGenerator", "Shellcode",
    "ShellcodeEncoder",
    # Exploit
    "ExploitBuilder", "Exploit",
    "ROPChainBuilder", "ROPChain",
    "PayloadCrafter", "Payload",
    "PoCGenerator", "PoC",
]

