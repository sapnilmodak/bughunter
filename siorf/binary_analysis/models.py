"""
Binary Analysis Models

Dataclass definitions for binary analysis data structures.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime


@dataclass
class PEData:
    """PE file parsed data."""
    architecture: str  # "x86", "x64", "arm", "arm64"
    entry_point: int
    base_address: int
    sections: List[Dict[str, Any]]
    imports: List[Dict[str, Any]]
    exports: List[Dict[str, Any]]
    resources: List[Dict[str, Any]]
    relocations: List[Dict[str, Any]]
    debug_info: Optional[Dict[str, Any]] = None
    subsystem: Optional[str] = None
    dll_characteristics: Optional[int] = None
    timestamp: Optional[int] = None


@dataclass
class ELFData:
    """ELF file parsed data."""
    architecture: str
    entry_point: int
    sections: List[Dict[str, Any]]
    segments: List[Dict[str, Any]]
    symbols: List[Dict[str, Any]]
    dynamic_info: Optional[Dict[str, Any]] = None
    relocations: List[Dict[str, Any]] = field(default_factory=list)
    endianness: str = "little"  # "little" or "big"
    bitness: int = 64  # 32 or 64


@dataclass
class APKData:
    """APK file parsed data."""
    package_name: str
    architecture: str = "android"
    entry_point: int = 0
    base_address: int = 0
    sections: List[Dict[str, Any]] = field(default_factory=list)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    dex_files: List[Dict[str, Any]] = field(default_factory=list)
    native_libraries: List[Dict[str, Any]] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    resources: Optional[Dict[str, Any]] = None
    urls: List[str] = field(default_factory=list)
    secrets: List[Dict[str, Any]] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    embedded_files: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class PKGData:
    """PKG file parsed data."""
    architecture: str = "generic"
    entry_point: int = 0
    base_address: int = 0
    sections: List[Dict[str, Any]] = field(default_factory=list)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    mach_o_binaries: List[Dict[str, Any]] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    entitlements: Optional[Dict[str, Any]] = None
    code_signature: Optional[Dict[str, Any]] = None
    urls: List[str] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    embedded_files: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class UniversalArtifactData:
    """Universal artifact parsed data for non-native or container formats."""
    artifact_type: str
    architecture: str = "generic"
    entry_point: int = 0
    base_address: int = 0
    sections: List[Dict[str, Any]] = field(default_factory=list)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    embedded_files: List[Dict[str, Any]] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    secrets: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    extracted_strings: List[str] = field(default_factory=list)


@dataclass
class Instruction:
    """Disassembled instruction."""
    address: int
    bytes: bytes
    mnemonic: str
    operands: List[str]
    length: int
    prefixes: List[str] = field(default_factory=list)
    modrm: Optional[Dict[str, Any]] = None
    sib: Optional[Dict[str, Any]] = None
    displacement: Optional[int] = None
    immediate: Optional[int] = None
    flags_affected: List[str] = field(default_factory=list)
    cpu_features: List[str] = field(default_factory=list)


@dataclass
class Function:
    """Function information."""
    address: int
    name: Optional[str] = None
    size: int = 0
    calling_convention: str = "unknown"
    stack_frame_size: int = 0
    local_vars: List[Dict[str, Any]] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class BasicBlock:
    """Basic block in control flow graph."""
    address: int
    instructions: List[Instruction]
    successors: List[int] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)


@dataclass
class CFG:
    """Control Flow Graph."""
    functions: List[Function]
    basic_blocks: List[BasicBlock]
    edges: List[Dict[str, Any]] = field(default_factory=list)
    loops: List[Dict[str, Any]] = field(default_factory=list)
    dominators: Optional[Dict[int, List[int]]] = None


@dataclass
class Vulnerability:
    """Vulnerability finding."""
    type: str  # "buffer_overflow", "format_string", etc.
    address: int
    severity: str  # "low", "medium", "high", "critical"
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    # "confirmed"    - the parsed artifact itself proves the condition
    #                  (a missing mitigation flag, an imported `gets`, a W+X section).
    # "needs_review" - specific evidence; a reviewer must confirm reachability/intent.
    # "suppressed"   - capability or keyword signal only; never shown as a finding.
    confidence_tier: str = "needs_review"


@dataclass
class ROPGadget:
    """ROP gadget."""
    address: int
    instructions: List[Instruction]
    type: str  # "mov", "pop", "add", etc.
    quality_score: float


@dataclass
class ROPChain:
    """ROP chain."""
    gadgets: List[ROPGadget]
    description: str
    verification_status: str = "unknown"  # "verified", "failed", "unknown"


@dataclass
class ExecutionState:
    """CPU execution state."""
    registers: Dict[str, int]
    flags: Dict[str, bool]
    memory: Dict[int, bytes]
    stack: List[int]


@dataclass
class MemoryRegion:
    """Memory region."""
    start: int
    end: int
    permissions: str  # "rwx", "rw-", "r--", etc.
    data: bytes


@dataclass
class SyscallResult:
    """Syscall emulation result."""
    return_value: int
    error_code: int = 0
    data: Optional[bytes] = None


@dataclass
class TraceEntry:
    """Execution trace entry."""
    address: int
    instruction: Instruction
    registers: Dict[str, int]
    memory_accesses: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: float = 0.0


@dataclass
class FuzzResult:
    """Fuzzing result."""
    register: str
    original_value: int
    fuzzed_value: int
    crash_detected: bool = False
    crash_info: Optional[Dict[str, Any]] = None


@dataclass
class BreakResult:
    """Instruction breaking result."""
    address: int
    instruction: Instruction
    break_type: str  # "cmp", "jump", "call", etc.
    success: bool = False
    details: Optional[Dict[str, Any]] = None


@dataclass
class FunctionBreakResult:
    """Function breaking result."""
    function_address: int
    break_type: str
    success: bool = False
    details: Optional[Dict[str, Any]] = None


@dataclass
class MutationResult:
    """Mutation result."""
    original: bytes
    mutated: bytes
    mutation_type: str
    success: bool = False


@dataclass
class Shellcode:
    """Generated shellcode."""
    bytes: bytes
    length: int
    description: str
    platform: str  # "linux", "windows"
    architecture: str  # "x86", "x64", "arm"


@dataclass
class EncodedShellcode:
    """Encoded shellcode."""
    original: Shellcode
    encoded: bytes
    encoding_type: str  # "xor", "rot", "base64", etc.
    decoder_stub: Optional[bytes] = None


@dataclass
class Payload:
    """Exploit payload."""
    padding: bytes
    shellcode: Optional[bytes] = None
    rop_chain: Optional[ROPChain] = None
    return_address: Optional[int] = None
    nop_sled: Optional[bytes] = None
    full_payload: bytes = b""


@dataclass
class Exploit:
    """Exploit payload."""
    payload: bytes
    description: str
    requirements: List[str]
    poc_code: Optional[str] = None


@dataclass
class PoC:
    """Proof of Concept."""
    code: str
    language: str  # "python", "c", "bash"
    description: str
    usage_instructions: Optional[str] = None


@dataclass
class AnalysisResult:
    """Complete analysis result."""
    binary_path: str
    format: str
    architecture: str
    vulnerabilities: List[Vulnerability]
    exploits: List[Exploit]
    poc: Optional[Dict[str, Any]] = None
    report: Optional[Dict[str, Any]] = None
    metrics: Dict[str, Any] = field(default_factory=dict)
    functions: List[Function] = field(default_factory=list)
    cfg: Optional[CFG] = None
    rop_gadgets: List[ROPGadget] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)

