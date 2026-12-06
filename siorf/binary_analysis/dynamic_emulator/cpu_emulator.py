"""
CPU Emulator - Real CPU Emulation via Unicorn Engine

Uses Unicorn Engine for actual instruction execution with graceful fallback
to register-state-only mode if Unicorn is not installed.
"""

from typing import Dict, Optional, List, Callable, Any
from dataclasses import dataclass, field
import struct

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import ExecutionState

# Try to import Unicorn Engine — optional dependency
try:
    import unicorn
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_MODE_64
    from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_ARCH_ARM64
    # Unicorn has no separate UC_MODE_ARM64; AArch64 uses UC_ARCH_ARM64 + UC_MODE_ARM.
    UC_MODE_ARM64 = UC_MODE_ARM
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
        UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI,
        UC_X86_REG_EIP
    )
    from unicorn.arm_const import (
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
    )
    UNICORN_AVAILABLE = True
except ImportError:
    UNICORN_AVAILABLE = False


# Page size for memory alignment
PAGE_SIZE = 0x1000
# Default stack address and size
STACK_ADDR = 0x7fff0000
STACK_SIZE = 0x10000
# Default code load address
CODE_ADDR = 0x400000
CODE_SIZE  = 0x100000


@dataclass
class CrashInfo:
    """Information about an emulation crash."""
    crash_type: str           # SEGFAULT, ILLEGAL_INSN, TIMEOUT, INVALID_MEM_READ, INVALID_MEM_WRITE
    address: int              # Address where crash occurred
    registers: Dict[str, int]
    memory_access: Optional[Dict[str, Any]] = None
    exception_message: str = ""


@dataclass
class EmulationResult:
    """Result of a code emulation run."""
    success: bool
    instructions_executed: int
    trace: List[Dict[str, Any]]    # [{address, mnemonic, registers}]
    crash: Optional[CrashInfo] = None
    coverage: List[int] = field(default_factory=list)  # Unique addresses executed
    memory_map: List[Dict[str, Any]] = field(default_factory=list)


class CPUEmulator:
    """
    CPU Emulator using Unicorn Engine.

    Provides real CPU instruction execution with full register/memory state,
    execution tracing, crash detection, and coverage tracking.
    Falls back to register-only mode if Unicorn is not installed.
    """

    def __init__(self, architecture: str = "x64"):
        """
        Initialize CPU emulator.

        Args:
            architecture: Target architecture (x86, x64, arm, arm64)
        """
        self.architecture = architecture
        self.logger = Logger.get_logger(__name__)
        self.unicorn_available = UNICORN_AVAILABLE

        # Internal state (used in fallback mode)
        self._registers: Dict[str, int] = {}
        self._flags: Dict[str, bool] = {}
        self._memory: Dict[int, bytes] = {}

        # Unicorn instance (set after emulate_code is called)
        self._uc: Optional[Any] = None

        # Tracing
        self._trace: List[Dict[str, Any]] = []
        self._coverage: List[int] = []
        self._instruction_count: int = 0

        self._init_registers()

        if self.unicorn_available:
            self.logger.info(f"CPUEmulator initialized with Unicorn Engine (arch={architecture})")
        else:
            self.logger.warning("Unicorn Engine not installed. Using register-only fallback mode."
                                " Install: pip install unicorn")

    def _init_registers(self) -> None:
        """Initialize register defaults."""
        if self.architecture in ("x64",):
            self._registers = {
                "RAX": 0, "RCX": 0, "RDX": 0, "RBX": 0,
                "RSP": STACK_ADDR + STACK_SIZE // 2,
                "RBP": 0, "RSI": 0, "RDI": 0,
                "R8": 0, "R9": 0, "R10": 0, "R11": 0,
                "R12": 0, "R13": 0, "R14": 0, "R15": 0,
                "RIP": CODE_ADDR, "RFLAGS": 0
            }
        elif self.architecture == "x86":
            self._registers = {
                "EAX": 0, "ECX": 0, "EDX": 0, "EBX": 0,
                "ESP": STACK_ADDR + STACK_SIZE // 2,
                "EBP": 0, "ESI": 0, "EDI": 0,
                "EIP": CODE_ADDR, "EFLAGS": 0
            }
        elif self.architecture in ("arm", "arm64"):
            self._registers = {
                "R0": 0, "R1": 0, "R2": 0, "R3": 0,
                "R4": 0, "R5": 0, "R6": 0, "R7": 0,
                "SP": STACK_ADDR + STACK_SIZE // 2,
                "LR": 0, "PC": CODE_ADDR
            }
        self._flags = {"ZF": False, "CF": False, "OF": False, "SF": False, "PF": False}

    def _make_unicorn(self) -> Optional[Any]:
        """Create and configure a Unicorn instance."""
        if not self.unicorn_available:
            return None
        try:
            if self.architecture == "x64":
                uc = Uc(UC_ARCH_X86, UC_MODE_64)
            elif self.architecture == "x86":
                uc = Uc(UC_ARCH_X86, UC_MODE_32)
            elif self.architecture == "arm64":
                uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM64)
            else:  # arm
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)

            # Map stack memory
            uc.mem_map(STACK_ADDR, STACK_SIZE)
            if self.architecture == "x64":
                uc.reg_write(UC_X86_REG_RSP, STACK_ADDR + STACK_SIZE // 2)
            elif self.architecture == "x86":
                uc.reg_write(UC_X86_REG_ESP, STACK_ADDR + STACK_SIZE // 2)
            elif self.architecture in ("arm", "arm64"):
                uc.reg_write(UC_ARM_REG_SP, STACK_ADDR + STACK_SIZE // 2)

            return uc
        except Exception as e:
            self.logger.error(f"Failed to create Unicorn instance: {e}")
            return None

    def _get_all_registers(self, uc: Any) -> Dict[str, int]:
        """Read all registers from a Unicorn instance."""
        regs = {}
        try:
            if self.architecture == "x64":
                regs = {
                    "RAX": uc.reg_read(UC_X86_REG_RAX),
                    "RCX": uc.reg_read(UC_X86_REG_RCX),
                    "RDX": uc.reg_read(UC_X86_REG_RDX),
                    "RBX": uc.reg_read(UC_X86_REG_RBX),
                    "RSP": uc.reg_read(UC_X86_REG_RSP),
                    "RBP": uc.reg_read(UC_X86_REG_RBP),
                    "RSI": uc.reg_read(UC_X86_REG_RSI),
                    "RDI": uc.reg_read(UC_X86_REG_RDI),
                    "R8":  uc.reg_read(UC_X86_REG_R8),
                    "R9":  uc.reg_read(UC_X86_REG_R9),
                    "R10": uc.reg_read(UC_X86_REG_R10),
                    "R11": uc.reg_read(UC_X86_REG_R11),
                    "R12": uc.reg_read(UC_X86_REG_R12),
                    "R13": uc.reg_read(UC_X86_REG_R13),
                    "R14": uc.reg_read(UC_X86_REG_R14),
                    "R15": uc.reg_read(UC_X86_REG_R15),
                    "RIP": uc.reg_read(UC_X86_REG_RIP),
                    "RFLAGS": uc.reg_read(UC_X86_REG_EFLAGS),
                }
            elif self.architecture == "x86":
                regs = {
                    "EAX": uc.reg_read(UC_X86_REG_EAX),
                    "ECX": uc.reg_read(UC_X86_REG_ECX),
                    "EDX": uc.reg_read(UC_X86_REG_EDX),
                    "EBX": uc.reg_read(UC_X86_REG_EBX),
                    "ESP": uc.reg_read(UC_X86_REG_ESP),
                    "EBP": uc.reg_read(UC_X86_REG_EBP),
                    "ESI": uc.reg_read(UC_X86_REG_ESI),
                    "EDI": uc.reg_read(UC_X86_REG_EDI),
                    "EIP": uc.reg_read(UC_X86_REG_EIP),
                    "EFLAGS": uc.reg_read(UC_X86_REG_EFLAGS),
                }
            elif self.architecture in ("arm", "arm64"):
                regs = {
                    "R0": uc.reg_read(UC_ARM_REG_R0),
                    "R1": uc.reg_read(UC_ARM_REG_R1),
                    "R2": uc.reg_read(UC_ARM_REG_R2),
                    "R3": uc.reg_read(UC_ARM_REG_R3),
                    "R4": uc.reg_read(UC_ARM_REG_R4),
                    "R5": uc.reg_read(UC_ARM_REG_R5),
                    "R6": uc.reg_read(UC_ARM_REG_R6),
                    "R7": uc.reg_read(UC_ARM_REG_R7),
                    "SP": uc.reg_read(UC_ARM_REG_SP),
                    "LR": uc.reg_read(UC_ARM_REG_LR),
                    "PC": uc.reg_read(UC_ARM_REG_PC),
                }
        except Exception:
            pass
        return regs

    def emulate_code(
        self,
        code: bytes,
        start_addr: int = CODE_ADDR,
        timeout_us: int = 5_000_000,   # 5 second timeout
        max_instructions: int = 10_000,
        input_data: Optional[bytes] = None,
        input_addr: Optional[int] = None,
        trace_enabled: bool = True,
        coverage_only: bool = False,
    ) -> EmulationResult:
        """
        Emulate machine code using Unicorn Engine.

        Args:
            code: Raw machine code bytes to execute
            start_addr: Address to load and start code at
            timeout_us: Unicorn timeout in microseconds (default 5s)
            max_instructions: Maximum instructions to execute
            input_data: Optional input bytes to place in memory before execution
            input_addr: Address to write input_data to (default: stack)
            trace_enabled: Whether to record per-instruction trace (register
                snapshot + trace list entry per instruction — the expensive path)
            coverage_only: When True and trace_enabled is False, still installs
                a lightweight per-instruction hook that records hit addresses
                (for coverage-guided fuzzing) without the per-instruction
                register read / trace-list append that full tracing does.

        Returns:
            EmulationResult with success status, trace, crash info, coverage
        """
        self._trace = []
        self._coverage = []
        self._instruction_count = 0
        crash_info = None

        if not self.unicorn_available:
            self.logger.debug("Unicorn not available — returning empty emulation result (install with: pip install unicorn)")
            return EmulationResult(
                success=False,
                instructions_executed=0,
                trace=[],
                crash=CrashInfo(
                    crash_type="UNICORN_NOT_INSTALLED",
                    address=0,
                    registers={},
                    exception_message="pip install unicorn to enable real emulation"
                ),
                memory_map=self._build_default_memory_map(start_addr, len(code))
            )

        try:
            uc = self._make_unicorn()
            if uc is None:
                raise RuntimeError("Could not create Unicorn instance")

            # Align code size to page boundary
            aligned_size = ((len(code) + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
            # Map code region
            uc.mem_map(start_addr, max(aligned_size, PAGE_SIZE))
            uc.mem_write(start_addr, code)

            # Write input data if provided
            if input_data:
                target = input_addr if input_addr else STACK_ADDR
                uc.mem_write(target, input_data)

            # Install hooks
            if trace_enabled:
                def _hook_code(uc, address, size, user_data):
                    self._instruction_count += 1
                    if address not in self._coverage:
                        self._coverage.append(address)
                    reg_state = self._get_all_registers(uc)
                    self._trace.append({
                        "address": address,
                        "size": size,
                        "registers": reg_state,
                    })

                uc.hook_add(unicorn.UC_HOOK_CODE, _hook_code)
            elif coverage_only:
                # Coverage-only path for fuzzing loops: records hit addresses
                # for coverage-guided seed scheduling without the per-instruction
                # register read / trace append that full trace_enabled does.
                def _hook_code_coverage_only(uc, address, size, user_data):
                    self._instruction_count += 1
                    if address not in self._coverage:
                        self._coverage.append(address)

                uc.hook_add(unicorn.UC_HOOK_CODE, _hook_code_coverage_only)

            # Memory invalid access hook
            crash_container = [None]

            def _hook_mem_invalid(uc, access_type, address, size, value, user_data):
                access_map = {
                    unicorn.UC_MEM_READ_UNMAPPED: "INVALID_MEM_READ",
                    unicorn.UC_MEM_WRITE_UNMAPPED: "INVALID_MEM_WRITE",
                    unicorn.UC_MEM_FETCH_UNMAPPED: "INVALID_MEM_FETCH",
                    unicorn.UC_MEM_READ_PROT: "MEM_READ_PROTECTED",
                    unicorn.UC_MEM_WRITE_PROT: "MEM_WRITE_PROTECTED",
                }
                crash_type = access_map.get(access_type, "INVALID_MEM_ACCESS")
                regs = self._get_all_registers(uc)
                crash_container[0] = CrashInfo(
                    crash_type=crash_type,
                    address=address,
                    registers=regs,
                    memory_access={"type": crash_type, "address": address, "size": size, "value": value}
                )
                return False  # Stop emulation

            uc.hook_add(
                unicorn.UC_HOOK_MEM_INVALID
                | unicorn.UC_HOOK_MEM_READ_UNMAPPED
                | unicorn.UC_HOOK_MEM_WRITE_UNMAPPED,
                _hook_mem_invalid,
            )

            # Run emulation
            end_addr = start_addr + len(code)
            uc.emu_start(start_addr, end_addr, timeout=timeout_us, count=max_instructions)

            # Sync final registers back
            self._registers = self._get_all_registers(uc)

            return EmulationResult(
                success=crash_container[0] is None,
                instructions_executed=self._instruction_count,
                trace=self._trace,
                crash=crash_container[0],
                coverage=list(set(self._coverage)),
                memory_map=self._build_default_memory_map(start_addr, len(code)),
            )

        except UcError as e:
            # Real Unicorn error (SIGILL, SIGSEGV etc.)
            regs = {}
            if uc:
                try:
                    regs = self._get_all_registers(uc)
                except Exception:
                    pass

            crash = CrashInfo(
                crash_type=self._classify_uc_error(e),
                address=regs.get("RIP", regs.get("EIP", regs.get("PC", 0))),
                registers=regs,
                exception_message=str(e)
            )
            return EmulationResult(
                success=False,
                instructions_executed=self._instruction_count,
                trace=self._trace,
                crash=crash,
                coverage=list(set(self._coverage)),
                memory_map=self._build_default_memory_map(start_addr, len(code)),
            )
        except Exception as e:
            self.logger.error(f"Unexpected emulation error: {e}", exc_info=True)
            return EmulationResult(
                success=False,
                instructions_executed=self._instruction_count,
                trace=self._trace,
                crash=CrashInfo(
                    crash_type="INTERNAL_ERROR",
                    address=0,
                    registers={},
                    exception_message=str(e)
                ),
                memory_map=self._build_default_memory_map(start_addr, len(code)),
            )

    def _classify_uc_error(self, error: Any) -> str:
        """Classify Unicorn error to crash type string."""
        if not self.unicorn_available:
            return "UNKNOWN"
        # Built by attribute name and guarded with getattr: Unicorn binding
        # versions differ (e.g. UC_ERR_TIMEOUT exists in 1.x but was removed in
        # 2.x). Referencing a missing constant directly raised AttributeError
        # on every emulation error, which failed every fuzz iteration.
        _names = {
            "UC_ERR_INSN_INVALID": "ILLEGAL_INSTRUCTION",
            "UC_ERR_FETCH_UNMAPPED": "SEGFAULT_PC",
            "UC_ERR_READ_UNMAPPED": "SEGFAULT_READ",
            "UC_ERR_WRITE_UNMAPPED": "SEGFAULT_WRITE",
            "UC_ERR_FETCH_PROT": "EXEC_PROTECTION",
            "UC_ERR_ARCH": "ARCH_MISMATCH",
            "UC_ERR_TIMEOUT": "TIMEOUT",
        }
        error_map = {
            code: name
            for attr, name in _names.items()
            if (code := getattr(unicorn, attr, None)) is not None
        }
        errno = getattr(error, "errno", None)
        for code, name in error_map.items():
            if errno == code:
                return name
        return f"UC_ERR_{errno}"

    def _build_default_memory_map(self, start_addr: int, code_size: int) -> List[Dict[str, Any]]:
        """Expose the core mapped regions even in lightweight emulation runs."""
        aligned_code_size = max(PAGE_SIZE, ((max(code_size, 1) + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE)
        return [
            {
                "address": start_addr,
                "size": aligned_code_size,
                "permissions": "r-x",
                "type": "emulated_code",
            },
            {
                "address": STACK_ADDR,
                "size": STACK_SIZE,
                "permissions": "rw-",
                "type": "stack",
            },
        ]

    # ─── Fallback register API (always works) ───────────────────────────────

    def get_state(self) -> ExecutionState:
        """Get current execution state."""
        return ExecutionState(
            registers=dict(self._registers),
            flags=dict(self._flags),
            memory={},
            stack=[]
        )

    def set_register(self, name: str, value: int) -> None:
        """Set register value."""
        self._registers[name.upper()] = value

    def get_register(self, name: str) -> int:
        """Get register value."""
        return self._registers.get(name.upper(), 0)

    def set_flag(self, name: str, value: bool) -> None:
        """Set flag value."""
        self._flags[name.upper()] = value

    def get_flag(self, name: str) -> bool:
        """Get flag value."""
        return self._flags.get(name.upper(), False)

    def reset(self) -> None:
        """Reset CPU state."""
        self._init_registers()
        self._flags = {"ZF": False, "CF": False, "OF": False, "SF": False, "PF": False}
        self._trace = []
        self._coverage = []
        self._instruction_count = 0
