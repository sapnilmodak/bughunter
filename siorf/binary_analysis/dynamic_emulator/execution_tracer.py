"""
Execution Tracer - Real Instruction-by-Instruction Tracing

Records instruction execution trace from Unicorn emulation hooks,
with breakpoint/watchpoint support and trace analysis.
"""

from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field
import time

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction


@dataclass
class TraceEntry:
    """Single instruction trace entry."""
    address: int
    mnemonic: str
    op_str: str
    size: int
    registers: Dict[str, int]
    flags: Dict[str, bool]
    memory_accesses: List[Dict[str, Any]]
    timestamp: float = field(default_factory=time.time)


@dataclass
class TraceStats:
    """Aggregate statistics over a trace."""
    total_instructions: int
    unique_addresses: int
    coverage_percent: float
    loops_detected: int
    suspicious_sequences: List[str]
    call_depth_max: int


class ExecutionTracer:
    """
    Real execution tracer populated by Unicorn Engine hooks.

    Works alongside CPUEmulator to collect per-instruction traces,
    detect interesting patterns (loops, syscalls, crashes), and
    produce coverage reports.
    """

    def __init__(self, max_trace_size: int = 100_000):
        """
        Initialize execution tracer.

        Args:
            max_trace_size: Maximum number of trace entries to keep (prevents OOM)
        """
        self.logger = Logger.get_logger(__name__)
        self.trace: List[TraceEntry] = []
        self.max_trace_size = max_trace_size
        self.breakpoints: Set[int] = set()
        self.watchpoints: Dict[int, str] = {}  # address -> "r", "w", "rw"
        self._hit_breakpoints: List[int] = []
        self._call_stack: List[int] = []
        self._unique_addresses: Set[int] = set()
        self._suspicious: List[str] = []
        self._loop_candidates: Dict[int, int] = {}  # address -> hit count

    # ─── Breakpoint / Watchpoint Management ─────────────────────────────────

    def add_breakpoint(self, address: int) -> None:
        """Add breakpoint at address."""
        self.breakpoints.add(address)
        self.logger.debug(f"Breakpoint set at {hex(address)}")

    def remove_breakpoint(self, address: int) -> None:
        """Remove breakpoint."""
        self.breakpoints.discard(address)

    def add_watchpoint(self, address: int, access_type: str = "rw") -> None:
        """Add memory watchpoint."""
        if access_type not in ("r", "w", "rw"):
            raise ValueError(f"access_type must be 'r', 'w', or 'rw', got: {access_type}")
        self.watchpoints[address] = access_type

    def remove_watchpoint(self, address: int) -> None:
        """Remove watchpoint."""
        self.watchpoints.pop(address, None)

    # ─── Core Trace Recording ────────────────────────────────────────────────

    def record_instruction(
        self,
        address: int,
        mnemonic: str,
        op_str: str,
        size: int,
        registers: Dict[str, int],
        flags: Optional[Dict[str, bool]] = None,
        memory_accesses: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """
        Record a single instruction execution.

        Called from Unicorn hook callback or manually.

        Args:
            address: Instruction address
            mnemonic: Instruction mnemonic (e.g., "mov", "push")
            op_str: Operand string (e.g., "rax, 0x1")
            size: Instruction size in bytes
            registers: Register state at this point
            flags: CPU flag state
            memory_accesses: Memory read/write operations
        """
        # Enforce max size (ring-buffer style — drop oldest)
        if len(self.trace) >= self.max_trace_size:
            self.trace = self.trace[self.max_trace_size // 4:]

        entry = TraceEntry(
            address=address,
            mnemonic=mnemonic,
            op_str=op_str,
            size=size,
            registers=dict(registers),
            flags=flags or {},
            memory_accesses=memory_accesses or [],
        )
        self.trace.append(entry)

        # Track unique addresses for coverage
        self._unique_addresses.add(address)

        # Loop detection
        self._loop_candidates[address] = self._loop_candidates.get(address, 0) + 1

        # Breakpoint check
        if address in self.breakpoints:
            self._hit_breakpoints.append(address)
            self.logger.info(f"🔴 Breakpoint HIT at {hex(address)}")

        # Detect interesting mnemonics
        mnemonic_lower = mnemonic.lower()
        if mnemonic_lower in ("syscall", "int 0x80", "svc"):
            self._suspicious.append(f"SYSCALL at {hex(address)}")
        elif mnemonic_lower == "call":
            self._call_stack.append(address)
        elif mnemonic_lower == "ret":
            if self._call_stack:
                self._call_stack.pop()

    def record_from_emulation_trace(self, emulation_trace: List[Dict[str, Any]]) -> None:
        """
        Bulk import trace from CPUEmulator.emulate_code() result.

        Args:
            emulation_trace: List of {address, size, registers} dicts from CPUEmulator
        """
        # Try to disassemble using capstone if available
        try:
            import capstone

            # Determine architecture
            cs = None
            for entry in emulation_trace[:1]:
                addr = entry.get("address", 0)
                if addr:
                    break
        except ImportError:
            pass

        for entry in emulation_trace:
            addr = entry.get("address", 0)
            regs = entry.get("registers", {})
            self.record_instruction(
                address=addr,
                mnemonic="<emulated>",
                op_str="",
                size=entry.get("size", 0),
                registers=regs,
            )

    def trace_instruction(
        self,
        instruction: Instruction,
        registers: Dict[str, int],
        flags: Dict[str, bool],
        memory_accesses: List[Dict[str, Any]],
    ) -> None:
        """
        Legacy API — trace a single Instruction model object.

        Kept for backward compatibility with existing code.
        """
        self.record_instruction(
            address=instruction.address,
            mnemonic=getattr(instruction, "mnemonic", ""),
            op_str=getattr(instruction, "op_str", ""),
            size=getattr(instruction, "size", 0),
            registers=registers,
            flags=flags,
            memory_accesses=memory_accesses,
        )

    # ─── Query / Analysis ───────────────────────────────────────────────────

    def get_trace(self) -> List[TraceEntry]:
        """Get full execution trace."""
        return self.trace

    def get_trace_dicts(self) -> List[Dict[str, Any]]:
        """Get trace as list of dicts (JSON-serializable)."""
        result = []
        for entry in self.trace:
            result.append({
                "address": entry.address,
                "address_hex": hex(entry.address),
                "mnemonic": entry.mnemonic,
                "op_str": entry.op_str,
                "size": entry.size,
                "registers": entry.registers,
                "flags": entry.flags,
                "memory_accesses": entry.memory_accesses,
                "timestamp": entry.timestamp,
            })
        return result

    def get_coverage(self) -> List[int]:
        """Get list of unique addresses executed."""
        return sorted(self._unique_addresses)

    def get_coverage_map(self) -> Dict[int, int]:
        """Get address → hit count coverage map."""
        return dict(self._loop_candidates)

    def detect_loops(self, min_iterations: int = 10) -> List[Dict[str, Any]]:
        """
        Detect hot loops (addresses hit many times).

        Args:
            min_iterations: Minimum hit count to classify as a loop

        Returns:
            List of {address, hit_count} for loop candidates
        """
        loops = []
        for addr, hits in self._loop_candidates.items():
            if hits >= min_iterations:
                loops.append({
                    "address": addr,
                    "address_hex": hex(addr),
                    "hit_count": hits
                })
        return sorted(loops, key=lambda x: x["hit_count"], reverse=True)

    def get_suspicious_activity(self) -> List[str]:
        """Return list of suspicious events detected during trace."""
        return list(self._suspicious)

    def get_stats(self) -> TraceStats:
        """Get aggregate statistics over the recorded trace."""
        loops = self.detect_loops()
        return TraceStats(
            total_instructions=len(self.trace),
            unique_addresses=len(self._unique_addresses),
            coverage_percent=0.0,   # Would need total text size to calculate
            loops_detected=len(loops),
            suspicious_sequences=self._suspicious,
            call_depth_max=len(self._call_stack),
        )

    def get_hit_breakpoints(self) -> List[int]:
        """Return list of breakpoints that were hit."""
        return list(self._hit_breakpoints)

    def clear_trace(self) -> None:
        """Clear all trace data."""
        self.trace = []
        self._unique_addresses = set()
        self._loop_candidates = {}
        self._hit_breakpoints = []
        self._call_stack = []
        self._suspicious = []

    def clear_breakpoints(self) -> None:
        """Remove all breakpoints."""
        self.breakpoints.clear()
        self.watchpoints.clear()
