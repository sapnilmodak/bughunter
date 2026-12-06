"""
Register Fuzzer - Real CPU Register Fuzzing via Unicorn Engine

Fuzzes CPU registers with boundary and random values, then executes code
via the CPUEmulator to detect crashes caused by register value manipulation.
Produces a report of which register values trigger crashes.
"""

from typing import List, Dict, Any, Optional, Tuple
import random
import struct

from siorf.utils.logger import Logger
from siorf.binary_analysis.dynamic_emulator.cpu_emulator import CPUEmulator, CrashInfo


# Boundary values likely to trigger integer overflow / segfault
BOUNDARY_VALUES_64 = [
    0, 1, -1 & 0xffffffffffffffff,
    0x7fffffffffffffff,  # INT64_MAX
    0x8000000000000000,  # INT64_MIN
    0xffffffffffffffff,  # UINT64_MAX
    0xdeadbeefdeadbeef,  # Pattern
    0x4141414141414141,  # 'AAAA...'
    0x4242424242424242,  # 'BBBB...'
    0x100000000,         # 33-bit overflow
    0x400000,            # Typical code section base
    0x7ffe0000,          # KUSER_SHARED_DATA (Windows)
    0x7fff0000,          # Stack area
]

BOUNDARY_VALUES_32 = [
    0, 1, 0x7fffffff, 0x80000000, 0xffffffff,
    0xdeadbeef, 0x41414141, 0x42424242,
    0x100, 0x1000, 0x10000, 0xffff,
]


class RegisterFuzzer:
    """
    Fuzz CPU registers with boundary and random values using Unicorn Engine.

    Workflow:
        1. Take a code snippet (from static analysis or binary)
        2. For each register: set boundary/random value
        3. Execute code via CPUEmulator.emulate_code()
        4. Detect crashes (UcError, SIGSEGV, SIGILL)
        5. Report which register + value caused crash
    """

    def __init__(self):
        """Initialize register fuzzer."""
        self.logger = Logger.get_logger(__name__)

    # ─── Main API ────────────────────────────────────────────────────────────

    def fuzz_registers(
        self,
        cpu_emulator: CPUEmulator,
        registers: List[str],
        code: Optional[bytes] = None,
        iterations_per_register: int = 20,
    ) -> Dict[str, int]:
        """
        Fuzz register values and detect crashes.

        Args:
            cpu_emulator: CPUEmulator instance to use for execution
            registers: List of register names to fuzz (e.g. ["rax", "rdi"])
            code: Optional machine code to execute during fuzzing.
                  If None, uses a simple NOP sled (no crash expected without code).
            iterations_per_register: How many fuzz values to try per register

        Returns:
            Dict of {register_name: last_fuzzed_value} for all fuzzed registers.
            Call get_crash_report() to get crash details.
        """
        fuzzed_values: Dict[str, int] = {}
        self.crash_report: List[Dict[str, Any]] = []

        arch = cpu_emulator.architecture
        boundary_vals = BOUNDARY_VALUES_64 if arch == "x64" else BOUNDARY_VALUES_32

        # Default code: NOP sled + RET to test register access patterns
        if code is None:
            if arch == "x64":
                code = b"\x90" * 16 + b"\xc3"   # NOP * 16 + RET
            else:
                code = b"\x90" * 16 + b"\xc3"

        for reg in registers:
            reg_upper = reg.upper()
            reg_crashes = []

            # Get all values to try: boundary + random
            test_values = list(boundary_vals)
            for _ in range(max(0, iterations_per_register - len(boundary_vals))):
                if arch == "x64":
                    test_values.append(random.randint(0, 0xffffffffffffffff))
                else:
                    test_values.append(random.randint(0, 0xffffffff))

            for value in test_values[:iterations_per_register]:
                cpu_emulator.reset()
                cpu_emulator.set_register(reg_upper, value)

                # Execute code
                result = cpu_emulator.emulate_code(
                    code=code,
                    start_addr=0x400000,
                    timeout_us=200_000,   # 200ms per attempt
                    max_instructions=100,
                    trace_enabled=False,
                )

                if result.crash:
                    if (result.crash.crash_type or "") == "UNICORN_NOT_INSTALLED":
                        self.logger.debug(
                            "Unicorn not available; register fuzzing stopped (no crash records)."
                        )
                        return fuzzed_values
                    crash_info = {
                        "register": reg_upper,
                        "fuzz_value": value,
                        "value_hex": hex(value),
                        "crash_type": result.crash.crash_type,
                        "crash_address": result.crash.address,
                        "crash_address_hex": hex(result.crash.address),
                        "registers_at_crash": result.crash.registers,
                        "message": result.crash.exception_message,
                    }
                    reg_crashes.append(crash_info)
                    self.crash_report.append(crash_info)
                    self.logger.debug(
                        f"Register fuzz crash: {reg_upper}={hex(value)} → "
                        f"{result.crash.crash_type} @ {hex(result.crash.address)}"
                    )

            fuzzed_values[reg_upper] = test_values[-1] if test_values else 0

        return fuzzed_values

    def get_crash_report(self) -> List[Dict[str, Any]]:
        """Return detailed crash report from last fuzz_registers() call."""
        return getattr(self, "crash_report", [])

    def generate_fuzz_report(self, registers: List[str]) -> Dict[str, Any]:
        """Generate a summary report of fuzzing results."""
        crashes = getattr(self, "crash_report", [])
        crash_by_reg: Dict[str, List] = {}
        for c in crashes:
            reg = c["register"]
            if reg not in crash_by_reg:
                crash_by_reg[reg] = []
            crash_by_reg[reg].append(c)

        return {
            "total_crashes": len(crashes),
            "registers_tested": registers,
            "crash_by_register": crash_by_reg,
            "most_crashy_register": max(crash_by_reg, key=lambda k: len(crash_by_reg[k])) if crash_by_reg else None,
            "crash_types": list({c["crash_type"] for c in crashes}),
        }

    # ─── Value Generator ─────────────────────────────────────────────────────

    def _generate_fuzz_value(self, arch: str = "x64") -> int:
        """Generate a single fuzz value (random or boundary)."""
        if random.random() < 0.5:
            return random.choice(BOUNDARY_VALUES_64 if arch == "x64" else BOUNDARY_VALUES_32)
        else:
            max_val = 0xffffffffffffffff if arch == "x64" else 0xffffffff
            return random.randint(0, max_val)
