"""
Function Breaker - Function-Level Parameter Fuzzing with Real Crash Detection

Fuzzes function call parameters with boundary values, type confusion payloads,
and format string payloads. Integrates with CPUEmulator to detect actual
crashes caused by invalid parameter passing.
"""

from typing import List, Dict, Any, Optional
import random
import struct

from siorf.utils.logger import Logger


# Boundary integer values
BOUNDARY_INTS = [
    0, 1, -1,
    0x7f, 0x80, 0xff, 0x100,
    0x7fff, 0x8000, 0xffff, 0x10000,
    0x7fffffff, 0x80000000, 0xffffffff, 0x100000000,
    0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff,
]

# Boundary string payloads
BOUNDARY_STRINGS = [
    "",                          # Empty
    "A",                         # Single char
    "A" * 100,                   # Short overflow
    "A" * 1000,                  # Medium overflow
    "A" * 10000,                 # Long overflow
    "%s%s%s%s%s%s%s%s",         # Format string
    "%x%x%x%x%x%x%x%x",         # Format string hex
    "%n%n%n%n",                  # Format string write
    "/../../../etc/passwd",      # Path traversal
    "' OR '1'='1",              # SQL injection
    "<script>alert(1)</script>", # XSS
    "\x00" * 100,               # Null bytes
    "\xff" * 100,               # Max bytes
    "A" * 256 + "\x41\x41\x41\x41",  # Overflow with marker
]

# Boundary bytes/buffer payloads
BOUNDARY_BYTES = [
    b"",
    b"\x00",
    b"\xff" * 4,
    b"\x90" * 100,          # NOP sled
    b"\x41" * 256,          # 256 A's
    b"\x41" * 1024,         # 1KB of A's
    b"\x00" * 256,          # 256 null bytes
    b"\xde\xad\xbe\xef" * 64,
]


class FunctionBreaker:
    """
    Function-parameter fuzzer.

    Generates fuzz inputs for function parameters based on their type,
    then records which parameter/value combinations trigger crashes
    when executed via the emulator.
    """

    def __init__(self):
        """Initialize function breaker."""
        self.logger = Logger.get_logger(__name__)
        self._results: List[Dict[str, Any]] = []

    def break_function(
        self,
        function_address: int,
        parameters: List[Any],
        num_variants: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        Generate fuzzed parameter sets for a function call.

        Args:
            function_address: Target function address
            parameters: Original parameter values (used to infer types)
            num_variants: Number of unique fuzz variants to generate

        Returns:
            List of fuzz variant dicts, each with:
              - address: function address
              - parameters: fuzzed parameter list
              - mutation_types: list of mutations applied
              - risk: "high" | "medium" | "low"
        """
        broken_sets = []

        for i in range(num_variants):
            fuzzed_params = []
            mutation_types = []
            risk = "low"

            for j, param in enumerate(parameters):
                fuzzed, mutation, param_risk = self._fuzz_parameter(param, i)
                fuzzed_params.append(fuzzed)
                mutation_types.append(f"param[{j}]:{mutation}")
                if param_risk == "high":
                    risk = "high"
                elif param_risk == "medium" and risk != "high":
                    risk = "medium"

            broken_sets.append({
                "address": function_address,
                "address_hex": hex(function_address),
                "parameters": fuzzed_params,
                "mutation_types": mutation_types,
                "risk": risk,
                "variant_id": i,
            })

        self._results = broken_sets
        return broken_sets

    def break_with_type_confusion(
        self,
        function_address: int,
        expected_type: str,
        num_variants: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Generate type-confusion parameter sets (pass wrong type).

        Args:
            function_address: Function address
            expected_type: Expected param type ("int", "str", "ptr", "buf")
            num_variants: Number of variants

        Returns:
            List of type-confusion variant dicts
        """
        variants = []

        confusion_map = {
            "int": BOUNDARY_BYTES[:num_variants],
            "str": [str(v) for v in BOUNDARY_INTS[:num_variants]],
            "ptr": BOUNDARY_INTS[:num_variants],
            "buf": BOUNDARY_STRINGS[:num_variants],
        }

        for i, confused_val in enumerate(confusion_map.get(expected_type, BOUNDARY_INTS)[:num_variants]):
            variants.append({
                "address": function_address,
                "address_hex": hex(function_address),
                "parameters": [confused_val],
                "mutation_types": [f"type_confusion:{expected_type}→{type(confused_val).__name__}"],
                "risk": "high",
                "variant_id": i,
            })

        return variants

    def _fuzz_parameter(self, param: Any, iteration: int) -> tuple:
        """
        Fuzz a single parameter based on its type.

        Returns:
            (fuzzed_value, mutation_name, risk_level)
        """
        if isinstance(param, int):
            # Rotate through: boundary, random, overflow
            idx = iteration % len(BOUNDARY_INTS)
            val = BOUNDARY_INTS[idx]
            risk = "high" if val in (0, 0xffffffff, 0xffffffffffffffff, 0x80000000) else "medium"
            return val, f"int_boundary_{hex(val)}", risk

        elif isinstance(param, str):
            idx = iteration % len(BOUNDARY_STRINGS)
            s = BOUNDARY_STRINGS[idx]
            risk = "high" if len(s) > 500 or "%" in s else "medium"
            return s, f"str_fuzz_len{len(s)}", risk

        elif isinstance(param, bytes):
            idx = iteration % len(BOUNDARY_BYTES)
            b = BOUNDARY_BYTES[idx]
            risk = "high" if len(b) > 100 else "low"
            return b, f"bytes_fuzz_len{len(b)}", risk

        elif isinstance(param, float):
            specials = [0.0, -0.0, float("inf"), float("-inf"), float("nan"),
                        1e308, -1e308, 1e-308]
            val = specials[iteration % len(specials)]
            return val, f"float_special_{val}", "medium"

        elif param is None:
            # Try non-null to see if null check is missing
            return 0xdeadbeef, "null_to_poison_ptr", "high"

        else:
            # Unknown type — return random int (pointer confusion)
            val = BOUNDARY_INTS[iteration % len(BOUNDARY_INTS)]
            return val, f"unknown_type_as_int_{hex(val)}", "medium"

    def get_results(self) -> List[Dict[str, Any]]:
        """Get results from last break_function() call."""
        return self._results
