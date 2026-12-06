"""
Fuzzing Module

Register fuzzing, instruction breaking, function breaking, mutation engine,
and optional AFL++ campaign bridge.
"""

from .register_fuzzer import RegisterFuzzer
from .instruction_breaker import InstructionBreaker
from .function_breaker import FunctionBreaker
from .mutation_engine import MutationEngine
from .afl_bridge import (
    afl_available,
    list_crashes,
    minify_crash,
    minify_crashes,
    parse_fuzzer_stats,
    run_afl_cmin,
    run_afl_tmin,
    run_campaign,
)

__all__ = [
    "RegisterFuzzer",
    "InstructionBreaker",
    "FunctionBreaker",
    "MutationEngine",
    "afl_available",
    "run_campaign",
    "parse_fuzzer_stats",
    "list_crashes",
    "run_afl_cmin",
    "run_afl_tmin",
    "minify_crash",
    "minify_crashes",
]
