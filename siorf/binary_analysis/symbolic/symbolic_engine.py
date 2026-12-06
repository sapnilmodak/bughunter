"""
Symbolic Execution Engine - top-level entry point wiring the disassembler,
constraint builder, and path explorer together to answer: "is there a
concrete input that provably reaches this address?"

Deliberately scoped to the same 64KB code window BinaryAnalysisEngine.fuzz_binary
already reads and emulates (see engine.py), so this operates on exactly the
code the fuzzer already explored dynamically — this module adds proof of
reachability for a specific target (typically a crash address), it does not
attempt whole-binary symbolic execution.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

try:
    import z3  # noqa: F401
    Z3_AVAILABLE = True
except ImportError:
    Z3_AVAILABLE = False

from siorf.utils.logger import Logger
from .path_explorer import PathExplorer

logger = Logger.get_logger(__name__)


class SymbolicExecutionEngine:
    """Bounded symbolic execution over a disassembled code window."""

    def __init__(self, max_paths: int = 32, timeout_seconds: float = 20.0, max_depth: int = 64):
        self.max_paths = max_paths
        self.timeout_seconds = timeout_seconds
        self.max_depth = max_depth

    @property
    def available(self) -> bool:
        return Z3_AVAILABLE

    def explore(
        self,
        code_section: bytes,
        target_address: int,
        disassembler: Any,
        base_address: int = 0x400000,
    ) -> Dict[str, Any]:
        """
        Args:
            code_section: raw bytes of the code window (same slice
                fuzz_binary() reads and emulates).
            target_address: address to prove reachability for (typically a
                crash address surfaced by fuzz_binary()'s crash records).
            disassembler: an X86Disassembler or ARMDisassembler instance
                (must expose disassemble_range(data, start_address) ->
                List[Instruction]); ARM constraint translation is not
                implemented in v1 — see the unsupported-instruction path below.
            base_address: address the code window is conceptually loaded at
                (matches the start_addr fuzz_binary()/CPUEmulator use, so
                target_address values from the same fuzzing run line up).

        Returns:
            {status, paths_explored, satisfiable_paths, unsupported_at}
            status is one of: "completed", "path_limit_reached", "timeout",
            "unavailable" (z3 not installed), "error".
        """
        if not Z3_AVAILABLE:
            return {
                "status": "unavailable",
                "error": "z3-solver is not installed; pip install z3-solver (see requirements.txt).",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        if not hasattr(disassembler, "disassemble_range"):
            return {
                "status": "error",
                "error": "unsupported architecture for symbolic execution in v1 (x86/x64 constraint "
                         "translation only; ARM is not yet modeled).",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        try:
            instructions = disassembler.disassemble_range(code_section, start_address=base_address)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Symbolic execution: disassembly failed: %s", exc)
            return {
                "status": "error",
                "error": f"disassembly failed: {exc}",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        if not instructions:
            return {
                "status": "error",
                "error": "no instructions decoded from the supplied code section",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        explorer = PathExplorer(
            max_paths=self.max_paths,
            timeout_seconds=self.timeout_seconds,
            max_depth=self.max_depth,
        )
        return explorer.explore(instructions, target_address)
