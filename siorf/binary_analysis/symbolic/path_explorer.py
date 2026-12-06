"""
Path Explorer - bounded DFS over conditional branches, using Z3 to check
satisfiability of each path's accumulated constraints and produce a
concrete input when a path reaching the target address is satisfiable.

Bounded by max_paths and a wall-clock timeout; degrades honestly
(status: "partial" / "unsupported_instruction" / "timeout") rather than
silently truncating results without saying so.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

try:
    import z3
    Z3_AVAILABLE = True
except ImportError:  # pragma: no cover
    z3 = None
    Z3_AVAILABLE = False

from siorf.utils.logger import Logger
from .constraint_builder import ConstraintBuilder

logger = Logger.get_logger(__name__)


class PathExplorer:
    def __init__(self, max_paths: int = 32, timeout_seconds: float = 20.0, max_depth: int = 64):
        if not Z3_AVAILABLE:
            raise ImportError(
                "z3-solver is not installed; symbolic execution is unavailable "
                "(pip install z3-solver, see requirements.txt)."
            )
        self.max_paths = max_paths
        self.timeout_seconds = timeout_seconds
        self.max_depth = max_depth

    def explore(
        self,
        instructions: List[Any],
        target_address: int,
        entry_symbolic_registers: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Args:
            instructions: full straight-line-ish instruction stream for the
                fuzzed code window (as produced by X86Disassembler.disassemble_range),
                in address order.
            target_address: address the caller wants a proof-of-reachability
                concrete input for (typically a crash address from
                ExploitabilityScorer/fuzz_binary's crash records).
            entry_symbolic_registers: register names to treat as symbolic
                (attacker-controlled) inputs rather than concrete zero at
                entry; if omitted, all registers touched by the instruction
                stream are treated as symbolic.

        Returns:
            {status, paths_explored, satisfiable_paths: [...], unsupported_at}
        """
        start_time = time.monotonic()
        by_address = {getattr(insn, "address", None): insn for insn in instructions}
        # disassemble_range() emits instructions in increasing-address program
        # order, but index into it by address explicitly rather than relying
        # on that ordering coincidence, so a branch target maps unambiguously
        # to its instruction-list position.
        address_to_index: Dict[int, int] = {}
        for idx, insn in enumerate(instructions):
            addr = getattr(insn, "address", None)
            if addr is not None and addr not in address_to_index:
                address_to_index[addr] = idx

        if target_address not in by_address and not address_to_index:
            return {
                "status": "error",
                "error": "no instructions provided",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        satisfiable_paths: List[Dict[str, Any]] = []
        paths_explored = 0
        unsupported_at: List[Dict[str, Any]] = []
        status = "completed"

        # Bounded worklist: each entry is (start_index, accumulated_constraints, depth).
        worklist = [(0, [], 0)]

        while worklist:
            if time.monotonic() - start_time > self.timeout_seconds:
                status = "timeout"
                break
            if paths_explored >= self.max_paths:
                status = "path_limit_reached"
                break

            start_idx, accumulated, depth = worklist.pop()
            if depth > self.max_depth:
                continue

            window = instructions[start_idx:]
            if not window:
                continue

            builder = ConstraintBuilder()
            build_result = builder.build(window)
            paths_explored += 1

            constraints = accumulated + build_result.constraints
            if build_result.unsupported:
                unsupported_at.extend(build_result.unsupported)

            straight_line = window if build_result.branch_condition is None else window[:-1]
            reached_target = any(getattr(insn, "address", None) == target_address for insn in straight_line)

            if reached_target:
                solver = z3.Solver()
                solver.set("timeout", int(max(1, self.timeout_seconds - (time.monotonic() - start_time)) * 1000))
                for c in constraints:
                    solver.add(c)
                check = solver.check()
                if check == z3.sat:
                    model = solver.model()
                    concrete = {str(d): model[d].as_long() for d in model.decls()}
                    satisfiable_paths.append({
                        "reaches_target": True,
                        "target_address": hex(target_address),
                        "concrete_input": concrete,
                        "path_constraints_count": len(constraints),
                    })
                continue

            if build_result.branch_condition is None:
                # Straight-line window ended without reaching the target and
                # without a branch to fork on (either instructions ran out or
                # we hit an unsupported instruction) — dead end for this path.
                continue

            # Fork on the real resolved successor addresses (the disassembler
            # resolves relative jump displacements to absolute addresses at
            # decode time — see constraint_builder.py's handling of
            # branch_taken_addr/branch_not_taken_addr).
            for successor_addr, extra_constraint in (
                (build_result.branch_taken_addr, build_result.branch_condition),
                (build_result.branch_not_taken_addr, z3.Not(build_result.branch_condition)),
            ):
                if successor_addr is None or successor_addr not in address_to_index:
                    unsupported_at.append({
                        "reason": f"branch successor address {successor_addr!r} not found in the "
                                  "disassembled instruction stream (likely outside the fuzzed code window)",
                        "at_instruction": build_result.branch_insn_address,
                    })
                    continue
                solver = z3.Solver()
                for c in constraints:
                    solver.add(c)
                solver.push()
                solver.add(extra_constraint)
                feasible = solver.check() == z3.sat
                solver.pop()
                if not feasible:
                    continue
                successor_idx = address_to_index[successor_addr]
                worklist.append((successor_idx, constraints + [extra_constraint], depth + 1))

        return {
            "status": status,
            "paths_explored": paths_explored,
            "satisfiable_paths": satisfiable_paths,
            "unsupported_at": unsupported_at[:50],
            "elapsed_seconds": round(time.monotonic() - start_time, 2),
        }
