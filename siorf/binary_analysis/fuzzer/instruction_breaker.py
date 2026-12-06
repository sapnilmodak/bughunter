"""
Instruction Breaker - Real Instruction-Level Mutation for Crash Discovery

Mutates instruction operands in compiled binary code to find:
- Integer overflow/underflow in CMP/arithmetic
- Branch condition inversions (forcing all code paths)
- Memory operand corruption (OOB reads/writes)
- NOP substitution to skip security checks
"""

from typing import List, Dict, Any, Optional, Tuple
import copy
import struct
import random

from siorf.utils.logger import Logger
from siorf.binary_analysis.models import Instruction


# Interesting immediate values for operand replacement
INTERESTING_OPERAND_VALUES = [
    0, 1, -1, 127, 128, 255, 256,
    0x7fff, 0x8000, 0xffff,
    0x7fffffff, 0x80000000, 0xffffffff,
    0x7fffffffffffffff, 0xffffffffffffffff,
]


class InstructionBreaker:
    """
    Break instructions for vulnerability discovery.

    Produces mutated variants of individual instructions:
    - CMP: Replace comparand with boundary values to change branch outcomes
    - JMP/conditional jumps: Invert, force-taken, force-not-taken
    - ADD/SUB/MUL: Replace operands with overflow-triggering values
    - MOV: Replace source with poison values
    - NOP: Insert before security checks
    """

    def __init__(self):
        """Initialize instruction breaker."""
        self.logger = Logger.get_logger(__name__)

    def break_instruction(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """
        Generate mutated variants of an instruction.

        Args:
            instruction: Source instruction

        Returns:
            List of mutation descriptors, each with:
              - type: mutation type
              - original: original instruction description
              - mutated: mutated instruction description
              - bytes: raw bytes of patched instruction (if computable)
              - rationale: why this mutation is interesting
        """
        variants = []
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper().strip()

        if mnemonic == "CMP":
            variants.extend(self._break_cmp(instruction))
        elif mnemonic in ("JZ", "JE", "JNZ", "JNE", "JG", "JGE", "JL", "JLE",
                          "JA", "JAE", "JB", "JBE", "JS", "JNS", "JP", "JO"):
            variants.extend(self._break_jump(instruction))
        elif mnemonic in ("ADD", "SUB", "MUL", "IMUL", "DIV", "IDIV"):
            variants.extend(self._break_arithmetic(instruction))
        elif mnemonic in ("MOV", "MOVZX", "MOVSX", "LEA"):
            variants.extend(self._break_mov(instruction))
        elif mnemonic in ("CALL", "JMP"):
            variants.extend(self._break_call(instruction))
        else:
            variants.extend(self._nop_substitution(instruction))

        return variants

    def break_all(self, instructions: List[Instruction]) -> List[Dict[str, Any]]:
        """Generate mutations for a list of instructions."""
        all_variants = []
        for instr in instructions:
            variants = self.break_instruction(instr)
            for v in variants:
                v["source_address"] = hex(getattr(instr, "address", 0))
            all_variants.extend(variants)
        return all_variants

    # ─── Specific Breakers ───────────────────────────────────────────────────

    def _break_cmp(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """
        Mutate CMP instruction operands with boundary values.

        CMP is often a guard before bounds checking or auth logic.
        Replacing comparand can bypass checks or trigger overflow.
        """
        variants = []
        addr = hex(getattr(instruction, "address", 0))
        op_str = getattr(instruction, "op_str", "")

        for val in INTERESTING_OPERAND_VALUES[:8]:
            variants.append({
                "type": "cmp_operand_replace",
                "address": addr,
                "original": f"cmp {op_str}",
                "mutated": f"cmp <reg>, {hex(val) if val >= 0 else val}",
                "bytes": None,
                "rationale": f"Replace comparand with boundary value {hex(val) if val >= 0 else val} to flip branch condition"
            })

        # Also: replace with self (cmp rax, rax → always zero flag set)
        parts = op_str.split(",")
        if len(parts) >= 1:
            reg = parts[0].strip()
            variants.append({
                "type": "cmp_self",
                "address": addr,
                "original": f"cmp {op_str}",
                "mutated": f"cmp {reg}, {reg}",
                "bytes": None,
                "rationale": "CMP register with itself → ZF=1 always (forces equality branch)"
            })

        return variants

    def _break_jump(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """
        Mutate conditional jumps — invert, force-taken, force-not-taken, replace with JMP.

        This covers forced path coverage without needing to know program state.
        """
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper()
        op_str = getattr(instruction, "op_str", "")
        addr = hex(getattr(instruction, "address", 0))
        raw = getattr(instruction, "bytes", None) or b""

        # Inversion map for conditional jumps
        invert_map = {
            "JZ": "JNZ", "JE": "JNE", "JNZ": "JZ", "JNE": "JE",
            "JG": "JLE", "JGE": "JL", "JL": "JGE", "JLE": "JG",
            "JA": "JBE", "JAE": "JB", "JB": "JAE", "JBE": "JA",
            "JS": "JNS", "JNS": "JS", "JP": "JNP", "JO": "JNO",
        }

        variants = [
            {
                "type": "jump_invert",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"{invert_map.get(mnemonic, 'JMP')} {op_str}",
                "bytes": self._patch_jump_opcode(raw, mnemonic, "invert"),
                "rationale": "Invert branch condition — execute normally-skipped code path"
            },
            {
                "type": "jump_force_taken",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"JMP {op_str}",
                "bytes": self._patch_jump_opcode(raw, mnemonic, "force_taken"),
                "rationale": "Replace with unconditional JMP — always take this branch"
            },
            {
                "type": "jump_force_not_taken",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"NOP x{len(raw) if raw else 2}",
                "bytes": b"\x90" * max(2, len(raw) if raw else 2),
                "rationale": "NOP out jump — never take this branch"
            },
        ]
        return variants

    def _break_arithmetic(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """
        Mutate arithmetic instruction operands to trigger overflow/underflow/div-by-zero.
        """
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper()
        op_str = getattr(instruction, "op_str", "")
        addr = hex(getattr(instruction, "address", 0))
        variants = []

        # Overflow values
        for val in [0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0xffffffffffffffff]:
            variants.append({
                "type": f"{mnemonic.lower()}_overflow",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"{mnemonic} <dst>, {hex(val)}",
                "bytes": None,
                "rationale": f"Replace operand with {hex(val)} to trigger integer overflow/underflow"
            })

        # Division by zero
        if mnemonic in ("DIV", "IDIV"):
            variants.append({
                "type": "div_by_zero",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"{mnemonic} 0",
                "bytes": None,
                "rationale": "Division by zero — triggers SIGFPE / #DE exception"
            })

        return variants

    def _break_mov(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """Replace MOV source with poison values."""
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper()
        op_str = getattr(instruction, "op_str", "")
        addr = hex(getattr(instruction, "address", 0))
        variants = []

        for val in [0, 0xdeadbeef, 0x4141414141414141, 0xffffffffffffffff]:
            variants.append({
                "type": "mov_poison",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"{mnemonic} <dst>, {hex(val)}",
                "bytes": None,
                "rationale": f"Replace MOV source with poison value {hex(val)} to corrupt subsequent operations"
            })

        return variants

    def _break_call(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """Replace CALL target or NOP out call."""
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper()
        op_str = getattr(instruction, "op_str", "")
        addr = hex(getattr(instruction, "address", 0))
        raw = getattr(instruction, "bytes", None) or b""

        return [
            {
                "type": "call_nop",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": f"NOP x{len(raw) if raw else 5}",
                "bytes": b"\x90" * max(5, len(raw) if raw else 5),
                "rationale": "NOP out CALL — skip function entirely (bypass auth/checks)"
            },
            {
                "type": "call_ret_patch",
                "address": addr,
                "original": f"{mnemonic} {op_str}",
                "mutated": "MOV rax, 0; RET (stub function to return 0/success)",
                "bytes": None,
                "rationale": "Stub called function to always succeed/return 0"
            }
        ]

    def _nop_substitution(self, instruction: Instruction) -> List[Dict[str, Any]]:
        """Generic: NOP out instruction."""
        mnemonic = (getattr(instruction, "mnemonic", "") or "").upper()
        op_str = getattr(instruction, "op_str", "")
        addr = hex(getattr(instruction, "address", 0))
        raw = getattr(instruction, "bytes", None) or b""
        size = len(raw) if raw else 1

        return [{
            "type": "nop_substitution",
            "address": addr,
            "original": f"{mnemonic} {op_str}",
            "mutated": f"NOP x{size}",
            "bytes": b"\x90" * size,
            "rationale": f"NOP out {mnemonic} instruction — skip its effect entirely"
        }]

    def _patch_jump_opcode(self, raw: bytes, mnemonic: str, mode: str) -> Optional[bytes]:
        """Attempt to patch jump opcode bytes."""
        if not raw:
            return None
        try:
            if mode == "force_taken":
                if len(raw) == 2:  # Short conditional jump (JZ/JNZ etc.)
                    return b"\xeb" + raw[1:2]  # JMP rel8
                elif len(raw) == 6:  # Near conditional jump
                    return b"\xe9" + raw[2:]  # JMP rel32
            elif mode == "force_not_taken":
                return b"\x90" * len(raw)  # NOP sled
            # invert: just return raw (would need opcode lookup table)
        except Exception:
            pass
        return None

