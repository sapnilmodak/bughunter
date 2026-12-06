"""
Constraint Builder - translates a straight-line run of disassembled x86/x64
instructions into Z3 bitvector constraints.

Scope (v1, intentionally narrow): arithmetic (add/sub/xor/and/or/inc/dec),
register-to-register and register-immediate moves, comparisons (cmp/test),
and conditional jumps (jz/jnz/je/jne/jg/jl/jge/jle/ja/jb). Anything else
(memory dereferences beyond a simple flat byte array, floating point,
syscalls, calls into unresolved addresses) is reported as unsupported
rather than silently approximated — callers must treat `unsupported`
entries in the return value as a hard stop for that path, not a warning
to ignore. This mirrors the fuzzer's existing behavior of returning
`status: "skipped"` rather than fabricating results for cases it can't
actually emulate.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

try:
    import z3
    Z3_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when z3-solver isn't installed
    z3 = None
    Z3_AVAILABLE = False

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_ARITH_MNEMONICS = {"add", "sub", "xor", "and", "or", "inc", "dec", "neg", "not", "shl", "shr", "sal", "sar"}
_MOV_MNEMONICS = {"mov", "movzx", "movsx", "lea"}
_CMP_MNEMONICS = {"cmp", "test"}
_COND_JUMP_MNEMONICS = {
    "jz", "je", "jnz", "jne", "jg", "jnle", "jl", "jnge",
    "jge", "jnl", "jle", "jng", "ja", "jnbe", "jb", "jnae",
    "jae", "jnb", "jbe", "jna", "js", "jns", "jo", "jno",
}

_REG_WIDTH_64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
_REG_WIDTH_32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}


def _bitwidth_for_register(name: str) -> int:
    n = name.lower()
    if n in _REG_WIDTH_64:
        return 64
    if n in _REG_WIDTH_32:
        return 32
    return 32


def _normalize_register(operand: str) -> Optional[str]:
    op = operand.strip().lower()
    if op in _REG_WIDTH_64 or op in _REG_WIDTH_32:
        return op
    return None


def _parse_immediate(operand: str) -> Optional[int]:
    op = operand.strip()
    try:
        if op.lower().startswith("0x"):
            return int(op, 16)
        return int(op, 0)
    except ValueError:
        return None


class ConstraintBuildResult:
    def __init__(self) -> None:
        self.constraints: List[Any] = []
        self.symbolic_registers: Dict[str, Any] = {}
        self.unsupported: List[Dict[str, Any]] = []
        self.branch_condition: Optional[Any] = None
        self.branch_taken_addr: Optional[int] = None
        self.branch_not_taken_addr: Optional[int] = None
        self.branch_insn_address: Optional[int] = None
        self.branch_insn_length: Optional[int] = None


class ConstraintBuilder:
    """Translates a straight-line instruction run into Z3 constraints."""

    def __init__(self) -> None:
        if not Z3_AVAILABLE:
            raise ImportError(
                "z3-solver is not installed; symbolic execution is unavailable "
                "(pip install z3-solver, see requirements.txt)."
            )
        self._registers: Dict[str, Any] = {}

    def _reg(self, name: str) -> Any:
        name = name.lower()
        if name not in self._registers:
            self._registers[name] = z3.BitVec(name, _bitwidth_for_register(name))
        return self._registers[name]

    def build(self, instructions: List[Any]) -> ConstraintBuildResult:
        """
        Args:
            instructions: List of siorf.binary_analysis.models.Instruction
                (as produced by X86Disassembler.disassemble_range), in
                straight-line execution order up to and including the first
                conditional jump encountered (or the end of the list).

        Returns:
            ConstraintBuildResult with accumulated path constraints and,
            if a conditional jump was reached, the branch condition and
            both successor addresses.
        """
        result = ConstraintBuildResult()
        last_cmp: Optional[Tuple[Any, Any]] = None  # (lhs, rhs) bitvector expressions

        for insn in instructions:
            mnemonic = (getattr(insn, "mnemonic", "") or "").lower()
            operands = list(getattr(insn, "operands", []) or [])

            if mnemonic in _MOV_MNEMONICS:
                self._handle_mov(mnemonic, operands, result)
            elif mnemonic in _ARITH_MNEMONICS:
                self._handle_arith(mnemonic, operands, result)
            elif mnemonic in _CMP_MNEMONICS:
                last_cmp = self._handle_cmp(mnemonic, operands, result)
            elif mnemonic in _COND_JUMP_MNEMONICS:
                if last_cmp is None:
                    result.unsupported.append({
                        "address": getattr(insn, "address", None),
                        "mnemonic": mnemonic,
                        "reason": "conditional jump with no preceding cmp/test in this window",
                    })
                    break
                lhs, rhs = last_cmp
                result.branch_condition = self._condition_for_jump(mnemonic, lhs, rhs)
                result.branch_insn_address = getattr(insn, "address", None)
                result.branch_insn_length = getattr(insn, "length", None)
                # The disassembler resolves relative jump displacements to an
                # absolute address at decode time (see operand_decoder.py's
                # _decode_relative_operand), formatted as hex(abs_addr) —
                # parseable directly as the taken-branch target.
                operands = list(getattr(insn, "operands", []) or [])
                if operands:
                    result.branch_taken_addr = _parse_immediate(operands[0])
                if result.branch_insn_address is not None and result.branch_insn_length is not None:
                    result.branch_not_taken_addr = result.branch_insn_address + result.branch_insn_length
                break
            else:
                result.unsupported.append({
                    "address": getattr(insn, "address", None),
                    "mnemonic": mnemonic,
                    "reason": "instruction class not modeled in v1 (no memory/syscall/FP symbolic modeling)",
                })
                break

        return result

    def _handle_mov(self, mnemonic: str, operands: List[str], result: ConstraintBuildResult) -> None:
        if len(operands) != 2:
            result.unsupported.append({"mnemonic": mnemonic, "reason": "unexpected operand count"})
            return
        dst_reg = _normalize_register(operands[0])
        if dst_reg is None:
            result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported destination operand {operands[0]!r} (memory operands not modeled)"})
            return
        src_reg = _normalize_register(operands[1])
        dst = self._reg(dst_reg)
        if src_reg is not None:
            src = self._reg(src_reg)
            result.constraints.append(dst == z3.SignExt(dst.size() - src.size(), src) if dst.size() > src.size() else dst == src)
        else:
            imm = _parse_immediate(operands[1])
            if imm is None:
                result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported source operand {operands[1]!r} (memory operands not modeled)"})
                return
            result.constraints.append(dst == z3.BitVecVal(imm & ((1 << dst.size()) - 1), dst.size()))

    def _handle_arith(self, mnemonic: str, operands: List[str], result: ConstraintBuildResult) -> None:
        if not operands:
            result.unsupported.append({"mnemonic": mnemonic, "reason": "no operands"})
            return
        dst_reg = _normalize_register(operands[0])
        if dst_reg is None:
            result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported destination operand {operands[0]!r} (memory operands not modeled)"})
            return
        dst = self._reg(dst_reg)

        if mnemonic in ("inc", "dec", "neg", "not"):
            if mnemonic == "inc":
                new_val = dst + 1
            elif mnemonic == "dec":
                new_val = dst - 1
            elif mnemonic == "neg":
                new_val = -dst
            else:
                new_val = ~dst
            result.constraints.append(dst == new_val)
            return

        if len(operands) != 2:
            result.unsupported.append({"mnemonic": mnemonic, "reason": "unexpected operand count"})
            return

        src_reg = _normalize_register(operands[1])
        if src_reg is not None:
            rhs = self._reg(src_reg)
        else:
            imm = _parse_immediate(operands[1])
            if imm is None:
                result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported source operand {operands[1]!r} (memory operands not modeled)"})
                return
            rhs = z3.BitVecVal(imm & ((1 << dst.size()) - 1), dst.size())

        ops = {
            "add": lambda a, b: a + b,
            "sub": lambda a, b: a - b,
            "xor": lambda a, b: a ^ b,
            "and": lambda a, b: a & b,
            "or": lambda a, b: a | b,
            "shl": lambda a, b: a << b,
            "sal": lambda a, b: a << b,
            "shr": lambda a, b: z3.LShR(a, b),
            "sar": lambda a, b: a >> b,
        }
        fn = ops.get(mnemonic)
        if fn is None:
            result.unsupported.append({"mnemonic": mnemonic, "reason": "arithmetic op not modeled"})
            return
        result.constraints.append(dst == fn(dst, rhs))

    def _handle_cmp(self, mnemonic: str, operands: List[str], result: ConstraintBuildResult) -> Optional[Tuple[Any, Any]]:
        if len(operands) != 2:
            result.unsupported.append({"mnemonic": mnemonic, "reason": "unexpected operand count"})
            return None
        lhs_reg = _normalize_register(operands[0])
        if lhs_reg is None:
            result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported left operand {operands[0]!r} (memory operands not modeled)"})
            return None
        lhs = self._reg(lhs_reg)

        rhs_reg = _normalize_register(operands[1])
        if rhs_reg is not None:
            rhs = self._reg(rhs_reg)
        else:
            imm = _parse_immediate(operands[1])
            if imm is None:
                result.unsupported.append({"mnemonic": mnemonic, "reason": f"unsupported right operand {operands[1]!r} (memory operands not modeled)"})
                return None
            rhs = z3.BitVecVal(imm & ((1 << lhs.size()) - 1), lhs.size())

        if mnemonic == "test":
            return (lhs & rhs, z3.BitVecVal(0, lhs.size()))
        return (lhs, rhs)

    def _condition_for_jump(self, mnemonic: str, lhs: Any, rhs: Any) -> Any:
        table = {
            "jz": lhs == rhs, "je": lhs == rhs,
            "jnz": lhs != rhs, "jne": lhs != rhs,
            "jg": lhs > rhs, "jnle": lhs > rhs,
            "jge": lhs >= rhs, "jnl": lhs >= rhs,
            "jl": lhs < rhs, "jnge": lhs < rhs,
            "jle": lhs <= rhs, "jng": lhs <= rhs,
            "ja": z3.UGT(lhs, rhs), "jnbe": z3.UGT(lhs, rhs),
            "jae": z3.UGE(lhs, rhs), "jnb": z3.UGE(lhs, rhs),
            "jb": z3.ULT(lhs, rhs), "jnae": z3.ULT(lhs, rhs),
            "jbe": z3.ULE(lhs, rhs), "jna": z3.ULE(lhs, rhs),
        }
        return table.get(mnemonic, lhs == rhs)
