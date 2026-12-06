"""FunctionAnalyzer fallbacks when prologues / CALL targets do not match."""

from siorf.binary_analysis.models import Instruction
from siorf.binary_analysis.static_analyzer.function_analyzer import FunctionAnalyzer


def _inst(addr: int, mnemonic: str, ops: list | None = None, length: int = 1) -> Instruction:
    return Instruction(
        address=addr,
        bytes=b"\x00" * length,
        mnemonic=mnemonic,
        operands=ops or [],
        length=length,
        prefixes=[],
    )


def test_whole_text_fallback_when_no_prologue_or_call():
    """No RET / prologue — still emit one coarse function for the stream."""
    ins = [
        _inst(0x1000, "NOP"),
        _inst(0x1001, "NOP"),
        _inst(0x1002, "ADD", ["R0", "R1", "R2"]),
    ]
    fa = FunctionAnalyzer(architecture="arm64")
    out = fa.find_functions(ins)
    assert len(out) == 1
    assert out[0].address == 0x1000
    assert out[0].name in ("sub_1000", "sub_1000_text")


def test_arm_style_return_ends_chunk():
    ins = [
        _inst(0x2000, "STP", ["X29", "X30", "[SP, #-16]!"]),
        _inst(0x2004, "MOV", ["X29", "SP"]),
        _inst(0x2008, "NOP"),
        _inst(0x200C, "RET"),
    ]
    fa = FunctionAnalyzer(architecture="arm64")
    out = fa.find_functions(ins)
    assert len(out) >= 1
    assert any(f.address == 0x2000 for f in out)
