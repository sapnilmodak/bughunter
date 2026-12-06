"""A large code section must disassemble in time proportional to the instructions asked for, with the same result as decoding from the full buffer."""
import random
import time

import pytest

from siorf.binary_analysis.disassembler.arm_disassembler import ARMDisassembler
from siorf.binary_analysis.disassembler.x86_disassembler import X86Disassembler

DECODERS = [("x64", lambda: X86Disassembler(is_64bit=True)), ("x86", lambda: X86Disassembler(is_64bit=False)),
            ("arm64", lambda: ARMDisassembler(is_arm64=True)), ("arm", lambda: ARMDisassembler(is_arm64=False))]


def from_full_buffer(decoder, data, step):
    """The straightforward decoding the range method must agree with: each instruction sees everything that follows it."""
    out, offset = [], 0
    while offset < len(data):
        try:
            ins = decoder.disassemble(data[offset:], offset)
        except Exception:                                    # an undecodable position is skipped
            offset += step
            continue
        out.append((ins.address, ins.mnemonic, ins.length))
        offset += ins.length
    return out


@pytest.mark.parametrize("name, make", DECODERS)
def test_range_matches_full_buffer_decoding(name, make):
    data = random.Random(7).randbytes(40_000)
    got = [(i.address, i.mnemonic, i.length) for i in make().disassemble_range(data, start_address=0)]
    step = {"x64": 1, "x86": 1, "arm64": 4, "arm": 2}[name]
    assert got == from_full_buffer(make(), data, step)


@pytest.mark.parametrize("name, make", DECODERS)
def test_large_section_is_not_copied_for_every_instruction(name, make):
    data = random.Random(11).randbytes(32 * 1024 * 1024)
    started = time.perf_counter()
    got = make().disassemble_range(data, start_address=0x1000, max_instructions=20_000)
    elapsed = time.perf_counter() - started
    assert len(got) == 20_000
    assert elapsed < 20, f"{name}: {elapsed:.1f}s for 20000 instructions of a 32 MB section"     # copying the tail each time needs hundreds of seconds
