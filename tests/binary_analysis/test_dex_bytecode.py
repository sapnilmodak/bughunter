"""Unit tests for the Dalvik bytecode walker (dex_bytecode.py).

These hand-build raw instruction-unit streams per the DEX instruction
format spec, independent of any full .dex file, to verify the opcode
decode logic itself (register/operand extraction, unit-length skipping).
"""
import struct

from siorf.binary_analysis.parsers import dex_bytecode


def units(*values):
    return b"".join(struct.pack("<H", v) for v in values)


def test_const_string_21c_decodes_register_and_string_index():
    # const-string v1, string@0x0042  ->  op=0x1a, AA=1 (dest reg), BBBB=0x0042
    insns = units((1 << 8) | 0x1A, 0x0042)
    instructions, fully_decoded = dex_bytecode.decode_method_body(insns)
    assert fully_decoded is True
    assert len(instructions) == 1
    assert instructions[0].const_string_reg == 1
    assert instructions[0].const_string_idx == 0x0042


def test_invoke_virtual_35c_decodes_registers_in_order():
    # invoke-virtual {v0, v2, v1}, method@0x0010
    # A=3 (arg count), G=0 (5th arg reg, unused when A<5)
    # unit0: op=0x6e, high byte = A<<4|G = 0x30
    # unit1: BBBB = 0x0010 (method_ids index)
    # unit2: F|E|D|C -> C=v0, D=v2, E=v1, F=0
    a, g = 3, 0
    unit0 = ((a << 4) | g) << 8 | 0x6E
    method_idx = 0x0010
    c, d, e, f = 0, 2, 1, 0
    unit2 = (f << 12) | (e << 8) | (d << 4) | c
    insns = units(unit0, method_idx, unit2)

    instructions, fully_decoded = dex_bytecode.decode_method_body(insns)
    assert fully_decoded is True
    assert len(instructions) == 1
    decoded = instructions[0]
    assert decoded.opcode == 0x6E
    assert decoded.invoke_method_idx == method_idx
    # args in call order: this(C)=v0, obj(D)=v2, name(E)=v1
    assert decoded.invoke_registers == [0, 2, 1]


def test_invoke_virtual_range_3rc_decodes_consecutive_registers():
    # invoke-virtual/range {v5..v7}, method@0x0020
    aa, method_idx, first_reg = 3, 0x0020, 5
    unit0 = (aa << 8) | 0x74
    insns = units(unit0, method_idx, first_reg)

    instructions, fully_decoded = dex_bytecode.decode_method_body(insns)
    assert fully_decoded is True
    decoded = instructions[0]
    assert decoded.invoke_method_idx == method_idx
    assert decoded.invoke_registers == [5, 6, 7]


def test_realistic_method_body_finds_call_after_const_string():
    """ const-string v1, "bridge"(@7) ; invoke-virtual {v0,v2,v1}, WebView.addJavascriptInterface@3 ; return-void """
    const_string = units((1 << 8) | 0x1A, 7)
    a, g, method_idx, c, d, e, f = 3, 0, 3, 0, 2, 1, 0
    unit0 = ((a << 4) | g) << 8 | 0x6E
    unit2 = (f << 12) | (e << 8) | (d << 4) | c
    invoke = units(unit0, method_idx, unit2)
    ret = units(0x0E)
    insns = const_string + invoke + ret

    instructions, fully_decoded = dex_bytecode.decode_method_body(insns)
    assert fully_decoded is True
    assert len(instructions) == 3
    assert instructions[0].const_string_idx == 7
    assert instructions[1].invoke_method_idx == 3
    assert instructions[1].offset_units == 2  # const-string is 2 units (21c)
    assert instructions[2].opcode == 0x0E


def test_unknown_opcode_stops_decoding_instead_of_desyncing(monkeypatch):
    # Every byte 0x00-0xff is mapped in OPCODE_FORMAT (even "unused" slots are
    # 1-unit placeholders, matching real Dalvik), so this path can't occur on
    # real bytecode - verify it by removing one mapping and confirming the
    # walker stops instead of guessing a length and desyncing.
    monkeypatch.delitem(dex_bytecode.OPCODE_FORMAT, 0x01)
    move_op = units((1 << 12 | 0 << 8) | 0x01)
    ret = units(0x0E)
    instructions, fully_decoded = dex_bytecode.decode_method_body(move_op + ret)
    assert fully_decoded is False
    assert instructions == []  # stopped before the unknown opcode, nothing after it is trusted


def test_empty_method_body_decodes_to_nothing():
    instructions, fully_decoded = dex_bytecode.decode_method_body(b"")
    assert instructions == []
    assert fully_decoded is True


def test_move_and_binary_ops_do_not_desync_a_real_sized_method():
    # move v0, v1 (12x, 1 unit) ; add-int v0, v0, v1 (23x, 2 units) ; return-void
    move_op = units((1 << 12 | 0 << 8) | 0x01)
    add_op = units((0 << 8) | 0x90, (1 << 8) | 0)  # unit0: vAA=0,op=0x90(add-int) ; unit1: BB=1,CC=0
    ret = units(0x0E)
    insns = move_op + add_op + ret
    instructions, fully_decoded = dex_bytecode.decode_method_body(insns)
    assert fully_decoded is True
    assert len(instructions) == 3
