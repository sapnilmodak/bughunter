"""
Minimal Dalvik bytecode walker.

This is NOT a full Dalvik VM or disassembler. It decodes just enough of the
instruction stream (opcode + fixed-format operand layout) to:
  1. walk every instruction in a method body without desyncing, and
  2. recognise `invoke-virtual` / `invoke-virtual-range` call sites and
     `const-string` / `const-string/jumbo` register loads.

That is sufficient to answer a concrete question with real evidence: "does
this method actually call WebView.addJavascriptInterface, and if so, with
what registers/instruction offset" - which is what
apk_parser.APKParser._find_webview_bridge_calls uses it for.

Every opcode's instruction length (in 16-bit code units) is fixed by the
DEX instruction-format spec, so even opcodes we don't semantically decode
can be skipped correctly. If we hit a code unit we cannot map to a known
format, we stop walking that method and the caller marks it as a partial
result rather than guessing - a desynced walk would silently produce wrong
offsets, which is worse than reporting nothing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# opcode -> format name. Source: the public Dalvik Executable (DEX)
# bytecode instruction-format table (e.g. as documented by the Android
# Open Source Project / reproduced in dexlib2's Opcode.java). Formats we
# don't need to interpret semantically still need their correct unit
# length so the walker can skip them.
OPCODE_FORMAT: Dict[int, str] = {}


def _fill(start: int, end: int, fmt: str) -> None:
    for op in range(start, end + 1):
        OPCODE_FORMAT[op] = fmt


OPCODE_FORMAT[0x00] = "10x"  # nop
OPCODE_FORMAT[0x01] = "12x"  # move
OPCODE_FORMAT[0x02] = "22x"  # move/from16
OPCODE_FORMAT[0x03] = "32x"  # move/16
OPCODE_FORMAT[0x04] = "12x"  # move-wide
OPCODE_FORMAT[0x05] = "22x"  # move-wide/from16
OPCODE_FORMAT[0x06] = "32x"  # move-wide/16
OPCODE_FORMAT[0x07] = "12x"  # move-object
OPCODE_FORMAT[0x08] = "22x"  # move-object/from16
OPCODE_FORMAT[0x09] = "32x"  # move-object/16
OPCODE_FORMAT[0x0a] = "11x"  # move-result
OPCODE_FORMAT[0x0b] = "11x"  # move-result-wide
OPCODE_FORMAT[0x0c] = "11x"  # move-result-object
OPCODE_FORMAT[0x0d] = "11x"  # move-exception
OPCODE_FORMAT[0x0e] = "10x"  # return-void
OPCODE_FORMAT[0x0f] = "11x"  # return
OPCODE_FORMAT[0x10] = "11x"  # return-wide
OPCODE_FORMAT[0x11] = "11x"  # return-object
OPCODE_FORMAT[0x12] = "11n"  # const/4
OPCODE_FORMAT[0x13] = "21s"  # const/16
OPCODE_FORMAT[0x14] = "31i"  # const
OPCODE_FORMAT[0x15] = "21h"  # const/high16
OPCODE_FORMAT[0x16] = "21s"  # const-wide/16
OPCODE_FORMAT[0x17] = "31i"  # const-wide/32
OPCODE_FORMAT[0x18] = "51l"  # const-wide
OPCODE_FORMAT[0x19] = "21h"  # const-wide/high16
OPCODE_FORMAT[0x1a] = "21c"  # const-string
OPCODE_FORMAT[0x1b] = "31c"  # const-string/jumbo
OPCODE_FORMAT[0x1c] = "21c"  # const-class
OPCODE_FORMAT[0x1d] = "11x"  # monitor-enter
OPCODE_FORMAT[0x1e] = "11x"  # monitor-exit
OPCODE_FORMAT[0x1f] = "21c"  # check-cast
OPCODE_FORMAT[0x20] = "22c"  # instance-of
OPCODE_FORMAT[0x21] = "12x"  # array-length
OPCODE_FORMAT[0x22] = "21c"  # new-instance
OPCODE_FORMAT[0x23] = "22c"  # new-array
OPCODE_FORMAT[0x24] = "35c"  # filled-new-array
OPCODE_FORMAT[0x25] = "3rc"  # filled-new-array-range
OPCODE_FORMAT[0x26] = "31t"  # fill-array-data
OPCODE_FORMAT[0x27] = "11x"  # throw
OPCODE_FORMAT[0x28] = "10t"  # goto
OPCODE_FORMAT[0x29] = "20t"  # goto/16
OPCODE_FORMAT[0x2a] = "30t"  # goto/32
OPCODE_FORMAT[0x2b] = "31t"  # packed-switch
OPCODE_FORMAT[0x2c] = "31t"  # sparse-switch
_fill(0x2d, 0x31, "23x")  # cmpl-float .. cmp-long
_fill(0x32, 0x37, "22t")  # if-eq .. if-le
_fill(0x38, 0x3d, "21t")  # if-eqz .. if-lez
_fill(0x3e, 0x43, "10x")  # unused
_fill(0x44, 0x51, "23x")  # aget.. / aput..
_fill(0x52, 0x5f, "22c")  # iget.. / iput..
_fill(0x60, 0x6d, "21c")  # sget.. / sput..
_fill(0x6e, 0x72, "35c")  # invoke-virtual, invoke-super, invoke-direct, invoke-static, invoke-interface
OPCODE_FORMAT[0x73] = "10x"  # unused
_fill(0x74, 0x78, "3rc")  # invoke-*-range
_fill(0x79, 0x7a, "10x")  # unused
_fill(0x7b, 0x8f, "12x")  # unary ops (neg-int .. int-to-short)
_fill(0x90, 0xaf, "23x")  # binary ops (add-int .. rem-double)
_fill(0xb0, 0xcf, "12x")  # binary/2addr ops
_fill(0xd0, 0xd7, "22s")  # binary/lit16
_fill(0xd8, 0xe2, "22b")  # binary/lit8
_fill(0xe3, 0xf9, "10x")  # unused / odexed quickened opcodes (device-specific)
_fill(0xfa, 0xfb, "45cc")  # invoke-polymorphic / invoke-polymorphic-range (approx length handled below)
_fill(0xfc, 0xfd, "35c")  # invoke-custom / invoke-custom-range (approx)
_fill(0xfe, 0xff, "21c")  # const-method-handle / const-method-type (approx)

# Unit length (16-bit code units) per format.
FORMAT_UNITS: Dict[str, int] = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "21c": 2, "21h": 2, "21s": 2, "21t": 2,
    "22b": 2, "22c": 2, "22s": 2, "22t": 2, "22x": 2, "23x": 2,
    "30t": 3, "31c": 3, "31i": 3, "31t": 3, "32x": 3, "35c": 3, "3rc": 3,
    "45cc": 4, "4rcc": 4,
    "51l": 5,
}

INVOKE_35C_OPS = {0x6e, 0x6f, 0x70, 0x71, 0x72}
INVOKE_3RC_OPS = {0x74, 0x75, 0x76, 0x77, 0x78}
CONST_STRING_OPS = {0x1a, 0x1b}
CONST_4_OP = 0x12

# packed-switch-payload, sparse-switch-payload, fill-array-data-payload
PAYLOAD_IDENTS = {0x0100, 0x0200, 0x0300}


def _payload_units(insns: bytes, byte_off: int, ident: int) -> Optional[int]:
    """Length of a data payload in 16-bit units, or None when truncated."""
    if byte_off + 4 > len(insns):
        return None
    second = struct.unpack_from("<H", insns, byte_off + 2)[0]
    if ident == 0x0100:
        return second * 2 + 4
    if ident == 0x0200:
        return second * 4 + 2
    if byte_off + 8 > len(insns):
        return None
    count = struct.unpack_from("<I", insns, byte_off + 4)[0]
    return (second * count + 1) // 2 + 4


@dataclass
class DecodedInstruction:
    offset_units: int  # offset from the start of the method's instructions, in 16-bit units
    opcode: int
    fmt: str
    # For invoke-kind: (method_idx, [arg registers in order]).
    invoke_method_idx: Optional[int] = None
    invoke_registers: List[int] = field(default_factory=list)
    # For const-string / const-string/jumbo: (dest register, string_idx).
    const_string_reg: Optional[int] = None
    const_string_idx: Optional[int] = None
    # For const/4: (dest register, signed 4-bit literal - covers the 0/1/2
    # small-int literals WebSettings boolean/mode setters take).
    const4_reg: Optional[int] = None
    const4_value: Optional[int] = None


def decode_method_body(insns: bytes) -> "tuple[List[DecodedInstruction], bool]":
    """Walk one method's instruction stream (the `insns` array of a DEX
    code_item, already sliced to insns_size * 2 bytes).

    Returns (instructions, fully_decoded). fully_decoded is False if an
    unrecognised opcode was hit before the end of the stream - the caller
    must treat anything after the last returned instruction as unknown,
    not assume absence of a call site there.
    """
    instructions: List[DecodedInstruction] = []
    cursor = 0
    unit_count = len(insns) // 2
    while cursor < unit_count:
        byte_off = cursor * 2
        if byte_off + 2 > len(insns):
            return instructions, False
        unit0 = struct.unpack_from("<H", insns, byte_off)[0]
        opcode = unit0 & 0xFF
        if unit0 in PAYLOAD_IDENTS:
            # Switch / array data embedded in the instruction stream. It is not
            # code; walking into it would invent instructions.
            skip = _payload_units(insns, byte_off, unit0)
            if skip is None or cursor + skip > unit_count:
                return instructions, False
            cursor += skip
            continue
        fmt = OPCODE_FORMAT.get(opcode)
        if fmt is None:
            return instructions, False
        length = FORMAT_UNITS.get(fmt)
        if length is None or cursor + length > unit_count:
            return instructions, False

        decoded = DecodedInstruction(offset_units=cursor, opcode=opcode, fmt=fmt)

        if opcode in INVOKE_35C_OPS and fmt == "35c":
            # unit0 high byte: high nibble = A (arg count), low nibble = G
            a = (unit0 >> 12) & 0xF
            g = (unit0 >> 8) & 0xF
            method_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
            unit2 = struct.unpack_from("<H", insns, byte_off + 4)[0]
            c = unit2 & 0xF
            d = (unit2 >> 4) & 0xF
            e = (unit2 >> 8) & 0xF
            f = (unit2 >> 12) & 0xF
            regs = [c, d, e, f, g][:a]
            decoded.invoke_method_idx = method_idx
            decoded.invoke_registers = regs
        elif opcode in INVOKE_3RC_OPS and fmt == "3rc":
            aa = (unit0 >> 8) & 0xFF
            method_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
            first_reg = struct.unpack_from("<H", insns, byte_off + 4)[0]
            decoded.invoke_method_idx = method_idx
            decoded.invoke_registers = list(range(first_reg, first_reg + aa))
        elif opcode in CONST_STRING_OPS:
            dest_reg = (unit0 >> 8) & 0xFF
            if fmt == "21c":
                string_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
            else:  # 31c: 32-bit string index across two more units
                string_idx = struct.unpack_from("<I", insns, byte_off + 2)[0]
            decoded.const_string_reg = dest_reg
            decoded.const_string_idx = string_idx
        elif opcode == CONST_4_OP:
            # 11n: "B|A|op" - A (dest reg) in bits 8-11, B (signed 4-bit literal) in bits 12-15.
            dest_reg = (unit0 >> 8) & 0xF
            raw = (unit0 >> 12) & 0xF
            value = raw - 16 if raw >= 8 else raw
            decoded.const4_reg = dest_reg
            decoded.const4_value = value

        instructions.append(decoded)
        cursor += length

    return instructions, True
