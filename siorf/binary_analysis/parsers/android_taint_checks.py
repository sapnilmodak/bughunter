"""
GAP-08: scoped source-to-sink evidence for a narrow, concrete, high-value
pattern - untrusted input (Intent extras/data, Bundle, Uri query params)
reaching a dangerous sink (WebView.loadUrl/loadData/evaluateJavascript,
Runtime.exec, ProcessBuilder, Class.forName) within the SAME method body.

This is explicitly NOT full inter-procedural taint analysis: it only
tracks a value through move-result-object and direct move-object register
copies within one method. A value that passes through a field, an array,
a cross-method call, or a non-trivial transformation (string concat,
Uri.parse(x).toString(), etc.) will not be tracked and will not be
reported - false negatives are the deliberate failure mode here, not
false positives. Every finding names the exact source call, sink call,
and register path found.

Self-contained (own minimal DEX instruction decoder), no import from
apk_parser.py/dex_bytecode.py/android_tls_checks.py, so it can be reviewed
and merged independently of concurrent edits to those files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

_SOURCE_OWNER_NAME_HINTS: Dict[str, set] = {
    "intent": {"getstringextra", "getdata", "getextras", "getcharsequenceextra", "geturiextra"},
    "bundle": {"getstring", "getcharsequence"},
    "uri": {"getqueryparameter", "tostring"},
}

_SINK_OWNER_NAME_HINTS: Dict[str, set] = {
    "webview": {"loadurl", "loaddata", "loaddatawithbaseurl", "evaluatejavascript", "postwebmessage"},
    "runtime": {"exec"},
    "processbuilder": {"<init>", "start", "command"},
    "class": {"fornam", "forname"},
}


def _hinted(owner: str, name: str, table: Dict[str, set]) -> bool:
    owner_l = owner.lower()
    name_l = name.lower()
    for owner_hint, names in table.items():
        if owner_hint in owner_l and name_l in names:
            return True
    return False


def _decode_uleb128(data: bytes, offset: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    cursor = offset
    while cursor < len(data):
        byte = data[cursor]
        cursor += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, cursor


def _class_data_methods(dex_data: bytes, offset: int) -> List[Dict[str, Any]]:
    if offset <= 0 or offset >= len(dex_data):
        return []
    try:
        static_fields_size, cursor = _decode_uleb128(dex_data, offset)
        instance_fields_size, cursor = _decode_uleb128(dex_data, cursor)
        direct_methods_size, cursor = _decode_uleb128(dex_data, cursor)
        virtual_methods_size, cursor = _decode_uleb128(dex_data, cursor)
        for _ in range(min(static_fields_size + instance_fields_size, 4096)):
            _, cursor = _decode_uleb128(dex_data, cursor)
            _, cursor = _decode_uleb128(dex_data, cursor)
        records: List[Dict[str, Any]] = []
        running_idx = 0
        for _ in range(min(direct_methods_size, 8192)):
            diff, cursor = _decode_uleb128(dex_data, cursor)
            _, cursor = _decode_uleb128(dex_data, cursor)
            code_off, cursor = _decode_uleb128(dex_data, cursor)
            running_idx += diff
            records.append({"method_idx": running_idx, "code_off": code_off})
        running_idx = 0
        for _ in range(min(virtual_methods_size, 8192)):
            diff, cursor = _decode_uleb128(dex_data, cursor)
            _, cursor = _decode_uleb128(dex_data, cursor)
            code_off, cursor = _decode_uleb128(dex_data, cursor)
            running_idx += diff
            records.append({"method_idx": running_idx, "code_off": code_off})
        return records
    except Exception:
        return []


@dataclass
class _Insn:
    offset_units: int
    opcode: int
    invoke_method_idx: Optional[int] = None
    invoke_registers: List[int] = field(default_factory=list)
    move_result_reg: Optional[int] = None  # dest register of move-result/-wide/-object
    move_dest: Optional[int] = None  # for move/move-object: dest
    move_src: Optional[int] = None  # for move/move-object: src


_MOVE_RESULT_OPS = {0x0a, 0x0b, 0x0c}
_MOVE_OPS = {0x01, 0x07}  # move, move-object (12x)
_INVOKE_35C = {0x6e, 0x6f, 0x70, 0x71, 0x72}
_INVOKE_3RC = {0x74, 0x75, 0x76, 0x77, 0x78}


def _decode_method(insns: bytes) -> List[_Insn]:
    lengths: Dict[int, int] = {op: 1 for op in range(0x100)}
    for op in (0x02, 0x05, 0x08, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f):
        lengths[op] = 2
    for op in list(range(0x20, 0x24)) + list(range(0x2d, 0x3e)) + list(range(0x44, 0x6e)) + \
              list(range(0x90, 0xb0)) + list(range(0xd0, 0xd8)) + list(range(0xd8, 0xe3)):
        lengths[op] = 2
    for op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x26, 0x2a, 0x2b, 0x2c):
        lengths[op] = 3
    for op in list(range(0x24, 0x27)) + list(range(0x6e, 0x79)):
        lengths[op] = 3
    lengths[0x18] = 5

    out: List[_Insn] = []
    cursor = 0
    unit_count = len(insns) // 2
    while cursor < unit_count:
        byte_off = cursor * 2
        if byte_off + 2 > len(insns):
            break
        unit0 = struct.unpack_from("<H", insns, byte_off)[0]
        opcode = unit0 & 0xFF
        length = lengths.get(opcode, 1)
        if cursor + length > unit_count:
            break
        insn = _Insn(offset_units=cursor, opcode=opcode)

        if opcode in _MOVE_RESULT_OPS:
            insn.move_result_reg = (unit0 >> 8) & 0xFF
        elif opcode in _MOVE_OPS:
            insn.move_dest = (unit0 >> 8) & 0xF
            insn.move_src = (unit0 >> 12) & 0xF
        elif opcode in _INVOKE_35C and byte_off + 6 <= len(insns):
            a = (unit0 >> 12) & 0xF
            g = (unit0 >> 8) & 0xF
            method_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
            unit2 = struct.unpack_from("<H", insns, byte_off + 4)[0]
            c, d, e, f = unit2 & 0xF, (unit2 >> 4) & 0xF, (unit2 >> 8) & 0xF, (unit2 >> 12) & 0xF
            insn.invoke_method_idx = method_idx
            insn.invoke_registers = [c, d, e, f, g][:a]
        elif opcode in _INVOKE_3RC and byte_off + 6 <= len(insns):
            aa = (unit0 >> 8) & 0xFF
            method_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
            first_reg = struct.unpack_from("<H", insns, byte_off + 4)[0]
            insn.invoke_method_idx = method_idx
            insn.invoke_registers = list(range(first_reg, first_reg + aa))

        out.append(insn)
        cursor += length
    return out


@dataclass
class TaintFinding:
    class_name: str
    method_signature: str
    source_signature: str
    sink_signature: str
    source_offset_units: int
    sink_offset_units: int


def find_source_to_sink(
    dex_data: bytes,
    method_records: List[Dict[str, Any]],
    class_method_table: Dict[str, List[Dict[str, Any]]],
) -> List[TaintFinding]:
    findings: List[TaintFinding] = []
    for class_name, methods in class_method_table.items():
        for entry in methods:
            method_idx = entry.get("method_idx")
            code_off = entry.get("code_off") or 0
            if method_idx is None or not (0 <= method_idx < len(method_records)) or not code_off:
                continue
            if code_off + 16 > len(dex_data):
                continue
            insns_size = struct.unpack_from("<I", dex_data, code_off + 12)[0]
            insns_start = code_off + 16
            insns_end = insns_start + insns_size * 2
            if insns_size == 0 or insns_end > len(dex_data):
                continue
            instructions = _decode_method(dex_data[insns_start:insns_end])

            tainted: Dict[int, Dict[str, Any]] = {}  # register -> {source_signature, source_offset}
            for i, insn in enumerate(instructions):
                if insn.invoke_method_idx is not None and 0 <= insn.invoke_method_idx < len(method_records):
                    target = method_records[insn.invoke_method_idx]
                    owner, name = target.get("owner", ""), target.get("name", "")

                    if _hinted(owner, name, _SOURCE_OWNER_NAME_HINTS):
                        # The next move-result(-object) claims this call's return value.
                        for look in instructions[i + 1:i + 3]:
                            if look.move_result_reg is not None:
                                tainted[look.move_result_reg] = {
                                    "source_signature": target.get("signature", ""),
                                    "source_offset": insn.offset_units,
                                }
                                break
                        continue

                    if _hinted(owner, name, _SINK_OWNER_NAME_HINTS):
                        hit = next((r for r in insn.invoke_registers if r in tainted), None)
                        if hit is not None:
                            src = tainted[hit]
                            enclosing = method_records[method_idx]
                            findings.append(TaintFinding(
                                class_name=class_name,
                                method_signature=enclosing.get("signature", ""),
                                source_signature=src["source_signature"],
                                sink_signature=target.get("signature", ""),
                                source_offset_units=src["source_offset"],
                                sink_offset_units=insn.offset_units,
                            ))

                if insn.move_dest is not None and insn.move_src in tainted:
                    tainted[insn.move_dest] = tainted[insn.move_src]
    return findings
