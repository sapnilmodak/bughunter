"""
GAP-13: distinguish "this string is present somewhere in the APK" from
"this string is actually used in a check that can change control flow" for
root/emulator/debugger/Frida detection claims.

A keyword match on "su"/"magisk"/"busybox" proves nothing by itself - that
string could be a log message, a comment artifact, or genuinely dead code.
This looks for the much stronger, still-cheap-to-check signal: a method
that both (a) loads one of those strings via const-string and (b) also
contains a conditional branch (if-*) later in the same method - i.e. the
string's value plausibly feeds a decision, not just a log line. This is
still not full proof the branch's condition actually depends on that
string (that needs real data-flow into the comparison registers, out of
scope here), so findings are reported as "control_flow_correlated", not
"confirmed" - a real step up from pure string presence without overclaiming.

Self-contained (own minimal DEX instruction decoder) - no import from
apk_parser.py/dex_bytecode.py/android_tls_checks.py/android_taint_checks.py.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

_ROOT_DETECTION_STRING_MARKERS = (
    "/system/bin/su", "/system/xbin/su", "magisk", "busybox", "which su",
    "test-keys", "supersu",
)

_IF_OPS = set(range(0x32, 0x3e))  # if-eq..if-lez (22t/21t), both forms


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
class ControlFlowCorrelatedFinding:
    class_name: str
    method_signature: str
    matched_string: str
    const_string_offset_units: int
    has_conditional_branch: bool


def _opcode_lengths() -> Dict[int, int]:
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
    return lengths


def find_control_flow_correlated_root_checks(
    dex_data: bytes,
    strings: List[str],
    class_method_table: Dict[str, List[Dict[str, Any]]],
    method_records: List[Dict[str, Any]],
) -> List[ControlFlowCorrelatedFinding]:
    """strings: the DEX string table (index-addressable, same list
    APKParser._parse_dex_tables builds as `string_samples`/internal
    `strings`); class_method_table/method_records: same shapes as the other
    android_*_checks modules.
    """
    lengths = _opcode_lengths()
    findings: List[ControlFlowCorrelatedFinding] = []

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
            insns = dex_data[insns_start:insns_end]

            matched_marker = None
            matched_offset = None
            has_branch_after = False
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

                if matched_marker is None and opcode in (0x1a, 0x1b) and byte_off + 4 <= len(insns):
                    if opcode == 0x1a:
                        string_idx = struct.unpack_from("<H", insns, byte_off + 2)[0]
                    else:
                        string_idx = struct.unpack_from("<I", insns, byte_off + 2)[0]
                    if 0 <= string_idx < len(strings):
                        value = (strings[string_idx] or "").lower()
                        for marker in _ROOT_DETECTION_STRING_MARKERS:
                            if marker in value:
                                matched_marker = marker
                                matched_offset = cursor
                                break
                elif matched_marker is not None and opcode in _IF_OPS:
                    has_branch_after = True

                cursor += length

            if matched_marker is not None:
                enclosing = method_records[method_idx]
                findings.append(ControlFlowCorrelatedFinding(
                    class_name=class_name,
                    method_signature=enclosing.get("signature", ""),
                    matched_string=matched_marker,
                    const_string_offset_units=matched_offset or 0,
                    has_conditional_branch=has_branch_after,
                ))
    return findings
