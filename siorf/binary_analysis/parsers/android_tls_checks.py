"""
Real bytecode evidence for TLS trust-validation bypass (GAP-11): a custom
X509TrustManager.checkServerTrusted()/checkClientTrusted() or
HostnameVerifier.verify() whose method body does nothing (no real chain/
hostname check) - the classic "accept every certificate" vulnerability
(CWE-295), reported in the wild via MITM against apps that register such a
TrustManager/HostnameVerifier with their HTTP/TLS client.

Deliberately self-contained (own minimal DEX instruction walker) rather than
importing siorf/binary_analysis/parsers/dex_bytecode.py or apk_parser.py -
this module does not depend on, and was written without touching, either
file. A caller already holding (dex_data, method_records, class_method_table)
in the exact shape APKParser builds internally can wire this in directly;
until then it's usable standalone (see test_android_tls_checks.py for a
full worked example against a hand-built DEX fixture).

What "does nothing" means here, precisely: the method body, once trivial
bookkeeping (parameter/array-length checks, debug logging) is excluded,
contains no invoke-kind instruction at all - i.e. it never calls into any
certificate/hostname validation logic (no CertPathValidator, no delegate
TrustManager, no cert.checkValidity(), no string/hostname comparison call).
A real (even naive) validator almost always calls *something*; a bypass
just returns.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

# For `verify`, require the declaring class to implement/reference
# HostnameVerifier to avoid matching unrelated same-named methods.
_HOSTNAME_VERIFIER_HINT = "hostnameverifier"


@dataclass
class TrivialValidatorFinding:
    class_name: str
    method_signature: str
    method_name: str
    instruction_count: int
    has_any_invoke: bool
    has_unconditional_return_true: bool


def _decode_uleb128(data: bytes, offset: int) -> "tuple[int, int]":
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


def _walk_class_data_methods(dex_data: bytes, offset: int) -> List[Dict[str, Any]]:
    """Minimal local copy of the class_data_item method walk (method_idx,
    code_off, direct/virtual) - see apk_parser.py's
    _parse_dex_class_data_methods for the shared-infrastructure version this
    intentionally duplicates to stay isolated from files other sessions are
    editing concurrently."""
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


def _count_instructions_and_invokes(insns: bytes) -> "tuple[int, bool, bool]":
    """Count real instructions in a method body and note whether any
    invoke-kind opcode or an unconditional `const/4 vX,1; return vX`-style
    true-return is present. Uses a minimal fixed-length opcode table (same
    public DEX instruction-format spec as dex_bytecode.py) rather than
    importing it, to stay isolated from concurrent edits there."""
    lengths: Dict[int, int] = {}
    for op in range(0x00, 0x100):
        lengths[op] = 1  # default/unused slots are 1 unit, matching real Dalvik
    for op in (0x02, 0x05, 0x08, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f):
        lengths[op] = 2
    for op in range(0x20, 0x24):
        lengths[op] = 2
    for op in range(0x2d, 0x32):
        lengths[op] = 2
    for op in range(0x32, 0x3e):
        lengths[op] = 2
    for op in range(0x44, 0x60):
        lengths[op] = 2
    for op in range(0x60, 0x6e):
        lengths[op] = 2
    for op in range(0x90, 0xb0):
        lengths[op] = 2
    for op in (0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7):
        lengths[op] = 2
    for op in range(0xd8, 0xe3):
        lengths[op] = 2
    for op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x26, 0x2a, 0x2b, 0x2c):
        lengths[op] = 3
    for op in range(0x24, 0x27):
        lengths[op] = 3
    for op in range(0x6e, 0x79):
        lengths[op] = 3
    lengths[0x18] = 5

    invoke_ops = set(range(0x6e, 0x79))
    return_ops = {0x0e, 0x0f, 0x10, 0x11}  # return-void, return, return-wide, return-object
    const_set_true_candidates: List[int] = []  # registers set to literal 1 via const/4

    count = 0
    cursor = 0
    unit_count = len(insns) // 2
    has_invoke = False
    has_true_return_pattern = False
    while cursor < unit_count:
        byte_off = cursor * 2
        if byte_off + 2 > len(insns):
            break
        unit0 = struct.unpack_from("<H", insns, byte_off)[0]
        opcode = unit0 & 0xFF
        length = lengths.get(opcode, 1)
        if cursor + length > unit_count:
            break
        count += 1
        if opcode in invoke_ops:
            has_invoke = True
        if opcode == 0x12:  # const/4
            dest = (unit0 >> 8) & 0xF
            raw = (unit0 >> 12) & 0xF
            value = raw - 16 if raw >= 8 else raw
            if value == 1:
                const_set_true_candidates.append(dest)
        if opcode in return_ops and opcode != 0x0e:
            ret_reg = (unit0 >> 8) & 0xFF
            if ret_reg in const_set_true_candidates:
                has_true_return_pattern = True
        cursor += length
    return count, has_invoke, has_true_return_pattern


def find_trivial_trust_validators(
    dex_data: bytes,
    method_records: List[Dict[str, Any]],
    class_method_table: Dict[str, List[Dict[str, Any]]],
) -> List[TrivialValidatorFinding]:
    """method_records: [{"owner","name","prototype","signature"}, ...] indexed
    by method_idx (same shape APKParser._parse_dex_tables builds).
    class_method_table: {class_name: [{"method_idx","code_off","kind"}, ...]}.
    """
    findings: List[TrivialValidatorFinding] = []
    for class_name, methods in class_method_table.items():
        class_lower = class_name.lower()
        for entry in methods:
            method_idx = entry.get("method_idx")
            code_off = entry.get("code_off") or 0
            if method_idx is None or not (0 <= method_idx < len(method_records)) or not code_off:
                continue
            record = method_records[method_idx]
            name = record.get("name")
            if name not in ("checkServerTrusted", "checkClientTrusted", "verify"):
                continue
            if name == "verify" and _HOSTNAME_VERIFIER_HINT not in class_lower:
                continue  # too many unrelated `verify()` methods to risk false positives without this hint

            if code_off + 16 > len(dex_data):
                continue
            insns_size = struct.unpack_from("<I", dex_data, code_off + 12)[0]
            insns_start = code_off + 16
            insns_end = insns_start + insns_size * 2
            if insns_size == 0 or insns_end > len(dex_data):
                continue
            insns = dex_data[insns_start:insns_end]
            count, has_invoke, has_true_return = _count_instructions_and_invokes(insns)

            # Trivial = never calls anything AND the body is short (a real
            # validator that calls nothing but is 50 instructions of inline
            # byte-comparison is vanishingly rare and out of scope here;
            # flag only the unambiguous "does basically nothing" shape).
            if not has_invoke and count <= 6:
                findings.append(TrivialValidatorFinding(
                    class_name=class_name,
                    method_signature=record.get("signature", ""),
                    method_name=name,
                    instruction_count=count,
                    has_any_invoke=has_invoke,
                    has_unconditional_return_true=has_true_return,
                ))
    return findings
