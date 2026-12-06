"""
Method-level WebView evidence from DEX bytecode.

A finding needs a real invoke instruction. A method name that merely appears in
the string table is reported separately as a string reference, never as a call.
"""

from __future__ import annotations

import re
import struct
import time
from typing import Any, Dict, List, Optional

from siorf.android_intel import code_checks
from siorf.android_intel.safezip import ArchiveError, SafeApk

WEBVIEW = "Landroid/webkit/WebView;"
WEBSETTINGS = "Landroid/webkit/WebSettings;"
TARGETS = {"addJavascriptInterface": WEBVIEW, "setJavaScriptEnabled": WEBSETTINGS}
DEX_NAME = re.compile(r"^classes\d*\.dex$")
MAX_CALLS = 500


class DexError(ValueError):
    pass


def _uleb(data: bytes, offset: int) -> "tuple[int, int]":
    result = shift = 0
    while True:
        if offset >= len(data) or shift > 35:
            raise DexError("Truncated ULEB128")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7


class _Dex:
    def __init__(self, data: bytes) -> None:
        if len(data) < 112 or data[:4] != b"dex\n":
            raise DexError("Bad DEX header")
        self.data = data
        header = struct.unpack_from("<14I", data, 56)
        (self.string_count, self.string_off, self.type_count, self.type_off, _, _,
         _, _, self.method_count, self.method_off, self.class_count, self.class_off, _, _) = header
        for count, offset, width in (
            (self.string_count, self.string_off, 4), (self.type_count, self.type_off, 4),
            (self.method_count, self.method_off, 8), (self.class_count, self.class_off, 32),
        ):
            if count and offset + count * width > len(data):
                raise DexError("DEX table out of bounds (truncated or corrupt file)")
        self._strings: Dict[int, str] = {}

    def string(self, index: int) -> str:
        if not 0 <= index < self.string_count:
            return ""
        if index not in self._strings:
            offset = struct.unpack_from("<I", self.data, self.string_off + index * 4)[0]
            _, offset = _uleb(self.data, offset)
            end = self.data.find(b"\x00", offset)
            self._strings[index] = self.data[offset:max(offset, end)].decode("utf-8", errors="replace")
        return self._strings[index]

    def type_name(self, index: int) -> str:
        if not 0 <= index < self.type_count:
            return ""
        return self.string(struct.unpack_from("<I", self.data, self.type_off + index * 4)[0])

    def method(self, index: int) -> "tuple[str, str]":
        """(owner descriptor, method name)"""
        if not 0 <= index < self.method_count:
            return "", ""
        owner, _, name = struct.unpack_from("<HHI", self.data, self.method_off + index * 8)
        return self.type_name(owner), self.string(name)

    def classes(self):
        """Yield (class descriptor, superclass descriptor, class_data offset)."""
        for index in range(self.class_count):
            fields = struct.unpack_from("<8I", self.data, self.class_off + index * 32)
            yield self.type_name(fields[0]), self.type_name(fields[2]), fields[6]

    def interfaces(self):
        """Yield (class descriptor, [implemented interface descriptors])."""
        for index in range(self.class_count):
            fields = struct.unpack_from("<8I", self.data, self.class_off + index * 32)
            offset, names = fields[3], []
            if offset and offset + 4 <= len(self.data):
                size = struct.unpack_from("<I", self.data, offset)[0]
                if size <= 4096 and offset + 4 + size * 2 <= len(self.data):
                    names = [self.type_name(i) for i in struct.unpack_from(f"<{size}H", self.data, offset + 4)]
            yield self.type_name(fields[0]), names

    def method_bodies(self, class_data_off: int):
        data = self.data
        cursor = class_data_off
        static, cursor = _uleb(data, cursor)
        instance, cursor = _uleb(data, cursor)
        direct, cursor = _uleb(data, cursor)
        virtual, cursor = _uleb(data, cursor)
        if max(static, instance, direct, virtual) > 65536:
            raise DexError("Implausible class_data counts")
        for _ in range(static + instance):
            _, cursor = _uleb(data, cursor)
            _, cursor = _uleb(data, cursor)
        for count in (direct, virtual):
            index = 0  # the index delta restarts for each list
            for _ in range(count):
                delta, cursor = _uleb(data, cursor)
                _, cursor = _uleb(data, cursor)
                code_off, cursor = _uleb(data, cursor)
                index += delta
                if code_off:
                    yield index, code_off


def _boolean_argument(insns: bytes, instructions: list, position: int, register: int) -> Optional[bool]:
    """
    The constant held by `register` at a call site, only when it is certain: the
    defining const is reached by straight-line code with nothing in between that
    could write the register. Anything else is None.
    """
    call_offset = instructions[position].offset_units
    for prior in range(position - 1, -1, -1):
        item = instructions[prior]
        unit = struct.unpack_from("<H", insns, item.offset_units * 2)[0]
        value: Optional[int] = None
        if item.opcode == 0x12 and (unit >> 8) & 0xF == register:  # const/4
            value = unit >> 12
        elif item.opcode == 0x13 and unit >> 8 == register:  # const/16
            value = struct.unpack_from("<H", insns, item.offset_units * 2 + 2)[0]
        if value is not None:
            if _branches_into(insns, instructions, item.offset_units, call_offset):
                return None
            return bool(value)
        # Only instructions that provably leave the register alone are skipped.
        if item.invoke_method_idx is not None:
            continue
        if item.opcode in (0x12,) or (item.opcode in (0x13, 0x1A, 0x1B) and unit >> 8 != register):
            continue
        return None
    return None


def _branches_into(insns: bytes, instructions: list, start: int, end: int) -> bool:
    for item in instructions:
        at = item.offset_units * 2
        if item.opcode == 0x28:  # goto
            delta = struct.unpack_from("<b", insns, at + 1)[0]
        elif item.opcode == 0x29 or 0x32 <= item.opcode <= 0x3D:  # goto/16, if-*
            delta = struct.unpack_from("<h", insns, at + 2)[0]
        elif item.opcode == 0x2A:  # goto/32
            delta = struct.unpack_from("<i", insns, at + 2)[0]
        else:
            continue
        if start < item.offset_units + delta <= end:
            return True
    return False


def analyze_dex(apk: SafeApk, deadline: Optional[float] = None) -> Dict[str, Any]:
    # Imported here: the binary_analysis package imports this engine.
    from siorf.binary_analysis.parsers import dex_bytecode

    names = sorted(name for name in apk.names if DEX_NAME.match(name))
    parsed: List["tuple[str, _Dex]"] = []
    errors: List[str] = []
    for name in names:
        try:
            parsed.append((name, _Dex(apk.read(name))))
        except (DexError, ArchiveError, struct.error) as exc:
            errors.append(f"{name}: {exc}")

    # Classes extending WebView, so calls through a subclass are still found.
    superclasses: Dict[str, str] = {}
    interfaces: Dict[str, List[str]] = {}
    for name, dex in parsed:
        try:
            for descriptor, parent, _ in dex.classes():
                superclasses[descriptor] = parent
            interfaces.update(dict(dex.interfaces()))
        except (DexError, struct.error) as exc:
            errors.append(f"{name}: {exc}")

    def is_a(descriptor: str, base: str) -> bool:
        for _ in range(64):
            if descriptor == base:
                return True
            descriptor = superclasses.get(descriptor, "")
            if not descriptor:
                return False
        return False

    def implements(descriptor: str, interface: str) -> bool:
        pending, seen = [descriptor], set()
        while pending and len(seen) < 128:
            current = pending.pop()
            if current == interface or code_checks.PLATFORM_IMPLEMENTS.get(current) == interface:
                return True
            if current in seen:
                continue
            seen.add(current)
            pending.extend(interfaces.get(current, []))
            if current in superclasses:
                pending.append(superclasses[current])
        return False

    validators: List[Dict[str, Any]] = []
    data_flows: List[Dict[str, Any]] = []
    root_checks: List[Dict[str, Any]] = []
    calls: Dict[str, List[Dict[str, Any]]] = {key: [] for key in TARGETS}
    references: Dict[str, List[str]] = {key: [] for key in TARGETS}
    methods_total = methods_partial = 0
    timed_out = False

    for dex_name, dex in parsed:
        try:
            targets: Dict[int, str] = {}
            for index in range(dex.method_count):
                owner, method_name = dex.method(index)
                if method_name in TARGETS:
                    references[method_name].append(f"{dex_name}: {owner}->{method_name}")
                    if is_a(owner, TARGETS[method_name]):
                        targets[index] = method_name
            for class_name, _, data_off in dex.classes():
                if deadline is not None and time.monotonic() > deadline:
                    timed_out = True
                    break
                if not data_off:
                    continue
                for method_index, code_off in dex.method_bodies(data_off):
                    if code_off + 16 > len(dex.data):
                        methods_partial += 1
                        continue
                    insns_units = struct.unpack_from("<I", dex.data, code_off + 12)[0]
                    body = dex.data[code_off + 16:code_off + 16 + insns_units * 2]
                    instructions, complete = dex_bytecode.decode_method_body(body)
                    methods_total += 1
                    methods_partial += 0 if complete else 1
                    _, caller = dex.method(method_index)
                    where = {"dex_file": dex_name, "class_name": class_name, "method": caller}
                    # A partly decoded body cannot prove what a method does not do.
                    interface = {"checkServerTrusted": code_checks.TRUST_MANAGER,
                                 "verify": code_checks.HOSTNAME_VERIFIER}.get(caller)
                    if (complete and interface and len(validators) < MAX_CALLS
                            and implements(class_name, interface)
                            and code_checks.trust_validator(body, instructions, caller)):
                        validators.append({**where, "offset_units": 0, "interface": interface})
                    if complete:
                        for flow in code_checks.flows(
                                body, instructions, dex.method, lambda owner: is_a(owner, WEBVIEW)):
                            if len(data_flows) < MAX_CALLS:
                                data_flows.append({**where, **flow})
                    if len(root_checks) < MAX_CALLS:
                        marker = code_checks.root_check(body, instructions, dex.string)
                        if marker:
                            root_checks.append({**where, **marker})
                    for position, item in enumerate(instructions):
                        target = targets.get(item.invoke_method_idx)
                        if target is None or not (0x6E <= item.opcode <= 0x78):
                            continue
                        if len(calls[target]) >= MAX_CALLS:
                            continue
                        record: Dict[str, Any] = {
                            "dex_file": dex_name, "class_name": class_name, "method": caller,
                            "offset_units": item.offset_units,
                            "target": f"{dex.method(item.invoke_method_idx)[0]}->{target}",
                            "registers": item.invoke_registers,
                        }
                        if target == "setJavaScriptEnabled" and len(item.invoke_registers) >= 2:
                            record["argument"] = _boolean_argument(
                                body, instructions, position, item.invoke_registers[1])
                        elif target == "addJavascriptInterface" and item.invoke_registers:
                            register = item.invoke_registers[-1]
                            for prior in reversed(instructions[:position]):
                                if prior.const_string_reg == register:
                                    record["interface_name"] = dex.string(prior.const_string_idx)
                                    break
                        calls[target].append(record)
        except (DexError, struct.error, IndexError) as exc:
            errors.append(f"{dex_name}: {exc}")

    return {
        "dex_files": names,
        "parsed_dex_files": len(parsed),
        "calls": calls,
        "trust_validators": validators,
        "data_flows": data_flows,
        "root_checks": root_checks,
        "string_references": {key: value[:20] for key, value in references.items()},
        "methods_walked": methods_total,
        "methods_partially_decoded": methods_partial,
        "errors": errors,
        "timed_out": timed_out,
    }
