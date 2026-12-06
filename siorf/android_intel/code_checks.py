"""
Method-level checks over decoded Dalvik instructions: accept-all TLS
validators, intra-method flows from external input to sensitive calls, and
root-detection logic.

All three prefer silence to a guess. Register state follows straight-line code
only; it is dropped wherever control flow could arrive from somewhere else.
"""

from __future__ import annotations

import struct
from typing import Any, Callable, Dict, List, Optional, Set

TRUST_MANAGER = "Ljavax/net/ssl/X509TrustManager;"
HOSTNAME_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"
# Platform classes that implement an interface of interest.
PLATFORM_IMPLEMENTS = {"Ljavax/net/ssl/X509ExtendedTrustManager;": TRUST_MANAGER}

INTENT = "Landroid/content/Intent;"
BUNDLE = "Landroid/os/Bundle;"
URI = "Landroid/net/Uri;"
SOURCES = {
    (INTENT, "getStringExtra"), (INTENT, "getData"), (INTENT, "getDataString"),
    (INTENT, "getCharSequenceExtra"), (INTENT, "getExtras"), (INTENT, "getParcelableExtra"),
    (URI, "getQueryParameter"),
}
# Results that stay external when the object they are read from is.
PROPAGATORS = {(BUNDLE, "getString"), (BUNDLE, "getCharSequence"), (URI, "toString"),
               (URI, "getQueryParameter"), ("Ljava/lang/Object;", "toString")}
WEBVIEW_SINKS = {"loadUrl", "loadData", "loadDataWithBaseURL", "evaluateJavascript"}
# (owner, method) -> True when the first register is the receiver
SINKS = {("Ljava/lang/Runtime;", "exec"): True, ("Ljava/lang/ProcessBuilder;", "<init>"): True,
         ("Ljava/lang/ProcessBuilder;", "command"): True, ("Ljava/lang/Class;", "forName"): False}
ROOT_MARKERS = ("/system/bin/su", "/system/xbin/su", "/sbin/su", "which su", "magisk", "supersu")

_BRANCHES = set(range(0x32, 0x3E))
_GOTOS = {0x28, 0x29, 0x2A}
_NO_FALLTHROUGH = {0x0E, 0x0F, 0x10, 0x11, 0x27} | _GOTOS
_SWITCHES = {0x2B, 0x2C}
_MOVES_12X, _MOVES_22X, _MOVES_32X = {0x01, 0x07}, {0x02, 0x08}, {0x03, 0x09}
_WIDE = {0x04, 0x05, 0x06, 0x0B, 0x16, 0x17, 0x18, 0x19, 0x45, 0x53, 0x61}


def _unit(insns: bytes, at: int) -> int:
    return struct.unpack_from("<H", insns, at * 2)[0]


def written_registers(insns: bytes, offset: int, opcode: int) -> List[int]:
    """Registers an instruction overwrites, by instruction format."""
    unit = _unit(insns, offset)
    high, nibble = unit >> 8, (unit >> 8) & 0x0F
    if opcode in _MOVES_32X:
        registers = [_unit(insns, offset + 1)]
    elif (opcode in _MOVES_12X or opcode in (0x04, 0x12, 0x20, 0x21, 0x23)
          or 0x52 <= opcode <= 0x58 or 0x7B <= opcode <= 0x8F
          or 0xB0 <= opcode <= 0xD7):
        registers = [nibble]
    elif (opcode in _MOVES_22X or opcode == 0x05 or 0x0A <= opcode <= 0x0D or 0x13 <= opcode <= 0x1C
          or opcode == 0x22 or 0x2D <= opcode <= 0x31 or 0x44 <= opcode <= 0x4A
          or 0x60 <= opcode <= 0x66 or 0x90 <= opcode <= 0xAF or 0xD8 <= opcode <= 0xE2
          or opcode >= 0xFE):
        registers = [high]
    else:
        return []
    # Wide results also take the following register. Arithmetic on long/double
    # is covered by treating the neighbour as written for every binary op.
    if opcode in _WIDE or 0x7B <= opcode <= 0xCF:
        registers.append(registers[0] + 1)
    return registers


def _move_source(insns: bytes, offset: int, opcode: int) -> Optional[int]:
    if opcode in _MOVES_12X:
        return _unit(insns, offset) >> 12
    if opcode in _MOVES_22X:
        return _unit(insns, offset + 1)
    if opcode in _MOVES_32X:
        return _unit(insns, offset + 2)
    return None


def _jump_targets(insns: bytes, instructions: list) -> Optional[Set[int]]:
    """Offsets reachable by a jump; None when they cannot all be known."""
    targets: Set[int] = set()
    for item in instructions:
        at = item.offset_units * 2
        if item.opcode == 0x28:
            delta = struct.unpack_from("<b", insns, at + 1)[0]
        elif item.opcode == 0x29 or item.opcode in _BRANCHES:
            delta = struct.unpack_from("<h", insns, at + 2)[0]
        elif item.opcode == 0x2A:
            delta = struct.unpack_from("<i", insns, at + 2)[0]
        elif item.opcode in _SWITCHES:
            return None
        else:
            continue
        targets.add(item.offset_units + delta)
    return targets


def trust_validator(insns: bytes, instructions: list, method: str) -> bool:
    """
    True only for a body that cannot be checking anything:
    checkServerTrusted that just returns, or HostnameVerifier.verify that
    returns a constant true.
    """
    opcodes = [item.opcode for item in instructions if item.opcode != 0x00]
    if method == "checkServerTrusted":
        if not opcodes or opcodes[-1] != 0x0E:
            return False
        return all(op in _MOVES_12X | _MOVES_22X or 0x12 <= op <= 0x1C for op in opcodes[:-1])
    if method == "verify" and len(opcodes) == 2 and opcodes[0] in (0x12, 0x13, 0x14) and opcodes[1] == 0x0F:
        first, last = [item for item in instructions if item.opcode != 0x00]
        unit = _unit(insns, first.offset_units)
        if first.opcode == 0x12:
            register, value = (unit >> 8) & 0x0F, unit >> 12
        else:
            register, value = unit >> 8, _unit(insns, first.offset_units + 1)
        return value != 0 and _unit(insns, last.offset_units) >> 8 == register
    return False


def flows(
    insns: bytes, instructions: list, method_of: Callable[[int], "tuple[str, str]"],
    is_webview: Callable[[str], bool],
) -> List[Dict[str, Any]]:
    """External input reaching a sensitive call within straight-line code."""
    targets = _jump_targets(insns, instructions)
    if targets is None:
        return []
    found: List[Dict[str, Any]] = []
    tainted: Dict[int, Dict[str, Any]] = {}
    pending: Optional[Dict[str, Any]] = None  # result of the previous invoke
    for item in instructions:
        if item.offset_units in targets:
            tainted, pending = {}, None
        if item.invoke_method_idx is not None and 0x6E <= item.opcode <= 0x78:
            owner, name = method_of(item.invoke_method_idx)
            registers = item.invoke_registers
            webview_sink = name in WEBVIEW_SINKS and is_webview(owner)
            if webview_sink or (owner, name) in SINKS:
                has_receiver = True if webview_sink else SINKS[(owner, name)]
                hit = next((tainted[r] for r in registers[1 if has_receiver else 0:] if r in tainted), None)
                if hit:
                    found.append({**hit, "sink": f"{owner}->{name}", "offset_units": item.offset_units})
            pending = None
            if (owner, name) in SOURCES:
                pending = {"source": f"{owner}->{name}", "source_offset_units": item.offset_units}
            elif (owner, name) in PROPAGATORS and registers and registers[0] in tainted:
                pending = tainted[registers[0]]
            continue
        if item.opcode in (0x0A, 0x0B, 0x0C):  # move-result directly after the invoke
            register = _unit(insns, item.offset_units) >> 8
            tainted.pop(register, None)
            if pending:
                tainted[register] = pending
            pending = None
            continue
        pending = None
        source = _move_source(insns, item.offset_units, item.opcode)
        carried = tainted.get(source) if source is not None else None
        for register in written_registers(insns, item.offset_units, item.opcode):
            tainted.pop(register, None)
        if carried:
            tainted[_destination(insns, item.offset_units, item.opcode)] = carried
        if item.opcode in _NO_FALLTHROUGH:
            tainted = {}
    return found


def _destination(insns: bytes, offset: int, opcode: int) -> int:
    return written_registers(insns, offset, opcode)[0]


def root_check(insns: bytes, instructions: list, string: Callable[[int], str]) -> Optional[Dict[str, Any]]:
    """
    A root marker string that is passed to a call, followed by a conditional
    branch. Evidence that root-detection logic exists, not that it works.
    """
    loaded: Dict[int, "tuple[str, int]"] = {}
    used: Optional["tuple[str, int]"] = None
    for item in instructions:
        if item.invoke_method_idx is not None:
            used = used or next((loaded[r] for r in item.invoke_registers if r in loaded), None)
            continue
        if used and item.opcode in _BRANCHES:
            return {"marker": used[0], "offset_units": used[1]}
        for register in written_registers(insns, item.offset_units, item.opcode):
            loaded.pop(register, None)
        if item.const_string_idx is not None:
            value = string(item.const_string_idx)
            if any(marker in value.lower() for marker in ROOT_MARKERS):
                loaded[item.const_string_reg] = (value, item.offset_units)
    return None
