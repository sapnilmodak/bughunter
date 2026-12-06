"""
Crash triage for sandboxed runs: parse gdb batch output, classify the fault,
deduplicate by stack, and turn a reproduced crash into a finding.

A crash is `confirmed` only when the saved input was replayed twice and both
runs stopped with the same signal and the same top-of-stack hash. A crash
that does not reproduce identically is kept as `needs_review` (flaky).
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

_SIGNAL_RE = re.compile(r"Program (?:received|terminated with) signal (SIG[A-Z0-9]+)")
_EXIT_RE = re.compile(r"\[Inferior \d+ \(process \d+\) exited (normally|with code (\d+))\]")
# "#0  0x00007ffff7e4a9fc in __pthread_kill_implementation (...) at ./nptl/pthread_kill.c:44"
# "#1  main (argc=1, argv=...) at t.c:9"
_FRAME_HEAD_RE = re.compile(r"^#(\d+)\s+(?:(0x[0-9a-fA-F]+)\s+in\s+)?([^\s(]+)")
_FRAME_LOC_RE = re.compile(r"\s(?:at|from)\s+(\S+)\s*$")
_ASAN_RE = re.compile(r"ERROR: AddressSanitizer: ([a-z\-]+)")

# glibc / allocator self-checks that prove heap metadata corruption.
_HEAP_ABORT_MARKERS = (
    "malloc(): corrupted", "free(): invalid", "double free or corruption", "corrupted size vs. prev_size",
    "malloc(): unaligned", "free(): double free detected", "munmap_chunk(): invalid pointer",
    "realloc(): invalid", "corrupted double-linked list",
)
_STACK_SMASH_MARKER = "*** stack smashing detected ***"
# Frames that belong to the crash machinery, not the program logic.
_NOISE_FRAMES = {"__pthread_kill_implementation", "__pthread_kill_internal", "__GI___pthread_kill", "raise",
                 "__GI_raise", "abort", "__GI_abort", "__libc_message", "malloc_printerr", "__fortify_fail",
                 "__stack_chk_fail", "__chk_fail"}


@dataclass
class ReplayResult:
    signal: Optional[str]
    exit_code: Optional[int]
    frames: List[Dict[str, str]] = field(default_factory=list)
    stack_hash: str = ""
    kind: str = "none"
    detail: str = ""


def parse_gdb_output(output: str) -> ReplayResult:
    text = output or ""
    sig = _SIGNAL_RE.search(text)
    exit_m = _EXIT_RE.search(text)
    exit_code = None
    if exit_m:
        # gdb prints the exit code in octal ("exited with code 01").
        exit_code = 0 if exit_m.group(1) == "normally" else int(exit_m.group(2), 8)

    frames = []
    for line in text.splitlines():
        m = _FRAME_HEAD_RE.match(line)
        if not m:
            continue
        # Read the location from the end of the line: argument values can
        # contain parentheses/quotes (e.g. buf=<error: Cannot access memory
        # at address 0x41414141>) that defeat a single left-to-right regex.
        loc = _FRAME_LOC_RE.search(line)
        frames.append({"index": m.group(1), "address": m.group(2) or "", "function": m.group(3),
                       "location": loc.group(1) if loc else ""})

    kind, detail = classify(sig.group(1) if sig else None, text)
    # Dedupe key: crash kind + the faulting program frame. Frames below it are
    # not used - after a stack overflow they are attacker-written garbage
    # (e.g. 0x4242424242424242), which would split one bug into many.
    top = first_program_frame(frames)
    key = f"{kind}|{top['function']}@{top['location'].rsplit('/', 1)[-1]}" if top else ""
    stack_hash = hashlib.sha256(key.encode()).hexdigest()[:16] if key else ""
    return ReplayResult(signal=sig.group(1) if sig else None, exit_code=exit_code, frames=frames[:20],
                        stack_hash=stack_hash, kind=kind, detail=detail)


def _is_library_frame(frame: Dict[str, str]) -> bool:
    loc = frame.get("location") or ""
    return ".so" in loc.rsplit("/", 1)[-1] or loc.startswith(("/lib", "/usr/lib"))


def first_program_frame(frames: List[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """Innermost frame in the program itself: not '??', not crash machinery, not a shared library."""
    return next(
        (f for f in frames if f["function"] != "??" and f["function"] not in _NOISE_FRAMES and not _is_library_frame(f)),
        None,
    )


def classify(signal: Optional[str], text: str) -> tuple:
    asan = _ASAN_RE.search(text or "")
    if asan:
        return f"asan_{asan.group(1).replace('-', '_')}", f"AddressSanitizer: {asan.group(1)}"
    if signal is None:
        return "none", ""
    lowered = text.lower()
    if signal == "SIGABRT":
        if _STACK_SMASH_MARKER.lower() in lowered:
            return "stack_buffer_overflow", "stack protector detected a smashed canary"
        marker = next((m for m in _HEAP_ABORT_MARKERS if m in lowered), None)
        if marker:
            return "heap_corruption", f"allocator integrity check failed: {marker}"
        return "abort", "program aborted (assertion or explicit abort)"
    if signal in {"SIGSEGV", "SIGBUS"}:
        return "invalid_memory_access", f"{signal} memory access violation"
    if signal == "SIGFPE":
        return "arithmetic_fault", "SIGFPE (e.g. division by zero)"
    if signal == "SIGILL":
        return "illegal_instruction", "SIGILL"
    return "signal", signal


_KIND_PROFILE = {
    # kind -> (severity, cwe, title)
    "heap_corruption": ("high", "CWE-787", "Heap memory corruption"),
    "stack_buffer_overflow": ("high", "CWE-121", "Stack buffer overflow"),
    "asan_heap_buffer_overflow": ("high", "CWE-122", "Heap buffer overflow"),
    "asan_stack_buffer_overflow": ("high", "CWE-121", "Stack buffer overflow"),
    "asan_global_buffer_overflow": ("high", "CWE-787", "Global buffer overflow"),
    "asan_heap_use_after_free": ("high", "CWE-416", "Use after free"),
    "asan_double_free": ("high", "CWE-415", "Double free"),
    "invalid_memory_access": ("medium", "CWE-119", "Invalid memory access"),
    "illegal_instruction": ("medium", "CWE-119", "Illegal instruction executed"),
    "arithmetic_fault": ("low", "CWE-369", "Arithmetic fault"),
    "abort": ("low", "CWE-617", "Reachable abort/assertion"),
}


def crash_finding(input_bytes: bytes, replays: List[ReplayResult], *, input_mode: str) -> Optional[Dict[str, Any]]:
    """Finding dict for one crashing input, or None if no replay crashed."""
    crashed = [r for r in replays if r.signal or r.kind.startswith("asan_")]
    if not crashed:
        return None
    first = crashed[0]
    identical = (
        len(replays) >= 2 and len(crashed) == len(replays)
        and len({(r.signal, r.stack_hash) for r in replays}) == 1
    )
    severity, cwe, title = _KIND_PROFILE.get(first.kind, ("low", "", "Crash"))
    top = first_program_frame(first.frames)
    where = f" in {top['function']}" + (f" ({top['location']})" if top["location"] else "") if top else ""
    return {
        "type": "reproducible_crash" if identical else "intermittent_crash",
        "address": int(top["address"], 16) if top and top.get("address") else 0,
        "severity": severity if identical else "low",
        "description": (
            f"{title}: a {len(input_bytes)}-byte input ({input_mode}) makes the program stop with "
            f"{first.signal or first.kind}{where}"
            + ("" if identical else "; replays did not match, so this is not confirmed")
        ),
        "confidence_tier": "confirmed" if identical else "needs_review",
        "verification": "sandbox_replay",
        "recommendation": "Reproduce with the attached input under a debugger or ASan build, fix the root cause, and keep the input as a regression test.",
        "evidence": {
            "source": "sandbox_replay",
            "cwe": cwe,
            "signal": first.signal,
            "crash_kind": first.kind,
            "detail": first.detail,
            "stack_hash": first.stack_hash,
            "frames": first.frames[:10],
            "replays": len(replays),
            "replays_crashed": len(crashed),
            "replays_identical": identical,
            "input_mode": input_mode,
            "input_size": len(input_bytes),
            "input_b64": base64.b64encode(input_bytes[:65536]).decode(),
            "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
        },
    }


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One finding per (signal, stack hash); keeps the smallest reproducer."""
    best: Dict[tuple, Dict[str, Any]] = {}
    for f in findings:
        ev = f.get("evidence") or {}
        key = (ev.get("signal"), ev.get("stack_hash") or ev.get("input_sha256"))
        cur = best.get(key)
        if cur is None or (f["confidence_tier"], ev.get("input_size", 0)) < (cur["confidence_tier"], cur["evidence"].get("input_size", 0)):
            best[key] = f
    order = {"confirmed": 0, "needs_review": 1}
    sev = {"high": 0, "medium": 1, "low": 2}
    return sorted(best.values(), key=lambda f: (order.get(f["confidence_tier"], 2), sev.get(f["severity"], 3)))
