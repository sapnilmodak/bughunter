"""Deep overflow-analysis orchestration: one flow from an EXE *or* C/C++ source
to stack/heap overflow findings, a crash dump, and (gated) exploit/shellcode.

This is orchestration + shaping over the existing binary-analysis engine; it
adds no new attack primitive. The heavy work stays where it already lives:
  - static overflow flags: static_analyzer/vulnerability_scanner.py
  - confirmed stack/heap + crash dump: fuzzer + sandbox + crash_triage.py
  - exploit/shellcode: engine.develop_exploit (admin-gated at the API)

Pure helpers (classify_overflow, shape_deep_result, build_dump) carry the
classification/shaping and are unit-tested without the engine. run_deep_analysis
ties the engine calls together; compile_source bridges C/C++ source into the
same pipeline. Dynamic confirmation requires the Docker sandbox image + Unicorn;
without them only the static layer runs (shape_deep_result still works).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

# CWE / crash-kind -> overflow class. Kept explicit so classification never
# depends on free-text matching alone.
_STACK_CWES = {"CWE-121", "CWE-120", "CWE-242"}
_HEAP_CWES = {"CWE-122", "CWE-787", "CWE-416", "CWE-415"}
_STACK_KINDS = {"stack_buffer_overflow", "asan_stack_buffer_overflow"}
_HEAP_KINDS = {"heap_corruption", "asan_heap_buffer_overflow", "asan_heap_use_after_free", "asan_double_free"}


def classify_overflow(*, cwe: Optional[str] = None, crash_kind: Optional[str] = None,
                      finding_type: Optional[str] = None) -> str:
    """Return 'stack', 'heap', or 'other' for a finding."""
    k = (crash_kind or "").lower()
    if k in _STACK_KINDS:
        return "stack"
    if k in _HEAP_KINDS:
        return "heap"
    c = (cwe or "").upper()
    if c in _STACK_CWES:
        return "stack"
    if c in _HEAP_CWES:
        return "heap"
    t = (finding_type or "").lower()
    if "stack" in t:
        return "stack"
    if "heap" in t:
        return "heap"
    return "other"


def _norm_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    ev = f.get("evidence") or {}
    cwe = ev.get("cwe") or f.get("cwe")
    crash_kind = ev.get("crash_kind")
    return {
        "type": f.get("type"),
        "overflow_class": classify_overflow(cwe=cwe, crash_kind=crash_kind, finding_type=f.get("type")),
        "severity": f.get("severity"),
        "tier": f.get("confidence_tier") or f.get("tier"),
        "cwe": cwe,
        "symbol": ev.get("symbol") or ev.get("function"),
        "address": f.get("address"),
        "description": f.get("description"),
        "source": ev.get("source") or ("sandbox_replay" if crash_kind else "static"),
    }


def build_dump(crash: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a crash finding into a readable crash dump (backtrace + signal)."""
    ev = crash.get("evidence") or {}
    frames = ev.get("frames") or []
    lines = [
        f"signal:     {ev.get('signal')}",
        f"crash_kind: {ev.get('crash_kind')}",
        f"detail:     {ev.get('detail')}",
        f"stack_hash: {ev.get('stack_hash')}",
        f"tier:       {crash.get('confidence_tier')}",
        "backtrace:",
    ]
    for i, fr in enumerate(frames):
        loc = fr.get("location") or ""
        lines.append(f"  #{i} {fr.get('function', '?')} {('@ ' + fr.get('address')) if fr.get('address') else ''} {loc}".rstrip())
    return {
        "signal": ev.get("signal"),
        "crash_kind": ev.get("crash_kind"),
        "stack_hash": ev.get("stack_hash"),
        "overflow_class": classify_overflow(crash_kind=ev.get("crash_kind"), cwe=ev.get("cwe")),
        "frames": frames,
        "text": "\n".join(lines),
    }


def shape_deep_result(*, input_kind: str, static_findings: List[Dict[str, Any]],
                      crash_findings: Optional[List[Dict[str, Any]]] = None,
                      compiler: Optional[Dict[str, Any]] = None,
                      exploit: Optional[Dict[str, Any]] = None,
                      binary_name: Optional[str] = None,
                      sandbox_available: bool = False) -> Dict[str, Any]:
    """Shape engine outputs into the detailed result the Deep Analysis UI renders."""
    crash_findings = crash_findings or []
    findings = [_norm_finding(f) for f in static_findings] + [_norm_finding(c) for c in crash_findings]
    overflow = [f for f in findings if f["overflow_class"] in ("stack", "heap")]
    confirmed = [c for c in crash_findings if c.get("confidence_tier") == "confirmed"]
    dumps = [build_dump(c) for c in (confirmed or [c for c in crash_findings if (c.get("evidence") or {}).get("frames")])]
    return {
        "input_kind": input_kind,
        "binary": binary_name,
        "compiler": compiler,
        "sandbox_available": sandbox_available,
        "summary": {
            "total_findings": len(findings),
            "stack": sum(1 for f in findings if f["overflow_class"] == "stack"),
            "heap": sum(1 for f in findings if f["overflow_class"] == "heap"),
            "confirmed": len(confirmed),
            "dynamic_ran": bool(crash_findings) or sandbox_available,
        },
        "findings": findings,
        "overflow_findings": overflow,
        "dumps": dumps,
        "exploit": exploit,
    }


# C/C++ source languages we can bridge into the pipeline.
_COMPILERS = {"c": ["gcc", "cc", "clang"], "cpp": ["g++", "clang++"]}
_SRC_EXT = {"c": ".c", "cpp": ".cpp"}


def compile_source(source: str, *, language: str = "c", timeout: int = 60,
                   workdir: Optional[str] = None) -> Dict[str, Any]:
    """Compile C/C++ source to a debuggable, ASan-instrumented binary for the
    overflow pipeline. Returns {ok, binary_path, compiler, stderr}. Intended to
    run inside the locked-down sandbox in production; compilation only (the
    binary is not executed here)."""
    language = language.lower()
    if language not in _COMPILERS:
        return {"ok": False, "stderr": f"unsupported language: {language}", "binary_path": None, "compiler": None}
    cc = next((c for c in _COMPILERS[language] if shutil.which(c)), None)
    if not cc:
        return {"ok": False, "stderr": f"no compiler found for {language}", "binary_path": None, "compiler": None}

    wd = workdir or tempfile.mkdtemp(prefix="deep_src_")
    src = os.path.join(wd, f"target{_SRC_EXT[language]}")
    out = os.path.join(wd, "target")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(source)
    cmd = [cc, "-g", "-fsanitize=address", "-fno-omit-frame-pointer",
           "-fno-stack-protector", "-O0", "-o", out, src]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=wd)
    except subprocess.TimeoutExpired:
        return {"ok": False, "stderr": "compilation timed out", "binary_path": None, "compiler": cc}
    ok = proc.returncode == 0 and os.path.exists(out)
    return {"ok": ok, "binary_path": out if ok else None, "compiler": cc,
            "stderr": (proc.stderr or "").strip()[:4000]}


def confirm_with_input(binary_path: str, crashing_input: bytes, *,
                       config: Optional[Dict[str, Any]] = None, input_mode: str = "stdin") -> Optional[Dict[str, Any]]:
    """Deterministically confirm a crash from a KNOWN crashing input: replay it
    under gdb in the sandbox twice and classify (crash_triage). Returns a crash
    finding dict (confirmed if both replays match) or None if it did not crash.

    Use this when a crashing input is already known - it does not wait for the
    fuzzer to rediscover it. Requires the sandbox image + docker; the binary runs
    only inside the locked-down sandbox container."""
    import shutil
    import uuid
    from pathlib import Path

    from siorf.binary_analysis.sandbox.runner import SandboxFuzzSession
    from siorf.binary_analysis.sandbox.crash_triage import crash_finding, parse_gdb_output

    session = SandboxFuzzSession(config)
    job = Path(session.cfg["work_root"]) / f"siorf-confirm-{uuid.uuid4().hex[:10]}"
    (job / "work" / "replay").mkdir(parents=True)
    try:
        shutil.copyfile(binary_path, job / "target")
        os.chmod(job / "target", 0o555)
        (job / "work" / "replay" / "crash0000").write_bytes(crashing_input or b"\n")
        host_dir = session._host_path(job)
        replays = [parse_gdb_output(session._replay(host_dir, "crash0000", input_mode)) for _ in range(2)]
        return crash_finding(crashing_input, replays, input_mode=input_mode)
    finally:
        shutil.rmtree(job, ignore_errors=True)


def _extract(result: Dict[str, Any], keys: tuple) -> List[Dict[str, Any]]:
    for k in keys:
        v = result.get(k)
        if isinstance(v, list) and v:
            return [x if isinstance(x, dict) else getattr(x, "__dict__", {}) for x in v]
    return []


async def run_deep_analysis(engine: Any, *, binary_path: Optional[str] = None,
                            source: Optional[str] = None, language: str = "c",
                            fuzz: bool = True, sandbox_available: bool = False,
                            poc_input: Optional[bytes] = None,
                            sandbox_config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Orchestrate: (compile source ->) static analyze (-> fuzz) -> shape.
    `engine` is a BinaryAnalysisEngine. No exploit here - that stays on the
    admin-gated endpoint."""
    compiler = None
    input_kind = "binary"
    if source is not None:
        input_kind = "source"
        compiler = compile_source(source, language=language)
        if not compiler.get("ok"):
            return shape_deep_result(input_kind="source", static_findings=[], compiler=compiler,
                                     sandbox_available=sandbox_available)
        binary_path = compiler["binary_path"]

    analyze = await engine.analyze_binary(binary_path, analysis_type="comprehensive")
    # analyze_binary nests findings under static_analysis / dynamic_analysis.
    static_blob = analyze.get("static_analysis") if isinstance(analyze.get("static_analysis"), dict) else analyze
    static_findings = _extract(static_blob, ("vulnerabilities", "findings"))
    dyn_blob = analyze.get("dynamic_analysis") if isinstance(analyze.get("dynamic_analysis"), dict) else {}
    crash_findings = _extract(dyn_blob, ("findings", "crashes", "vulnerabilities"))

    # A known crashing input confirms deterministically (no fuzzer rediscovery).
    if poc_input is not None and sandbox_available and binary_path:
        confirmed = confirm_with_input(binary_path, poc_input, config=sandbox_config)
        if confirmed:
            crash_findings = [confirmed] + crash_findings

    if fuzz and sandbox_available and not crash_findings:
        fz = await engine.fuzz_binary(binary_path)
        fz_blob = fz.get("dynamic_analysis") if isinstance(fz.get("dynamic_analysis"), dict) else fz
        crash_findings = _extract(fz_blob, ("findings", "crashes", "vulnerabilities"))

    return shape_deep_result(
        input_kind=input_kind, static_findings=static_findings, crash_findings=crash_findings,
        compiler=compiler, binary_name=os.path.basename(binary_path) if binary_path else None,
        sandbox_available=sandbox_available,
    )
