"""External binary tool runners gated by PATH presence.

Each runner returns a structured dict. When the tool binary is not on PATH
(or GHIDRA_INSTALL_DIR for headless), the result has ``available=False`` and
never pretends success. Commands are read-only / analysis-oriented; they do
not invent findings when tools are missing.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_TIMEOUT_SECONDS = 120.0


def _which_any(names: Sequence[str]) -> Optional[str]:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _ghidra_headless_path() -> Optional[str]:
    direct = _which_any(("analyzeHeadless", "analyzeHeadless.bat"))
    if direct:
        return direct
    install = os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("SIORF_GHIDRA_HOME")
    if not install:
        return None
    root = Path(install)
    candidates = [
        root / "support" / "analyzeHeadless",
        root / "support" / "analyzeHeadless.bat",
        root / "analyzeHeadless",
        root / "analyzeHeadless.bat",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _unavailable(tool: str, reason: str) -> Dict[str, Any]:
    return {
        "tool": tool,
        "available": False,
        "success": False,
        "executable": None,
        "stdout": "",
        "stderr": "",
        "returncode": None,
        "parsed": {},
        "message": reason,
        "reason": reason,
    }


def _run_cmd(
    tool: str,
    executable: str,
    argv: List[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "tool": tool,
            "available": True,
            "success": False,
            "executable": executable,
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "") if isinstance(exc.stderr, str) else f"Timed out after {timeout}s",
            "returncode": None,
            "parsed": {},
            "message": f"{tool} timed out after {timeout}s",
            "argv": argv,
        }
    except OSError as exc:
        return {
            "tool": tool,
            "available": True,
            "success": False,
            "executable": executable,
            "stdout": "",
            "stderr": str(exc),
            "returncode": None,
            "parsed": {},
            "message": f"{tool} failed to start: {exc}",
            "argv": argv,
        }

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    return {
        "tool": tool,
        "available": True,
        "success": completed.returncode == 0,
        "executable": executable,
        "stdout": stdout[:100_000],
        "stderr": stderr[:50_000],
        "returncode": completed.returncode,
        "parsed": {},
        "message": "ok" if completed.returncode == 0 else f"{tool} exited with code {completed.returncode}",
        "argv": argv,
    }


def resolve_tool(tool: str) -> Dict[str, Any]:
    """Return PATH / install resolution for a supported adapter tool."""
    key = (tool or "").strip().lower()
    if key in {"ghidra", "analyzeheadless", "ghidra_headless"}:
        path = _ghidra_headless_path()
        return {
            "tool": "ghidra",
            "available": bool(path),
            "executable": path,
            "binary": path,
            "message": "Ghidra analyzeHeadless found" if path else (
                "Ghidra headless not found (install Ghidra and set GHIDRA_INSTALL_DIR "
                "or put analyzeHeadless on PATH)"
            ),
        }
    if key in {"rizin", "rz", "rz-bin"}:
        path = _which_any(("rizin", "rz", "rz-bin"))
        return {
            "tool": "rizin",
            "available": bool(path),
            "executable": path,
            "binary": path,
            "message": "rizin found" if path else "rizin/rz-bin not found on PATH",
        }
    if key in {"objdump"}:
        path = shutil.which("objdump")
        return {
            "tool": "objdump",
            "available": bool(path),
            "executable": path,
            "binary": path,
            "message": "objdump found" if path else "objdump not found on PATH",
        }
    if key in {"radare2", "r2"}:
        path = _which_any(("r2", "radare2"))
        return {"tool": "radare2", "available": bool(path), "executable": path, "binary": path,
                "message": "radare2 found" if path else "radare2 not found on PATH"}
    if key in {"yara"}:
        path = shutil.which("yara")
        if path:
            return {"tool": "yara", "available": True, "executable": path, "binary": path,
                    "message": "yara CLI found"}
        # No CLI: the baked yara-python library serves as the engine.
        try:
            import yara as _yara  # type: ignore  # noqa: F401
            return {"tool": "yara", "available": True, "executable": "yara-python", "binary": None,
                    "message": "yara-python library available (no CLI)"}
        except Exception:  # noqa: BLE001
            return {"tool": "yara", "available": False, "executable": None, "binary": None,
                    "message": "yara CLI and yara-python both unavailable"}
    if key in {"jadx"}:
        path = _which_any(("jadx",))
        return {"tool": "jadx", "available": bool(path), "executable": path, "binary": path,
                "message": "jadx found" if path else "jadx not found on PATH"}
    return {
        "tool": key or tool,
        "available": False,
        "executable": None,
        "binary": None,
        "message": f"Unknown adapter tool: {tool}",
    }


def adapter_status() -> Dict[str, Any]:
    """Structured status for all optional external adapters."""
    tools = {
        "ghidra": resolve_tool("ghidra"),
        "rizin": resolve_tool("rizin"),
        "objdump": resolve_tool("objdump"),
        "radare2": resolve_tool("radare2"),
        "yara": resolve_tool("yara"),
        "jadx": resolve_tool("jadx"),
        "angr": angr_available(),
    }
    return {
        "available": any(t["available"] for t in tools.values()),
        "tools": tools,
        # Flat keys kept for callers that expect adapter_status()["ghidra"]["available"]
        "ghidra": tools["ghidra"],
        "rizin": tools["rizin"],
        "objdump": tools["objdump"],
        "radare2": tools["radare2"],
        "yara": tools["yara"],
        "jadx": tools["jadx"],
        "angr": tools["angr"],
        "message": "External adapter status",
    }


def run_objdump(
    binary_path: str,
    *,
    flags: Optional[Sequence[str]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Run objdump against a binary; returns available=False if missing."""
    resolved = resolve_tool("objdump")
    if not resolved["available"] or not resolved["executable"]:
        return _unavailable("objdump", resolved["message"])
    path = Path(binary_path)
    if not path.is_file():
        return {
            **_unavailable("objdump", f"Binary not found: {binary_path}"),
            "available": True,
            "executable": resolved["executable"],
            "reason": "binary_missing",
        }
    argv = [resolved["executable"], *(flags or ("-d", "-h")), str(path)]
    result = _run_cmd("objdump", resolved["executable"], argv, timeout=timeout)
    if result["success"] and result["stdout"]:
        result["parsed"] = {
            "line_count": result["stdout"].count("\n") + 1,
            "preview": result["stdout"][:2000],
        }
        result["sections"] = [
            line.strip()
            for line in result["stdout"].splitlines()
            if line.strip().startswith((" ", "\t")) and "  " in line.strip()
        ][:200]
    result["reason"] = None if result["success"] else result["message"]
    return result


def run_rizin(
    binary_path: str,
    *,
    commands: Optional[Sequence[str]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Run rizin with a safe read-only command batch (default: info JSON)."""
    resolved = resolve_tool("rizin")
    if not resolved["available"] or not resolved["executable"]:
        return _unavailable("rizin", resolved["message"])
    path = Path(binary_path)
    if not path.is_file():
        return {
            **_unavailable("rizin", f"Binary not found: {binary_path}"),
            "available": True,
            "executable": resolved["executable"],
            "reason": "binary_missing",
        }
    exe_name = Path(resolved["executable"]).name.lower()
    cmds = list(commands) if commands else ["iIj"]
    if exe_name.startswith("rz-bin"):
        argv = [resolved["executable"], "-I", "-j", str(path)]
    else:
        joined = ";".join(cmds) + ";q"
        argv = [resolved["executable"], "-N", "-q", "-e", "scr.color=0", "-c", joined, str(path)]
    result = _run_cmd("rizin", resolved["executable"], argv, timeout=timeout)
    if result["stdout"].strip():
        try:
            result["parsed"] = json.loads(result["stdout"])
        except json.JSONDecodeError:
            result["parsed"] = {"preview": result["stdout"][:2000]}
    result["reason"] = None if result["success"] else result["message"]
    return result


def run_rizin_info(binary_path: str) -> Dict[str, Any]:
    """Compatibility alias for rizin info dump."""
    return run_rizin(binary_path)


def run_radare2(
    binary_path: str,
    *,
    commands: Optional[Sequence[str]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Run radare2 (r2) read-only command batch. Default: info + function list
    + imports as JSON (iIj for info). Shares rizin's command grammar."""
    resolved = resolve_tool("radare2")
    if not resolved["available"] or not resolved["executable"]:
        return _unavailable("radare2", resolved["message"])
    path = Path(binary_path)
    if not path.is_file():
        return {**_unavailable("radare2", f"Binary not found: {binary_path}"),
                "available": True, "executable": resolved["executable"], "reason": "binary_missing"}
    cmds = list(commands) if commands else ["aa", "iIj", "aflj", "iij"]
    joined = ";".join(cmds) + ";q"
    argv = [resolved["executable"], "-N", "-q", "-e", "scr.color=0", "-c", joined, str(path)]
    result = _run_cmd("radare2", resolved["executable"], argv, timeout=timeout)
    if result["stdout"].strip():
        # Output is several JSON blocks; keep a preview + try to parse the first.
        result["parsed"] = {"preview": result["stdout"][:4000]}
    result["reason"] = None if result["success"] else result["message"]
    return result


def run_yara(
    binary_path: str,
    rules_path: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Run YARA for malware/indicator matching.

    Uses the ``yara`` CLI when present; otherwise falls back to the baked
    ``yara-python`` library so the adapter still works on images that ship the
    Python binding but not the standalone CLI. Only reports unavailable when
    neither is present.
    """
    path = Path(binary_path)
    rpath = Path(rules_path)
    if not path.is_file():
        return {**_unavailable("yara", f"Binary not found: {binary_path}"),
                "available": True, "reason": "binary_missing"}
    if not rpath.is_file():
        return {**_unavailable("yara", f"Rules not found: {rules_path}"),
                "available": True, "reason": "rules_missing"}

    resolved = resolve_tool("yara")
    if resolved["available"] and resolved["executable"]:
        argv = [resolved["executable"], "-s", str(rpath), str(path)]
        result = _run_cmd("yara", resolved["executable"], argv, timeout=timeout)
        matches = [line.split()[0] for line in (result["stdout"] or "").splitlines()
                   if line.strip() and not line.startswith("0x")]
        result["parsed"] = {"matches": matches, "match_count": len(set(matches)), "engine": "yara-cli"}
        result["reason"] = None if result["success"] else result["message"]
        return result

    # --- Fallback: yara-python library (baked into the image) ---
    try:
        import yara as _yara  # type: ignore
    except Exception as exc:  # noqa: BLE001
        return _unavailable("yara", f"yara CLI and yara-python both unavailable: {exc}")
    try:
        rules = _yara.compile(filepath=str(rpath))
        hits = rules.match(str(path), timeout=int(timeout))
        matches = [getattr(m, "rule", str(m)) for m in hits]
        return {
            "tool": "yara",
            "available": True,
            "success": True,
            "executable": "yara-python",
            "stdout": "\n".join(matches),
            "stderr": "",
            "returncode": 0,
            "parsed": {"matches": matches, "match_count": len(set(matches)), "engine": "yara-python"},
            "message": "",
            "reason": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {**_unavailable("yara", f"yara-python scan failed: {exc}"),
                "available": True, "executable": "yara-python"}


def run_jadx(
    apk_path: str,
    *,
    out_dir: Optional[str] = None,
    timeout: float = 600.0,
) -> Dict[str, Any]:
    """Decompile an APK/DEX to Java with jadx; returns a summary (java file
    count, manifest) so the mobile engine can inspect the recovered source."""
    resolved = resolve_tool("jadx")
    if not resolved["available"] or not resolved["executable"]:
        return _unavailable("jadx", resolved["message"])
    path = Path(apk_path)
    if not path.is_file():
        return {**_unavailable("jadx", f"APK not found: {apk_path}"),
                "available": True, "executable": resolved["executable"], "reason": "apk_missing"}
    created = False
    dest = Path(out_dir) if out_dir else Path(tempfile.mkdtemp(prefix="siorf-jadx-"))
    if not out_dir:
        created = True
    try:
        argv = [resolved["executable"], "-d", str(dest), "--no-res", str(path)]
        result = _run_cmd("jadx", resolved["executable"], argv, timeout=timeout)
        java_files = list(dest.rglob("*.java"))
        manifest = dest / "resources" / "AndroidManifest.xml"
        result["parsed"] = {
            "java_files": len(java_files),
            "sample_classes": [str(p.relative_to(dest)) for p in java_files[:40]],
            "manifest_present": manifest.is_file(),
            "out_dir": str(dest),
        }
        result["reason"] = None if result["success"] else result["message"]
        return result
    finally:
        if created:
            shutil.rmtree(dest, ignore_errors=True)


def run_ghidra_headless(
    binary_path: str,
    project_dir: Optional[str] = None,
    project_name: str = "siorf_adapter",
    *,
    script: Optional[str] = None,
    script_name: Optional[str] = None,
    timeout_sec: Optional[float] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Invoke Ghidra analyzeHeadless against a binary when installed."""
    resolved = resolve_tool("ghidra")
    if not resolved["available"] or not resolved["executable"]:
        return _unavailable("ghidra", resolved["message"])
    path = Path(binary_path)
    if not path.is_file():
        return {
            **_unavailable("ghidra", f"Binary not found: {binary_path}"),
            "available": True,
            "executable": resolved["executable"],
            "reason": "binary_missing",
        }

    timeout_val = float(
        timeout
        if timeout is not None
        else timeout_sec
        if timeout_sec is not None
        else max(DEFAULT_TIMEOUT_SECONDS, 300.0)
    )
    post_script = script_name or script

    def _execute(project_root: Path) -> Dict[str, Any]:
        argv = [
            resolved["executable"],
            str(project_root),
            project_name,
            "-import",
            str(path),
            "-deleteProject",
        ]
        if post_script:
            argv.extend(["-postScript", post_script])
        result = _run_cmd("ghidra", resolved["executable"], argv, timeout=timeout_val)
        result["parsed"] = {
            "project_name": project_name,
            "binary": str(path),
            "note": "Headless import/analyze completed" if result["success"] else "Headless run did not succeed",
        }
        result["reason"] = None if result["success"] else result["message"]
        return result

    if project_dir:
        return _execute(Path(project_dir))
    with tempfile.TemporaryDirectory(prefix="siorf_ghidra_") as tmp:
        project_root = Path(tmp) / "project"
        project_root.mkdir(parents=True, exist_ok=True)
        return _execute(project_root)


def angr_available() -> Dict[str, Any]:
    try:
        import angr  # noqa: F401
        return {"tool": "angr", "available": True, "message": "angr importable"}
    except Exception as exc:  # noqa: BLE001
        return {"tool": "angr", "available": False, "message": f"angr not importable: {exc}"}


def run_angr(binary_path: str, *, timeout: float = 300.0, max_functions: int = 4000) -> Dict[str, Any]:
    """Bounded angr load + fast CFG + function inventory + simple risk markers.

    Symbolic execution/exploit-path solving is intentionally capped (CFGFast,
    no full symbolic exploration) so this stays a safe, time-bounded enrichment
    rather than an unbounded solver run.
    """
    probe = angr_available()
    if not probe["available"]:
        return _unavailable("angr", probe["message"])
    path = Path(binary_path)
    if not path.is_file():
        return {**_unavailable("angr", f"Binary not found: {binary_path}"),
                "available": True, "reason": "binary_missing"}
    try:
        import angr
        import logging as _logging
        _logging.getLogger("angr").setLevel(_logging.ERROR)
        _logging.getLogger("cle").setLevel(_logging.ERROR)
        proj = angr.Project(str(path), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, show_progressbar=False)
        funcs = list(cfg.kb.functions.values())[:max_functions]
        dangerous = {"system", "exec", "popen", "strcpy", "strcat", "sprintf", "gets", "scanf", "memcpy"}
        risky = sorted({f.name for f in funcs if f.name and f.name.strip("_") in dangerous})
        parsed = {
            "arch": str(proj.arch.name),
            "entry": hex(proj.entry),
            "functions": len(funcs),
            "risky_imports_referenced": risky,
            "pic": bool(getattr(proj.loader.main_object, "pic", False)),
        }
        return {"tool": "angr", "available": True, "success": True, "parsed": parsed,
                "message": "ok", "stdout": "", "stderr": "", "returncode": 0, "reason": None}
    except Exception as exc:  # noqa: BLE001
        return {"tool": "angr", "available": True, "success": False, "parsed": {},
                "message": f"angr analysis failed: {exc}", "reason": str(exc)[:200],
                "stdout": "", "stderr": "", "returncode": 1}


# Client-supplied options are untrusted. Reverse-engineering command languages
# reach the shell and the filesystem, so only exact, read-only values pass.
ALLOWED_R2_COMMANDS = frozenset({
    "aa", "aaa", "afl", "aflj", "iI", "iIj", "ii", "iij", "iE", "iEj", "iS", "iSj", "iz", "izj", "ie",
})
ALLOWED_OBJDUMP_FLAGS = frozenset({
    "-d", "-D", "-h", "-x", "-f", "-p", "-t", "-T", "-r", "-R", "-s",
    "--disassemble", "--disassemble-all", "--section-headers", "--all-headers",
    "--file-headers", "--private-headers", "--syms", "--dynamic-syms",
})
MAX_ADAPTER_TIMEOUT_SECONDS = 600.0
_ALLOWED_OPTIONS = {
    "ghidra": set(), "rizin": {"commands"}, "radare2": {"commands"}, "objdump": {"flags"},
    "yara": {"rules_path"}, "jadx": set(), "angr": set(),
}
_TOOL_ALIASES = {"analyzeheadless": "ghidra", "ghidra_headless": "ghidra", "rz": "rizin",
                 "rz-bin": "rizin", "r2": "radare2"}


class AdapterOptionError(ValueError):
    """A client-supplied adapter option is not permitted."""


def _allowed_list(options: Dict[str, Any], key: str, allowed: frozenset) -> Optional[List[str]]:
    values = options.get(key)
    if values in (None, []):
        return None
    if not isinstance(values, (list, tuple)) or len(values) > len(allowed) \
            or not all(isinstance(v, str) and v in allowed for v in values):
        raise AdapterOptionError(f"'{key}' accepts only: {', '.join(sorted(allowed))}")
    return list(values)


def _rules_file(value: Any) -> str:
    """A YARA rules file inside the administrator-configured rules directory."""
    root = os.environ.get("SIORF_YARA_RULES_DIR")
    if not root:
        raise AdapterOptionError("YARA is disabled until an administrator sets SIORF_YARA_RULES_DIR")
    base = Path(root).resolve()
    candidate = (base / str(value or "")).resolve()
    if not candidate.is_relative_to(base) or not candidate.is_file():
        raise AdapterOptionError("rules_path must name a rules file inside the configured rules directory")
    return str(candidate)


def validate_options(tool: str, options: Dict[str, Any]) -> Dict[str, Any]:
    key = _TOOL_ALIASES.get(tool, tool)
    if key not in _ALLOWED_OPTIONS:
        return {}
    # Empty values are what a form sends for "not set".
    given = {k: v for k, v in options.items() if v not in (None, "", [])}
    unknown = set(given) - _ALLOWED_OPTIONS[key] - {"timeout"}
    if unknown:
        raise AdapterOptionError(f"Option(s) not permitted for {key}: {', '.join(sorted(unknown))}")
    clean: Dict[str, Any] = {}
    if "timeout" in given:
        try:
            timeout = float(given["timeout"])
        except (TypeError, ValueError) as exc:
            raise AdapterOptionError("timeout must be a number of seconds") from exc
        if not 1.0 <= timeout <= MAX_ADAPTER_TIMEOUT_SECONDS:
            raise AdapterOptionError(f"timeout must be between 1 and {int(MAX_ADAPTER_TIMEOUT_SECONDS)}")
        clean["timeout"] = timeout
    if key in ("rizin", "radare2"):
        clean["commands"] = _allowed_list(given, "commands", ALLOWED_R2_COMMANDS)
    if key == "objdump":
        clean["flags"] = _allowed_list(given, "flags", ALLOWED_OBJDUMP_FLAGS)
    if key == "yara":
        clean["rules_path"] = _rules_file(given.get("rules_path"))
    return clean


def run_adapter(
    tool: str,
    binary_path: str,
    *,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Dispatch to a concrete adapter by tool name.

    Raises AdapterOptionError for any option outside the allowlist.
    """
    key = (tool or "").strip().lower()
    options = validate_options(key, options or {})
    timeout = float(options.get("timeout", DEFAULT_TIMEOUT_SECONDS))
    if key in {"ghidra", "analyzeheadless", "ghidra_headless"}:
        return run_ghidra_headless(
            binary_path,
            timeout=float(options.get("timeout", max(DEFAULT_TIMEOUT_SECONDS, 300.0))),
        )
    if key in {"rizin", "rz", "rz-bin"}:
        cmds = options.get("commands")
        return run_rizin(
            binary_path,
            commands=cmds if isinstance(cmds, (list, tuple)) else None,
            timeout=timeout,
        )
    if key == "objdump":
        flags = options.get("flags")
        return run_objdump(
            binary_path,
            flags=flags if isinstance(flags, (list, tuple)) else None,
            timeout=timeout,
        )
    if key in {"radare2", "r2"}:
        cmds = options.get("commands")
        return run_radare2(
            binary_path,
            commands=cmds if isinstance(cmds, (list, tuple)) else None,
            timeout=timeout,
        )
    if key == "yara":
        return run_yara(binary_path, str(options.get("rules_path") or ""), timeout=timeout)
    if key == "jadx":
        return run_jadx(binary_path, timeout=float(options.get("timeout", 600.0)))
    if key == "angr":
        return run_angr(binary_path, timeout=float(options.get("timeout", 300.0)))
    return _unavailable(key or tool, f"Unknown adapter tool: {tool}")
