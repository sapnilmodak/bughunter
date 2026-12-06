"""Live debugger bridge (gdb / lldb) — real when present, explicit when not.

No fake success: if neither debugger is on PATH, callers get
``available=False`` with a clear message. Only the fixed introspection commands
listed in ALLOWED_COMMANDS can run: a debugger command line can execute shell
commands (``shell``, ``!``, ``python``), so free-form commands are never
accepted.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_TIMEOUT_SECONDS = 30.0

# Matched exactly (no prefixes, no arguments). None of these run the target.
ALLOWED_COMMANDS = {
    "gdb": (
        "info files", "info target", "info functions", "info variables",
        "info sharedlibrary", "show architecture", "disassemble main",
    ),
    "lldb": ("image list", "target modules list", "image dump sections", "image dump symtab"),
}


class DebuggerCommandError(ValueError):
    """A requested debugger command is not on the allowlist."""


def validate_commands(debugger: str, commands: Sequence[str]) -> List[str]:
    allowed = ALLOWED_COMMANDS[debugger]
    rejected = [cmd for cmd in commands if cmd not in allowed]
    if rejected or len(commands) > len(allowed):
        raise DebuggerCommandError(
            f"Only these {debugger} commands are allowed: {', '.join(allowed)}"
        )
    return list(commands)


def _which_debugger() -> Dict[str, Any]:
    gdb = shutil.which("gdb")
    lldb = shutil.which("lldb")
    preferred = None
    if gdb:
        preferred = "gdb"
    elif lldb:
        preferred = "lldb"
    return {
        "gdb": gdb,
        "lldb": lldb,
        "preferred": preferred,
        "available": bool(preferred),
    }


def bridge_status() -> Dict[str, Any]:
    """Report whether a live debugger binary is available."""
    resolved = _which_debugger()
    if not resolved["available"]:
        return {
            "available": False,
            "success": False,
            "debugger": None,
            "executable": None,
            "gdb": None,
            "lldb": None,
            "message": "Neither gdb nor lldb found on PATH; debugger bridge unavailable",
        }
    name = resolved["preferred"]
    return {
        "available": True,
        "success": True,
        "debugger": name,
        "executable": resolved[name],
        "gdb": resolved["gdb"],
        "lldb": resolved["lldb"],
        "message": f"{name} available",
    }


def _run(argv: List[str], *, timeout: float) -> Dict[str, Any]:
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "stdout": "",
            "stderr": f"Timed out after {timeout}s",
            "returncode": None,
        }
    except OSError as exc:
        return {
            "success": False,
            "stdout": "",
            "stderr": str(exc),
            "returncode": None,
        }
    return {
        "success": completed.returncode == 0,
        "stdout": (completed.stdout or "")[:50_000],
        "stderr": (completed.stderr or "")[:20_000],
        "returncode": completed.returncode,
    }


def probe_debugger(*, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Run a version probe against the preferred debugger. Never fakes success."""
    status = bridge_status()
    if not status["available"]:
        return {**status, "probe": {}}

    debugger = status["debugger"]
    exe = status["executable"]
    if debugger == "gdb":
        run = _run([exe, "--batch", "--version"], timeout=timeout)
    else:
        run = _run([exe, "--version"], timeout=timeout)

    return {
        "available": True,
        "success": bool(run["success"]),
        "debugger": debugger,
        "executable": exe,
        "gdb": status.get("gdb"),
        "lldb": status.get("lldb"),
        "probe": {
            "stdout": run["stdout"],
            "stderr": run["stderr"],
            "returncode": run["returncode"],
        },
        "message": "Debugger probe ok" if run["success"] else "Debugger probe failed",
    }


def inspect_binary(
    binary_path: str,
    *,
    commands: Optional[Sequence[str]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Load a binary under gdb/lldb batch mode for safe file introspection.

    Does not start a live attach session to a remote process. Returns
    ``available=False`` when no debugger is installed.
    """
    status = bridge_status()
    if not status["available"]:
        return {
            **status,
            "binary": binary_path,
            "output": "",
            "commands": [],
        }

    debugger = status["debugger"]
    default = ["info files", "info target"] if debugger == "gdb" else ["image list", "target modules list"]
    cmds = validate_commands(debugger, list(commands) if commands else default)

    path = Path(binary_path)
    if not path.is_file():
        return {
            "available": True,
            "success": False,
            "debugger": status["debugger"],
            "executable": status["executable"],
            "binary": binary_path,
            "output": "",
            "commands": [],
            "message": f"Binary not found: {binary_path}",
        }

    exe = status["executable"]
    if debugger == "gdb":
        # The file is untrusted: ignore init files and never auto-load the
        # scripts a binary can name in itself.
        argv = [exe, "-nx", "--batch", "--quiet", "-iex", "set auto-load off"]
        for cmd in cmds:
            argv.extend(["-ex", cmd])
        argv.append(str(path.resolve()))
    else:
        argv = [exe, "--no-lldbinit", "-b"]
        for cmd in cmds:
            argv.extend(["-o", cmd])
        argv.append(str(path.resolve()))

    run = _run(argv, timeout=timeout)
    return {
        "available": True,
        "success": bool(run["success"]),
        "debugger": debugger,
        "executable": exe,
        "binary": str(path),
        "commands": cmds,
        "output": run["stdout"] or run["stderr"],
        "stdout": run["stdout"],
        "stderr": run["stderr"],
        "returncode": run["returncode"],
        "message": "Debugger inspect completed" if run["success"] else "Debugger inspect failed",
    }
