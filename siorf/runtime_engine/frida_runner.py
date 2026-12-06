"""
Frida CLI runner — spawns `frida` with a bundled script and streams stdout lines.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
from pathlib import Path
from typing import AsyncIterator, Callable, List, Optional, Awaitable

ALLOWED_SCRIPTS = frozenset({"ssl_bypass", "webview_hook"})


def scripts_dir() -> Path:
    return Path(__file__).resolve().parent / "scripts"


def resolve_script_path(name: str) -> Path:
    if name not in ALLOWED_SCRIPTS:
        raise ValueError(f"Unknown Frida script: {name}")
    path = scripts_dir() / f"{name}.js"
    if not path.is_file():
        raise FileNotFoundError(str(path))
    return path


# Android package name or iOS bundle identifier (same rule as mobile/dynamic_frida.py).
_APP_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*(\.[A-Za-z0-9_\-]+)+")
_DEVICE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}")
# Frida device ids that mean the machine this server runs on.
_LOCAL_DEVICE_IDS = frozenset({"local", "socket", "barebone"})


def validate_target(package: str, device_id: Optional[str] = None) -> None:
    """Only an application identifier, and never on the server's own system."""
    if len(package) > 255 or not _APP_IDENTIFIER.fullmatch(package):
        raise ValueError("package must be an application identifier such as com.example.app")
    if device_id is not None and (
        not _DEVICE_ID.fullmatch(device_id) or device_id.lower() in _LOCAL_DEVICE_IDS
    ):
        raise ValueError("device_id must name a connected USB or remote device")


def resolve_frida_executable(*, required: bool = True) -> str:
    """
    Resolve the Frida CLI path. No silent fallback to a bare 'frida' string.
    Set FRIDA_BIN to an absolute path or a name found on PATH.
    """
    env = (os.environ.get("FRIDA_BIN") or "").strip()
    candidates: List[str] = []
    if env:
        candidates.append(env)
    candidates.append("frida")
    for name in candidates:
        if not name:
            continue
        if os.path.isabs(name) and os.path.isfile(name):
            return name
        found = shutil.which(name)
        if found:
            return found
    if not required:
        return ""
    raise RuntimeError(
        "Frida CLI not found on PATH. Install Frida (https://frida.re/docs/installation/) "
        "or set FRIDA_BIN to the frida executable path."
    )


def frida_executable() -> str:
    """Backward-compatible alias; raises if Frida is missing."""
    return resolve_frida_executable(required=True)


async def stream_frida_logs(
    package: str,
    script_name: str,
    on_line: Callable[[str], Awaitable[None]],
    device_id: Optional[str] = None,
) -> int:
    """
    Run `frida (-U | -D DEVICE) -f PACKAGE -l script --no-pause` (spawn).
    Without device_id the USB device is used; the local system is never targeted.
    Calls on_line for each stdout/stderr line. Returns process return code.
    """
    validate_target(package, device_id)
    script_path = resolve_script_path(script_name)

    if os.environ.get("SIORF_FRIDA_DRY_RUN", "").lower() in ("1", "true", "yes"):
        await on_line("[siorf] FRIDA_DRY_RUN=1 — not spawning frida")
        return 0

    exe = resolve_frida_executable(required=True)
    device = ["-D", device_id] if device_id else ["-U"]
    cmd: List[str] = [exe, *device, "-f", package, "-l", str(script_path), "--no-pause"]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )

    assert proc.stdout is not None
    try:
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            await on_line(line.decode(errors="replace").rstrip())
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                proc.kill()
    code = await proc.wait() if proc.returncode is None else proc.returncode
    return int(code or 0)


async def iter_frida_lines(package: str, script_name: str) -> AsyncIterator[str]:
    queue: asyncio.Queue[Optional[str]] = asyncio.Queue()

    async def _push(line: str) -> None:
        await queue.put(line)

    async def _run() -> None:
        try:
            await stream_frida_logs(package, script_name, _push)
        finally:
            await queue.put(None)

    task = asyncio.create_task(_run())
    try:
        while True:
            item = await queue.get()
            if item is None:
                break
            yield item
    finally:
        await task
