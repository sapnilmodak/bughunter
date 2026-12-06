"""
Parent side of the binary-analysis process: run one job from
siorf/binary_analysis/isolation_jobs.py in a child interpreter that is killed on
timeout or cancellation, so untrusted binaries are never parsed in the caller's
process.

Same approach as siorf/mobile/process.py (a plain subprocess, JSON replies,
nothing unpickled here), plus progress checkpoints: the child writes an event
and waits until this side has finished the caller's progress callback, so a
callback that blocks (a paused analysis) holds the analysis where it is. Time
the child spends held at a checkpoint is not charged against its timeout.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from siorf.binary_analysis.exceptions import BinaryAnalysisError, BinaryParseError
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_POLL_SECONDS = 0.05


class AnalysisProcessError(BinaryAnalysisError, RuntimeError):
    """The analysis process failed, crashed or hit a resource limit."""


class AnalysisTimeout(asyncio.TimeoutError):
    """The analysis process ran out of time and was killed."""


def _setting(name: str, default: float) -> float:
    raw = os.getenv(name)
    try:
        value = float(raw) if raw else default
    except ValueError:
        logger.warning("Ignoring non-numeric %s=%r", name, raw)
        return default
    return value if value > 0 else default


def default_timeout_seconds() -> float:
    return _setting("SIORF_BINARY_ANALYSIS_TIMEOUT_SECONDS", 1800.0)


def memory_limit_bytes() -> int:
    """Address space the child may add on top of what it uses after start-up.
    Generous because Unicorn reserves a large code buffer. Linux only."""
    return int(_setting("SIORF_BINARY_ANALYSIS_MEMORY_BYTES", 4 * 1024 ** 3))


def startup_timeout_seconds() -> float:
    return _setting("SIORF_BINARY_ANALYSIS_STARTUP_TIMEOUT_SECONDS", 120.0)


def encode(value: Any, token: str) -> str:
    """JSON with the same fallbacks the result store applies, except that bytes
    are tagged with a per-job token so the other side gets bytes back."""

    def default(obj: Any) -> Any:
        if isinstance(obj, (bytes, bytearray)):
            return {token: base64.b64encode(bytes(obj)).decode("ascii")}
        if hasattr(obj, "__dict__"):
            return obj.__dict__
        if hasattr(obj, "value"):
            return obj.value
        return str(obj)

    return json.dumps(value, default=default)


def decode(text: str, token: str) -> Any:
    def restore(obj: Dict[str, Any]) -> Any:
        if len(obj) == 1 and token in obj:
            return base64.b64decode(obj[token])
        return obj

    return json.loads(text, object_hook=restore)


def _read(path: Path, token: str) -> Any:
    return decode(path.read_text(encoding="utf-8"), token)


async def run_job(
    job: Callable[..., Any],
    params: Dict[str, Any],
    *,
    timeout_seconds: Optional[float] = None,
    progress_callback: Optional[Callable[..., Any]] = None,
    input_data: Optional[bytes] = None,
    input_suffix: str = ".bin",
) -> Any:
    """Run `job(params, progress_callback)` in a child process and return its
    result. `job` must be a module-level coroutine function. `input_data` is
    handed over as a file named by ``params["path"]``."""
    timeout = timeout_seconds or default_timeout_seconds()
    token = f"__bytes_{uuid.uuid4().hex}"
    with tempfile.TemporaryDirectory(prefix="siorf-binary-") as folder:
        work = Path(folder)
        if input_data is not None:
            source = work / f"input{input_suffix}"
            await asyncio.to_thread(source.write_bytes, input_data)
            params = {**params, "path": str(source)}
        (work / "job.json").write_text(encode({
            "job": f"{job.__module__}:{job.__qualname__}",
            "params": params,
            "token": token,
            "progress": progress_callback is not None,
            "partial": hasattr(progress_callback, "_save_partial"),
            "timeout_seconds": timeout,
            "memory_bytes": memory_limit_bytes(),
        }, token), encoding="utf-8")
        environment = dict(
            os.environ,
            PYTHONPATH=os.pathsep.join(path for path in sys.path if path),
            # Temporary files of a killed child are removed with the work folder.
            TMPDIR=folder, TEMP=folder, TMP=folder,
            # Per-thread malloc arenas would use up the address-space limit.
            MALLOC_ARENA_MAX="2",
        )
        child = subprocess.Popen(
            [sys.executable, "-m", "siorf.binary_analysis.isolation_worker", folder],
            env=environment, stdin=subprocess.DEVNULL, start_new_session=os.name == "posix",
        )
        try:
            await _supervise(child, work, token, timeout, progress_callback)
        finally:
            _kill(child)

        try:
            outcome = await asyncio.to_thread(_read, work / "result.json", token)
        except (OSError, ValueError) as exc:
            raise AnalysisProcessError(
                f"The analysis process exited with code {child.returncode} without a result "
                "(it may have hit its memory or CPU limit)") from exc

    if "ok" in outcome:
        return outcome["ok"]
    kind, message = outcome["error"], outcome["message"]
    if kind == "memory":
        raise AnalysisProcessError("The analysis process exceeded its memory limit")
    if kind == "parse":
        raise BinaryParseError(message)
    if kind == "value":
        raise ValueError(message)
    raise AnalysisProcessError(f"Analysis process failed: {message}")


def _kill(child: subprocess.Popen) -> None:
    if child.poll() is None:
        if os.name == "posix":
            try:
                os.killpg(child.pid, signal.SIGKILL)  # also anything the child started
            except (ProcessLookupError, PermissionError):
                pass
        child.kill()
    child.wait()


async def _supervise(
    child: subprocess.Popen, work: Path, token: str, timeout: float,
    progress_callback: Optional[Callable[..., Any]],
) -> None:
    ready = work / "ready"
    started = False
    startup_deadline = time.monotonic() + startup_timeout_seconds()
    spent = 0.0
    last = time.monotonic()
    sequence = 0
    while True:
        exited = child.poll() is not None
        now = time.monotonic()
        if started:
            spent += now - last
        elif ready.exists():
            started = True
        elif not exited and now > startup_deadline:
            raise AnalysisTimeout("The analysis process did not start in time")
        last = now
        if exited:
            return
        if spent > timeout:
            raise AnalysisTimeout(f"The analysis process exceeded its {timeout:g}s timeout and was killed")

        event_path = work / f"event-{sequence}.json"
        if event_path.exists():
            event = await asyncio.to_thread(_read, event_path, token)
            await _deliver(event, progress_callback)
            event_path.unlink()
            (work / f"ack-{sequence}").touch()
            sequence += 1
            last = time.monotonic()  # the child was waiting, not working
            continue
        await asyncio.sleep(_POLL_SECONDS)


async def _deliver(event: Dict[str, Any], progress_callback: Optional[Callable[..., Any]]) -> None:
    if progress_callback is None:
        return
    if event["kind"] == "progress":
        await progress_callback(event["stage"], event["progress"])
        return
    try:
        await progress_callback._save_partial(event["data"])
    except Exception as exc:  # noqa: BLE001 - partial results are best effort
        logger.warning("Partial analysis results not saved: %s", exc)
