"""Bounded execution of a capability in an isolated child process.

* the capability runs in a separate process with a hard wall-clock timeout (the child is terminated, then killed), an address-space limit and a CPU-time limit (POSIX);
* cancellation is checked while waiting (the child is terminated);
* output is capped: an oversized result becomes a failure, never a truncated "success";
* the outcome records what ACTUALLY happened: succeeded / failed / timeout / cancelled, with timestamps. A timeout or crash is never reported as a pass.
"""
from __future__ import annotations

import json
import multiprocessing as mp
import time
from typing import Any, Callable, Dict, Optional

import anaveshak_agent
from anaveshak_agent.capabilities import run_capability
from anaveshak_agent.protocol import canonical


def _child(conn, capability_id, params, ctx, mem_bytes, cpu_seconds):          # pragma: no cover (runs in the child)
    try:
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except Exception:
            pass
        conn.send(("ok", run_capability(capability_id, params, ctx)))
    except BaseException as exc:
        try:
            conn.send(("err", f"{type(exc).__name__}: {str(exc)[:200]}"))
        except Exception:
            pass
    finally:
        conn.close()


def execute(capability_id: str, params: Dict[str, Any], ctx: Dict[str, Any], *, timeout: float, max_output_bytes: int, cancelled: Optional[Callable[[], bool]] = None,
            memory_mb: int = 256, clock=time.time) -> Dict[str, Any]:
    started = clock()
    launch = getattr(anaveshak_agent, "LAUNCH", None)
    if launch and not launch["intact"]():                       # an activated release: the child imports from disk, so the files must still be the verified ones
        return {"status": "failed", "output": {}, "error": "the activated release files changed on disk after verification; restart the agent", "started_at": started, "ended_at": clock()}
    mpctx = mp.get_context("spawn")
    parent, child = mpctx.Pipe(duplex=False)
    proc = mpctx.Process(target=_child, args=(child, capability_id, params, ctx, memory_mb * 1024 * 1024, max(1, int(timeout))), daemon=True)
    proc.start()
    child.close()
    status, output, error = "failed", {}, None
    deadline = time.monotonic() + timeout
    try:
        while True:
            if parent.poll(0.1):
                try:
                    kind, val = parent.recv()
                except EOFError:
                    kind, val = "err", "child exited without a result"
                if kind == "ok":
                    raw = canonical(val)
                    if len(raw) > max_output_bytes:
                        error = f"output of {len(raw)} bytes exceeds the {max_output_bytes} byte limit"
                    else:
                        status, output = "succeeded", val
                else:
                    error = str(val)
                break
            if cancelled and cancelled():
                status, error = "cancelled", "cancelled by the control plane"
                break
            if not proc.is_alive() and not parent.poll(0):
                error = "child exited without a result (resource limit or crash)"
                break
            if time.monotonic() >= deadline:
                error = f"timed out after {timeout}s"
                break
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(2)
            if proc.is_alive():
                proc.kill()
                proc.join(2)
        parent.close()
    return {"status": status, "output": output, "error": error, "started_at": started, "ended_at": clock()}
