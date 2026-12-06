"""Runner supervisor: PID 1 of an isolated container; serves ONE job, then exits.

The container's restart policy starts the next, clean instance (read-only root, fresh
tmpfs). ``runner.lock`` stays held until this process is gone.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from . import isolation, protocol

MAX_JOB_SECONDS = 4 * 3600
_LOG_TAIL = 64 * 1024


class Context:
    """What a job handler gets: its input directory, a scratch directory and a command runner."""

    def __init__(self, job_dir: Path, work: Path, outbox: Path, deadline: float):
        self.job_dir = job_dir
        self.work = work
        self.outbox = outbox
        self.deadline = deadline
        self._beat = 0.0

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def heartbeat(self, ready: bool = True, reason: str = "") -> None:
        if time.monotonic() - self._beat >= 1.0:
            self._beat = time.monotonic()
            write_heartbeat(self.outbox, ready, reason)

    def run(self, argv: List[str], env: Mapping[str, str], cwd: Path,
            max_output: int = _LOG_TAIL, keep_head: bool = False,
            limit: Optional[float] = None) -> Tuple[Optional[int], str, str]:
        """Run a confined command until it ends, ``limit`` seconds pass or the job deadline is reached.

        Returns (exit code, or None on timeout; stdout; stderr). Output is the last
        ``max_output`` bytes (the first ones with ``keep_head``). Every process the
        command leaves behind is killed before this returns.
        """
        command = [sys.executable, "-I", "-m", "sandbox_runner.confine", *argv]
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       env=dict(env), cwd=str(cwd), start_new_session=True)
            code: Optional[int] = None
            end = self.deadline if limit is None else min(self.deadline, time.monotonic() + limit)
            while time.monotonic() < end:
                code = process.poll()
                if code is not None:
                    break
                self.heartbeat()
                time.sleep(0.1)
            isolation.kill_all_other_processes()
            process.returncode = code if code is not None else -9  # already reaped above
            texts = []
            for handle in (out, err):
                size = handle.seek(0, os.SEEK_END)
                handle.seek(0 if keep_head else max(0, size - max_output))
                texts.append(handle.read(max_output).decode("utf-8", errors="replace"))
        return code, texts[0], texts[1]


Handler = Callable[[Dict[str, Any], Context], Tuple[Dict[str, Any], Dict[str, bytes]]]


def write_heartbeat(outbox: Path, ready: bool, reason: str) -> None:
    body = json.dumps({"time": time.time(), "ready": ready, "reason": reason}).encode("utf-8")
    staging = outbox / f".hb-{uuid.uuid4().hex}"
    try:
        protocol.write_new(staging, body)
        os.replace(staging, outbox / protocol.HEARTBEAT)
    except OSError:
        try:
            protocol.remove_entry(outbox, protocol.HEARTBEAT)
            protocol.remove_entry(outbox, staging.name)
        except OSError:
            pass


def publish(outbox: Path, job_id: str, meta: Dict[str, Any], files: Mapping[str, bytes]) -> None:
    """Replace anything job code left in the outbox with this result, atomically."""
    for name in os.listdir(outbox):
        if name.startswith((protocol.CLAIM_PREFIX, protocol.HEARTBEAT, ".hb-")):
            continue
        protocol.remove_entry(outbox, name)
    staging = outbox / f".tmp-{uuid.uuid4().hex}"
    staging.mkdir(mode=0o700)
    for name, data in files.items():
        protocol.write_new(staging / name, data)
    protocol.write_new(staging / "result.json", json.dumps(meta).encode("utf-8"))
    os.rename(staging, outbox / (protocol.RESULT_PREFIX + job_id))


def pending_job(inbox: Path, outbox: Path) -> Optional[Path]:
    jobs = sorted(p for p in inbox.glob(protocol.JOB_PREFIX + "*") if p.is_dir())
    for job in jobs[:1]:
        if not os.path.lexists(outbox / (protocol.RESULT_PREFIX + job.name[len(protocol.JOB_PREFIX):])):
            return job
    return None


def serve_one(exchange: Path, work: Path, handler: Handler) -> Optional[int]:
    """Handle the pending job if there is one.

    Returns None when nothing ran, else the descriptor holding ``runner.lock``: the
    caller must exit without closing it, so the kernel releases it only at exit.
    """
    inbox, outbox = exchange / "inbox", exchange / "outbox"
    job = pending_job(inbox, outbox)
    if job is None:
        return None
    try:
        lock = protocol.try_lock(inbox / protocol.RUNNER_LOCK, create=False)
    except OSError:
        return None
    if lock is None:
        return None
    job_id = job.name[len(protocol.JOB_PREFIX):]
    claim = outbox / (protocol.CLAIM_PREFIX + job_id)
    if pending_job(inbox, outbox) != job:
        os.close(lock)
        return None
    if os.path.lexists(claim):
        # A previous instance started this job and died: report it, never run it twice.
        publish(outbox, job_id, {"status": "error",
                                 "reason": "the runner terminated during this job (crash or memory limit)"}, {})
        os.close(lock)
        return None
    protocol.write_new(claim, b"")
    try:
        spec = json.loads((job / "job.json").read_text(encoding="utf-8"))
        budget = max(1.0, min(float(spec.get("timeout_seconds", 60)), MAX_JOB_SECONDS))
        context = Context(job, work, outbox, time.monotonic() + budget)
        if hasattr(signal, "alarm"):
            signal.alarm(int(budget) + 120)  # last resort if the handler itself hangs
        meta, files = handler(spec, context)
    except Exception as exc:  # noqa: BLE001 - every failure must reach the caller
        meta, files = {"status": "error", "reason": f"runner error: {type(exc).__name__}: {exc}"[:1000]}, {}
    if os.getpid() == 1:
        isolation.kill_all_other_processes()
    try:
        publish(outbox, job_id, meta, files)
    except OSError as exc:
        publish(outbox, job_id, {"status": "error", "reason": f"could not write the result: {exc}"}, {})
    if hasattr(signal, "alarm"):
        signal.alarm(0)  # the job is over; a caller that stays alive must not be killed later
    return lock


def main() -> int:
    kind = os.environ.get("SIORF_SANDBOX_KIND", "codeql")
    exchange = Path(os.environ.get("SIORF_SANDBOX_EXCHANGE", "/exchange"))
    work = Path(os.environ.get("SIORF_SANDBOX_WORK", "/work"))
    if kind == "codeql":
        from .codeql_job import handle
    elif kind == "poc":
        from .poc_job import handle
    else:
        print(f"unknown SIORF_SANDBOX_KIND {kind!r}", file=sys.stderr)
        return 2

    isolation.make_undumpable()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    signal.signal(signal.SIGALRM, lambda *_: os._exit(3))
    problems = isolation.self_check(kind, exchange, os.environ)
    reason = "; ".join(problems)
    print(f"sandbox runner ({kind}) ready={not problems} landlock_abi={isolation.landlock_abi()} {reason}", flush=True)
    for leftover in work.iterdir() if work.is_dir() else []:
        shutil.rmtree(leftover, ignore_errors=True)
    while True:
        write_heartbeat(exchange / "outbox", not problems, reason)
        if not problems and serve_one(exchange, work, handle) is not None:
            print("job finished; exiting for a clean restart", flush=True)
            return 0
        time.sleep(0.5)


if __name__ == "__main__":
    sys.exit(main())
