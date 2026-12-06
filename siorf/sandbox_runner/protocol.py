"""Job exchange between the API and an isolated runner over two shared directories.

``<exchange>/inbox``  written by the API only (mounted read-only in the runner).
``<exchange>/outbox`` written by the runner; EVERYTHING in it is untrusted, because
the code a job executes may have written it.

Rules that keep one job from reaching the next:

* the API publishes one job at a time (``api.lock``), by atomic rename;
* the runner holds ``runner.lock`` from picking a job up until its process (PID 1 of
  its container) exits, so the kernel releases it only once every process of that job
  is gone. The API publishes the next job, and wipes the outbox, only while it can
  take that lock;
* results are opened without following links, must be regular files and are
  size-capped.
"""

from __future__ import annotations

import json
import os
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple, Union

try:  # POSIX only; on other systems no runner is available.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

JOB_PREFIX = "job-"
RESULT_PREFIX = "result-"
CLAIM_PREFIX = "claim-"
HEARTBEAT = "heartbeat.json"
API_LOCK = "api.lock"
RUNNER_LOCK = "runner.lock"

HEARTBEAT_MAX_AGE = 30.0
MAX_META_BYTES = 4 * 1024 * 1024
_POLL = 0.25


class RunnerError(Exception):
    """The job produced no usable result."""


class RunnerUnavailable(RunnerError):
    """No ready runner took the job: nothing was executed."""


# --------------------------------------------------------------------- files

def _open_nofollow(path: str, flags: int, dir_fd: Optional[int] = None) -> int:
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)


def read_untrusted(directory: Union[str, Path], name: str, max_bytes: int) -> bytes:
    """Read a regular file ``directory/name``; links, pipes and oversize files are refused."""
    if os.sep in name or name in ("", ".", ".."):
        raise RunnerError(f"invalid result file name {name!r}")
    try:
        dir_fd = _open_nofollow(str(directory), os.O_RDONLY | os.O_DIRECTORY)
        try:
            fd = _open_nofollow(name, os.O_RDONLY | os.O_NONBLOCK, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise RunnerError(f"{name} is not a regular file")
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise RunnerError(f"cannot read {name}: {exc.strerror}") from exc
    if len(data) > max_bytes:
        raise RunnerError(f"{name} exceeds the {max_bytes} byte limit")
    return data


def read_untrusted_json(directory: Union[str, Path], name: str, max_bytes: int = MAX_META_BYTES) -> Dict[str, Any]:
    try:
        value = json.loads(read_untrusted(directory, name, max_bytes).decode("utf-8", errors="replace"))
    except (ValueError, RecursionError) as exc:
        raise RunnerError(f"{name} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise RunnerError(f"{name} is not a JSON object")
    return value


def write_new(path: Path, data: bytes) -> None:
    fd = _open_nofollow(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def remove_entry(root: Path, name: str) -> None:
    """Delete ``root/name`` whatever it is, never following links and never recursing deeply."""
    pending = [root / name]
    emptied = []
    while pending:
        path = pending.pop()
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            continue
        if not stat.S_ISDIR(mode):
            os.unlink(path)
            continue
        os.chmod(path, 0o700)
        with os.scandir(path) as entries:
            children = [entry.name for entry in entries]
        for child in children:
            child_path = path / child
            if stat.S_ISDIR(os.lstat(child_path).st_mode):
                # Move it to the top level so an arbitrarily deep tree never builds a long path.
                flat = root / f".trash-{uuid.uuid4().hex}"
                os.chmod(child_path, 0o700)
                os.rename(child_path, flat)
                pending.append(flat)
            else:
                os.unlink(child_path)
        emptied.append(path)
    for path in reversed(emptied):
        os.rmdir(path)


def wipe(directory: Path) -> None:
    for _ in range(3):  # a live heartbeat may reappear
        for name in os.listdir(directory):
            try:
                remove_entry(directory, name)
            except FileNotFoundError:
                pass
        if not [n for n in os.listdir(directory) if n != HEARTBEAT and not n.startswith(".hb-")]:
            return


# --------------------------------------------------------------------- locks

def try_lock(path: Path, create: bool) -> Optional[int]:
    """Exclusive non-blocking flock; returns the fd holding it, or None when held elsewhere."""
    if fcntl is None:
        raise RunnerUnavailable("isolated runners need a Linux host")
    flags = (os.O_RDWR | os.O_CREAT) if create else os.O_RDONLY
    fd = _open_nofollow(str(path), flags)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


@contextmanager
def _locked(path: Path, timeout: float, busy_message: str) -> Iterator[None]:
    deadline = time.monotonic() + timeout
    while (fd := try_lock(path, create=True)) is None:
        if time.monotonic() >= deadline:
            raise RunnerUnavailable(busy_message)
        time.sleep(_POLL)
    try:
        yield
    finally:
        os.close(fd)


# --------------------------------------------------------------------- API side

def _heartbeat(outbox: Path) -> Tuple[bool, str]:
    try:
        beat = read_untrusted_json(outbox, HEARTBEAT, 8192)
        age = time.time() - float(beat.get("time", 0))
    except (RunnerError, TypeError, ValueError):
        return False, "the runner is not running (no heartbeat)"
    if abs(age) > HEARTBEAT_MAX_AGE:
        return False, "the runner is not running (stale heartbeat)"
    if beat.get("ready") is not True:
        return False, f"the runner refuses to execute jobs: {str(beat.get('reason'))[:500]}"
    return True, ""


def _dirs(exchange: Union[str, Path, None]) -> Tuple[Path, Path]:
    if not exchange:
        raise RunnerUnavailable("no runner exchange directory is configured")
    if fcntl is None:
        raise RunnerUnavailable("isolated runners need a Linux host")
    inbox, outbox = Path(exchange) / "inbox", Path(exchange) / "outbox"
    for directory in (inbox, outbox):
        if not directory.is_dir() or not os.access(directory, os.W_OK):
            raise RunnerUnavailable(f"runner exchange directory {directory} is missing or not writable")
    return inbox, outbox


def runner_status(exchange: Union[str, Path, None], wait: float = 60.0) -> Tuple[bool, str]:
    """Whether a runner is ready (or busy with another job). ``wait`` covers its restart between jobs."""
    try:
        inbox, outbox = _dirs(exchange)
        deadline = time.monotonic() + wait
        while True:
            ok, reason = _heartbeat(outbox)
            if ok:
                return True, ""
            fd = try_lock(inbox / RUNNER_LOCK, create=True)
            if fd is None:
                return True, ""
            os.close(fd)
            if time.monotonic() >= deadline:
                return False, reason
            time.sleep(_POLL)
    except (RunnerUnavailable, OSError) as exc:
        return False, str(exc)


class JobResult:
    """A finished job: ``meta`` is the runner's result.json, ``files`` the requested attachments."""

    def __init__(self, meta: Dict[str, Any], files: Dict[str, bytes]):
        self.meta = meta
        self.files = files


def run_job(
    exchange: Union[str, Path, None],
    spec: Mapping[str, Any],
    payload: Mapping[str, bytes],
    *,
    timeout: float,
    result_files: Optional[Mapping[str, int]] = None,
    queue_timeout: Optional[float] = None,
    start_timeout: float = 150.0,
    grace: float = 30.0,
) -> JobResult:
    """Publish one job, wait for its result and clean up. Blocking.

    `start_timeout` covers the runner's restart after the previous job, which can take
    more than a minute on a loaded Docker host.

    ``timeout`` is the execution budget the runner enforces on itself;
    ``result_files`` maps optional attachment names to their size caps.
    """
    inbox, outbox = _dirs(exchange)
    queue_timeout = timeout if queue_timeout is None else queue_timeout
    job_id = uuid.uuid4().hex
    job_name = JOB_PREFIX + job_id
    try:
        with _locked(inbox / API_LOCK, queue_timeout, "the runner is busy with other jobs"):
            try:
                with _locked(inbox / RUNNER_LOCK, queue_timeout, "the previous runner job has not ended"):
                    # No runner process is alive on a job: safe to clear whatever earlier jobs left.
                    _clear_inbox(inbox)
                    wipe(outbox)
                    deadline = time.monotonic() + start_timeout
                    while not (beat := _heartbeat(outbox))[0]:
                        if time.monotonic() >= deadline:
                            raise RunnerUnavailable(beat[1])
                        time.sleep(_POLL)
                    staging = inbox / f".staging-{job_id}"
                    staging.mkdir(mode=0o700)
                    for name, data in payload.items():
                        write_new(staging / name, data)
                    body = {**spec, "id": job_id, "timeout_seconds": float(timeout)}
                    write_new(staging / "job.json", json.dumps(body).encode("utf-8"))
                    os.rename(staging, inbox / job_name)
                return _await_result(inbox, outbox, job_id, timeout, result_files or {}, start_timeout, grace)
            finally:
                _cleanup(inbox, outbox, job_id)
    except OSError as exc:
        raise RunnerError(f"runner exchange failed: {exc}") from exc


def _clear_inbox(inbox: Path) -> None:
    for name in os.listdir(inbox):
        if name not in (API_LOCK, RUNNER_LOCK):
            remove_entry(inbox, name)


def _await_result(inbox, outbox, job_id, timeout, result_files, start_timeout, grace) -> JobResult:
    result_dir = outbox / (RESULT_PREFIX + job_id)
    claim = outbox / (CLAIM_PREFIX + job_id)
    start_deadline = time.monotonic() + start_timeout
    run_deadline: Optional[float] = None
    while True:
        # Order matters: sample the lock first, so a result published just before exit is not missed.
        free = try_lock(inbox / RUNNER_LOCK, create=True)
        if free is not None:
            os.close(free)
        if os.path.lexists(result_dir):
            meta = read_untrusted_json(result_dir, "result.json")
            files = {name: read_untrusted(result_dir, name, cap) for name, cap in result_files.items()
                     if os.path.lexists(result_dir / name)}
            return JobResult(meta, files)
        now = time.monotonic()
        if run_deadline is None and os.path.lexists(claim):
            run_deadline = now + timeout + grace
        if run_deadline is None:
            if now >= start_deadline:
                raise RunnerUnavailable("no runner picked the job up")
        elif free is not None and os.path.lexists(claim):
            time.sleep(1.0)
            if not os.path.lexists(result_dir):
                raise RunnerError("the runner stopped without a result (crash or memory limit)")
            continue
        elif now >= run_deadline:
            raise RunnerError(f"no result within {int(timeout + grace)}s")
        time.sleep(_POLL)


def _cleanup(inbox: Path, outbox: Path, job_id: str) -> None:
    """Withdraw the job; clear the outbox once the runner that handled it has exited."""
    try:
        for name in (JOB_PREFIX + job_id, f".staging-{job_id}"):
            remove_entry(inbox, name)
        deadline = time.monotonic() + 15.0
        while (fd := try_lock(inbox / RUNNER_LOCK, create=True)) is None:
            if time.monotonic() >= deadline:
                return  # the next submitter waits for the lock and wipes then
            time.sleep(_POLL)
        try:
            wipe(outbox)
        finally:
            os.close(fd)
    except (OSError, RunnerError):
        pass  # the next submitter wipes before publishing
