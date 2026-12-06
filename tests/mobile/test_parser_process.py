"""Package parsing runs in a child process that is really stopped on timeout,
cancellation or excess memory, and always gives its scan slot back."""

import asyncio
import json
import os
import time

import pytest

from siorf.mobile import MobileEngine, jobs, limits, process
from siorf.mobile.engine import MobileParseError
from tests.android_intel.builders import apk, manifest
from tests.mobile import parser_jobs
from tests.mobile.ipa_fixtures import build_ipa_bytes


def alive(pid):
    if os.name == "nt":
        import ctypes

        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def free_slots():
    taken = 0
    while limits._slots.acquire(blocking=False):
        taken += 1
    for _ in range(taken):
        limits._slots.release()
    return taken


async def settled():
    for _ in range(100):
        if free_slots() == limits.MAX_CONCURRENT_SCANS:
            return True
        await asyncio.sleep(0.05)
    return False


@pytest.mark.parametrize("scan, job", [("scan_apk", "parse_apk"), ("scan_ipa", "parse_ipa")])
def test_a_hung_parser_process_is_killed_and_frees_its_slot(tmp_path, monkeypatch, scan, job):
    monkeypatch.setattr(jobs, job, parser_jobs.hang)
    marker = tmp_path / "pid"

    async def body():
        engine = MobileEngine(config={"timeout_seconds": 1.0})
        with pytest.raises(asyncio.TimeoutError):
            await getattr(engine, scan)(str(marker).encode(), "x")
        assert not alive(int(marker.read_text()))
        assert await settled()

    asyncio.run(body())


def test_cancelling_a_scan_kills_its_parser_process(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "parse_ipa", parser_jobs.hang)
    marker = tmp_path / "pid"

    async def body():
        task = asyncio.create_task(MobileEngine().scan_ipa(str(marker).encode(), "x.ipa"))
        for _ in range(600):
            if marker.exists() and marker.read_text():
                break
            await asyncio.sleep(0.05)
        pid = int(marker.read_text())
        assert alive(pid)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await settled()
        assert not alive(pid)

    asyncio.run(body())


def slot(job, data, timeout=30.0):
    return limits.run_in_scan_slot(job, data, limits.ScanBudget(), timeout)


def test_concurrent_parser_processes_are_limited_and_queueing_is_not_timed(tmp_path):
    async def body():
        # Six 0.5 s jobs need three rounds, longer than one job's 1.4 s timeout.
        return await asyncio.gather(
            *(slot(parser_jobs.record_interval, str(tmp_path).encode(), 1.4) for _ in range(6)))

    started = time.monotonic()
    pids = asyncio.run(body())
    assert time.monotonic() - started > 1.4 and len(set(pids)) == 6 and os.getpid() not in pids
    spans = [tuple(map(float, f.read_text().split())) for f in tmp_path.glob("*.span")]
    peak = max(sum(s <= start < e for s, e in spans) for start, _ in spans)
    assert peak <= limits.MAX_CONCURRENT_SCANS


def test_cancelling_queued_scans_does_not_leak_slots(tmp_path):
    async def body():
        tasks = [asyncio.create_task(slot(parser_jobs.record_interval, str(tmp_path).encode()))
                 for _ in range(5)]
        await asyncio.sleep(0.1)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        assert await settled()

    asyncio.run(body())


@pytest.mark.skipif(not os.path.exists("/proc/self/statm"), reason="memory limit is Linux only")
def test_the_memory_limit_stops_a_parser(monkeypatch):
    monkeypatch.setattr(process, "MEMORY_LIMIT_BYTES", 128 * 1024 * 1024)

    async def body():
        assert await slot(parser_jobs.allocate, str(8 * 1024 * 1024).encode()) == 8 * 1024 * 1024
        with pytest.raises(limits.ParserError, match="memory"):
            await slot(parser_jobs.allocate, str(1024 * 1024 * 1024).encode())
        assert await settled()

    asyncio.run(body())


@pytest.mark.parametrize("job, error, message", [
    (parser_jobs.crash, limits.ParserError, "exited with code 3"),
    (parser_jobs.unexpected, RuntimeError, "KeyError"),
])
def test_a_failed_parser_process_is_reported(job, error, message):
    async def body():
        with pytest.raises(error, match=message):
            await slot(job, b"")
        assert await settled()

    asyncio.run(body())


def test_unparsable_packages_raise_the_same_errors_as_before():
    with pytest.raises(MobileParseError, match="Failed to parse APK") as caught:
        asyncio.run(MobileEngine().scan_apk(apk(b"broken"), "x.apk"))
    assert caught.value.stages
    with pytest.raises(ValueError, match="Failed to parse IPA"):
        asyncio.run(MobileEngine().scan_ipa(b"not a zip", "x.ipa"))


def _stable(value):
    """Drop wall-clock timings so two runs can be compared."""
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items()
                if k not in ("duration_ms", "started_at", "finished_at")}
    if isinstance(value, (list, tuple)):
        return [_stable(v) for v in value]
    return value


@pytest.mark.parametrize("job, payload", [
    (jobs.parse_apk, apk(manifest(), {"assets/a.txt": b"https://example.test/x"})),
    (jobs.parse_ipa, build_ipa_bytes()),
])
def test_the_process_returns_what_in_process_parsing_returns(job, payload):
    direct = json.loads(json.dumps(job(payload, limits.ScanBudget()), default=str))
    isolated = asyncio.run(slot(job, payload))
    assert _stable(isolated) == _stable(direct)
