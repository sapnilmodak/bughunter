"""Binary analysis runs in a child process that is killed when it hangs, is
cancelled or exceeds its memory limit, and keeps progress and pause checkpoints."""

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

from siorf.api.routers import binary_analysis as router
from siorf.api.services.binary_analysis_service import BinaryAnalysisService
from siorf.binary_analysis import isolation, isolation_jobs
from siorf.binary_analysis.engine import BinaryAnalysisEngine
from siorf.storage.database import Database


# Jobs that run inside the child process.

async def hang(params, progress):
    marker = params.get("arguments", {}).get("original_filename") or params["marker"]
    Path(marker).write_text(str(os.getpid()))
    while True:  # never yields: only killing the process stops it
        pass


async def report_progress(params, progress):
    await progress("Starting...", 0.0)
    await progress._save_partial({"static_analysis": {"strings": [b"\x00raw"]}})
    Path(params["marker"]).write_text("continued")
    await progress("Done!", 1.0)
    return {"pid": os.getpid(), "raw": b"\xff\x00", "nested": [{"raw": b""}]}


async def allocate(params, progress):
    return len(bytearray(2 * 1024 ** 3))


def _assert_dead(pid: int) -> None:
    for _ in range(100):
        try:
            os.kill(pid, 0)
        except OSError:
            return
        time.sleep(0.05)
    pytest.fail(f"analysis process {pid} is still running")


def _script(tmp_path: Path) -> str:
    sample = tmp_path / "sample.ps1"
    sample.write_bytes(b"Write-Host 'probe'\n")
    return str(sample)


@pytest.mark.skipif(sys.platform == "win32", reason="process liveness probe is POSIX")
def test_hung_analysis_is_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation_jobs, "analyze", hang)
    marker = tmp_path / "pid"
    engine = BinaryAnalysisEngine(config={"binary_analysis": {"hard_timeout_seconds": 1}})

    started = time.monotonic()
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(engine.analyze_binary(_script(tmp_path), original_filename=str(marker)))

    assert time.monotonic() - started < 60
    pid = int(marker.read_text())
    assert pid != os.getpid()
    _assert_dead(pid)


@pytest.mark.skipif(sys.platform == "win32", reason="process liveness probe is POSIX")
def test_cancelling_the_caller_kills_the_process(tmp_path):
    marker = tmp_path / "pid"

    async def run():
        task = asyncio.ensure_future(isolation.run_job(hang, {"marker": str(marker)}))
        while not (marker.exists() and marker.read_text()):
            await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(asyncio.wait_for(run(), 60))
    _assert_dead(int(marker.read_text()))


def test_checkpoints_hold_the_process_and_are_not_charged_to_its_timeout(tmp_path):
    marker = tmp_path / "marker"
    seen = []

    async def progress(stage, value):
        if not seen:
            await asyncio.sleep(3)  # longer than the timeout, like a pause
            assert not marker.exists()
        seen.append((stage, value))

    async def save_partial(data):
        seen.append(data)

    progress._save_partial = save_partial

    result = asyncio.run(isolation.run_job(
        report_progress, {"marker": str(marker)}, timeout_seconds=2, progress_callback=progress))

    assert result["pid"] != os.getpid()
    assert result["raw"] == b"\xff\x00" and result["nested"] == [{"raw": b""}]
    assert seen == [("Starting...", 0.0), {"static_analysis": {"strings": [b"\x00raw"]}}, ("Done!", 1.0)]


@pytest.mark.skipif(sys.platform != "linux", reason="the memory limit is applied on Linux only")
def test_analysis_over_its_memory_limit_fails(monkeypatch):
    monkeypatch.setenv("SIORF_BINARY_ANALYSIS_MEMORY_BYTES", str(256 * 1024 * 1024))
    with pytest.raises(isolation.AnalysisProcessError, match="memory"):
        asyncio.run(isolation.run_job(allocate, {}, timeout_seconds=30))


def test_parser_errors_reach_the_caller(tmp_path):
    sample = tmp_path / "unknown.zzz"
    sample.write_bytes(b"\x00\x01")
    with pytest.raises(ValueError, match="Unknown binary format"):
        asyncio.run(BinaryAnalysisEngine().analyze_binary(str(sample)))


def test_hung_background_analysis_is_stored_as_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation_jobs, "analyze", hang)
    monkeypatch.setattr(router, "ANALYSIS_TIMEOUT_SECONDS", 30.0)  # includes process start-up
    monkeypatch.setattr(router, "PAUSE_POLL_SECONDS", 0.05)
    sample = _script(tmp_path)

    async def run():
        db = Database(str(tmp_path / "hang.db"))
        await db.connect()
        try:
            service = BinaryAnalysisService(db)
            await service.save_analysis("a1", "pid", "h", "static", {}, status="running")
            # The job writes its pid to the "original filename" it is given.
            await router._run_analysis_background(
                "a1", sample, "static", "deep", str(tmp_path / "pid"), "h", service,
                cleanup_temp_file=False)
            return await service.get_analysis("a1")
        finally:
            await db.close()

    row = asyncio.run(asyncio.wait_for(run(), 90))
    assert row["status"] == "failed"
    assert row["progress"]["stage"] == "timeout"
    assert "timed out" in row["progress"]["error"]
    if sys.platform != "win32":
        _assert_dead(int((tmp_path / "pid").read_text()))


def test_background_analysis_persists_results_from_the_child(tmp_path):
    sample = _script(tmp_path)

    async def run():
        db = Database(str(tmp_path / "ok.db"))
        await db.connect()
        try:
            service = BinaryAnalysisService(db)
            await service.save_analysis("a1", "sample.ps1", "h", "static", {}, status="running")
            await router._run_analysis_background(
                "a1", sample, "static", "deep", "sample.ps1", "h", service, cleanup_temp_file=False)
            return await service.get_analysis("a1")
        finally:
            await db.close()

    row = asyncio.run(asyncio.wait_for(run(), 120))
    assert row["status"] == "completed", row["progress"]
    assert row["results"]["format"] == "script"
    assert row["results"]["analysis_flow"]["native_static_analysis"] == "metadata_only"


def test_native_strings_and_direct_disassembly_cross_the_process_boundary():
    from tests.binary_analysis.elf64_minimal_so import build_elf64_x86_64_minimal_so

    blob = build_elf64_x86_64_minimal_so()

    async def run():
        context = await router._prepare_direct_disassembly_context(
            blob, hint_name="library.so", requested_architecture="auto")
        recovered = await router._recover_instructions_from_analysis_source(
            {"analysis_source": {"file_id": "f1", "filename": "library.so"}}, _Files(blob), limit=20)
        return context, recovered

    class _Files:
        def __init__(self, content):
            self.content = content

        async def get_file(self, file_id, user_id=None):
            return self.content, {}

    context, recovered = asyncio.run(run())
    assert context["architecture"] == "x64" and context["sections"]
    assert recovered and {"address", "bytes", "mnemonic", "operands", "length"} <= set(recovered[0])
    assert bytes.fromhex(recovered[0]["bytes"])


def test_analysis_keeps_strings_of_a_native_binary(tmp_path):
    from tests.binary_analysis.elf64_minimal_so import build_elf64_x86_64_minimal_so

    sample = tmp_path / "library.so"
    sample.write_bytes(build_elf64_x86_64_minimal_so() + b"\x00")
    result = asyncio.run(BinaryAnalysisEngine().analyze_binary(str(sample), analysis_type="comprehensive"))

    assert result["format"] == "elf"
    assert isinstance(result["static_analysis"]["strings"], list)
    assert result["static_analysis"]["instructions"]
    assert result["dynamic_analysis"]["emulation_engine"] in {"unicorn", "none"}


def test_fuzzing_runs_in_the_child(tmp_path):
    from tests.binary_analysis.elf64_minimal_so import build_elf64_x86_64_minimal_so

    sample = tmp_path / "library.so"
    sample.write_bytes(build_elf64_x86_64_minimal_so())
    result = asyncio.run(BinaryAnalysisEngine().fuzz_binary(str(sample), max_iterations=60))

    assert result["status"] in {"completed", "emulation_unavailable"}, result.get("error")
