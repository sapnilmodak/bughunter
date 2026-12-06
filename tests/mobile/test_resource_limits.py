"""Untrusted packages are inflated under hard limits, off the event loop, and a
limited number at a time."""

import asyncio
import io
import time
import tracemalloc
import zipfile
import zlib

import pytest

from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.mobile import MobileEngine, ipa_analyzer, jobs
from siorf.mobile.limits import ParserError, ScanBudget, ScanDeadlineExceeded
from tests.android_intel.builders import apk, manifest
from tests.mobile import parser_jobs
from tests.mobile.ipa_fixtures import build_info_plist, build_macho_bytes

EXECUTABLE = "Payload/Big.app/Big"


def zipped(entries, compression=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def big_ipa(executable_size):
    return zipped({
        "Payload/Big.app/Info.plist": build_info_plist(bundle_id="com.acme.big", executable="Big"),
        EXECUTABLE: build_macho_bytes() + b"\x00" * executable_size,
    })


def understate_size(payload, name, claimed):
    """Rewrite both ZIP headers so `name` claims to inflate to `claimed` bytes."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        real = archive.getinfo(name).file_size
    return payload.replace(real.to_bytes(4, "little"), claimed.to_bytes(4, "little"))


# ---------------------------------------------------------------- IPA

def test_ipa_entry_over_the_per_entry_cap_is_not_inflated_and_is_reported():
    engine = MobileEngine(config={"max_entry_bytes": 100_000})
    result = asyncio.run(engine.scan_ipa(big_ipa(200_000), "big.ipa"))
    assert result["package_identifier"] == "com.acme.big"
    assert any(EXECUTABLE in item for item in result["metadata"]["analysis_limits"])


def test_ipa_total_inflated_cap_applies_across_entries():
    engine = MobileEngine(config={"max_inflated_bytes": 100_000})
    result = asyncio.run(engine.scan_ipa(big_ipa(200_000), "big.ipa"))
    assert any(EXECUTABLE in item for item in result["metadata"]["analysis_limits"])


def test_ipa_entry_that_understates_its_size_is_never_inflated_in_full():
    size = 64 * 1024 * 1024 + 12345  # a byte pattern that occurs nowhere else
    payload = understate_size(big_ipa(size), EXECUTABLE, 4096)
    tracemalloc.start()
    try:
        metadata = jobs.parse_ipa(payload, ScanBudget())  # in-process, so memory is visible here
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < size // 4
    assert metadata.get("macho_metadata") is None


def test_ipa_non_deflate_entries_are_not_inflated():
    payload = zipped({
        "Payload/Big.app/Info.plist": build_info_plist(bundle_id="com.acme.big", executable="Big"),
        EXECUTABLE: build_macho_bytes(),
    }, zipfile.ZIP_BZIP2)
    metadata = asyncio.run(ipa_analyzer.analyze(payload))
    assert metadata["package_identifier"] == "unknown"


def test_ipa_parsing_does_not_block_the_event_loop(tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "parse_ipa", parser_jobs.hang)

    async def body():
        started = time.monotonic()
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(
                MobileEngine().scan_ipa(str(tmp_path / "pid").encode(), "x.ipa"), 0.2)
        assert time.monotonic() - started < 1.0

    asyncio.run(body())


# ---------------------------------------------------------------- APK

def test_apk_extraction_stops_when_the_analysis_failed(monkeypatch):
    called = []
    for name in ("_parse_dex_files", "_extract_urls", "_extract_secrets", "_extract_semantic_signals"):
        monkeypatch.setattr(APKParser, name, lambda *a, _n=name, **k: called.append(_n))
    with pytest.raises(ParserError) as caught:
        jobs.parse_apk(apk(b"broken"), ScanBudget())
    assert caught.value.stages
    assert called == []


def test_apk_total_inflated_cap_stops_string_extraction_and_says_so():
    payload = apk(manifest(), {f"assets/{i}.txt": b"https://example.test/x " * 4000 for i in range(5)})
    result = asyncio.run(MobileEngine(config={"max_inflated_bytes": 100_000}).scan_apk(payload, "x.apk"))
    stage = next(s for s in result["stages"] if s["name"] == "content_strings")
    assert "byte limit" in stage["detail"]


def test_apk_entry_that_understates_its_size_is_never_inflated_in_full():
    size = 48 * 1024 * 1024 + 12345
    bomb = zipped({"AndroidManifest.xml": manifest(), "assets/bomb.bin": b"\x00" * size})
    payload = understate_size(bomb, "assets/bomb.bin", 4096)
    tracemalloc.start()
    try:
        jobs.parse_apk(payload, ScanBudget())  # in-process, so memory is visible here
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < size // 3


def test_apk_extraction_honors_the_deadline(monkeypatch):
    reads = []
    original = APKParser._extract_dex_strings

    def slow(self, content, suffix=None):
        reads.append(1)
        time.sleep(0.1)
        return original(self, content, suffix)

    monkeypatch.setattr(APKParser, "_extract_dex_strings", slow)
    payload = apk(manifest(), {f"classes{i}.dex": b"dex\n" for i in range(2, 42)})

    with pytest.raises(ScanDeadlineExceeded):
        jobs.parse_apk(payload, ScanBudget(deadline=time.monotonic() + 0.3))
    assert 0 < len(reads) < 20


# Concurrency limits, timeouts and cancellation: tests/mobile/test_parser_process.py

def test_zlib_is_the_only_decompressor_used_for_apk_entries():
    from siorf.android_intel.safezip import ArchiveError, SafeApk

    payload = zipped({"a.bin": zlib.compress(b"x")}, zipfile.ZIP_LZMA)
    with pytest.raises(ArchiveError, match="compression"):
        SafeApk(payload).read("a.bin")
