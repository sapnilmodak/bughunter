"""Every binary_analysis ZIP reader bounds real inflation, not only the size the
archive header declares."""

import asyncio
import io
import tracemalloc
import zipfile

import pytest

from siorf.binary_analysis.engine import BinaryAnalysisEngine
from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser
from siorf.binary_analysis.pipeline import RecursiveUnpacker
from tests.android_intel.builders import manifest

SIZE = 48 * 1024 * 1024 + 12345  # a byte pattern that occurs nowhere else


def zipped(entries, compression=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def understate_size(payload, name, claimed=4096):
    """Rewrite both ZIP headers so `name` claims to inflate to `claimed` bytes."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        real = archive.getinfo(name).file_size
    return payload.replace(real.to_bytes(4, "little"), claimed.to_bytes(4, "little"))


def peak_of(work):
    tracemalloc.start()
    try:
        outcome = work()
        return outcome, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("parser_class", [APKParser, UniversalArtifactParser])
def test_understated_entry_is_never_inflated_in_full(parser_class):
    payload = understate_size(zipped({"big.bin": b"\x00" * SIZE}), "big.bin")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        content, peak = peak_of(lambda: parser_class()._safe_zip_read(archive, "big.bin"))
    assert content is None and peak < SIZE // 4


@pytest.mark.parametrize("parser_class", [APKParser, UniversalArtifactParser])
def test_cumulative_limit_covers_repeated_reads_of_one_archive(parser_class):
    parser = parser_class()
    parser.MAX_ZIP_TOTAL_BYTES = 2500
    payload = zipped({"a": b"a" * 1000})
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        assert [parser._safe_zip_read(archive, "a") is not None for _ in range(4)] == [True, True, False, False]
    with zipfile.ZipFile(io.BytesIO(payload)) as fresh:  # the limit is per archive
        assert parser._safe_zip_read(fresh, "a") == b"a" * 1000


@pytest.mark.parametrize("parser_class", [APKParser, UniversalArtifactParser])
def test_methods_without_a_bounded_read_are_refused(parser_class):
    payload = zipped({"a": b"a" * 1000}, zipfile.ZIP_BZIP2)
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        assert parser_class()._safe_zip_read(archive, "a") is None


def test_full_apk_parse_survives_an_understated_entry():
    bomb = zipped({"AndroidManifest.xml": manifest(), "assets/bomb.bin": b"\x00" * SIZE})
    payload = understate_size(bomb, "assets/bomb.bin")
    result, peak = peak_of(lambda: asyncio.run(APKParser().parse(payload)))
    assert result.package_name and peak < SIZE // 3


def test_embedded_library_reads_are_bounded(tmp_path):
    name = "lib/arm64-v8a/libbomb.so"
    path = tmp_path / "x.apk"
    # Deflated: apk() stores entries, which cannot understate their inflated size.
    path.write_bytes(understate_size(zipped({"AndroidManifest.xml": manifest(), name: b"\x00" * SIZE}), name))
    engine = BinaryAnalysisEngine(config={"binary_analysis": {}})

    async def summarize():
        with zipfile.ZipFile(path) as archive:
            return await engine._apk_summarize_secondary_library(archive, {"name": name})

    (summary, _, _), peak = peak_of(lambda: asyncio.run(summarize()))
    assert summary["scan_status"] == "parse_error" and peak < SIZE // 4

    primary, peak = peak_of(lambda: asyncio.run(engine._apk_embedded_native_static_analysis(
        str(path), {"native_libraries": [{"name": name, "architecture": "arm64-v8a"}]}, None)))
    assert "Could not disassemble" in primary["static_analysis_note"] and peak < SIZE // 4


def test_nested_archive_unpacking_is_bounded():
    payload = understate_size(zipped({"inner.zip": b"\x00" * (SIZE * 2)}), "inner.zip")
    children, peak = peak_of(lambda: asyncio.run(
        RecursiveUnpacker()._unpack_nested_zip_bytes(payload, depth=0, max_depth=3, limit=10)))
    assert children == [] and peak < SIZE // 2


def test_string_url_and_secret_extraction_memory_does_not_follow_match_count():
    data = b"".join(b"https://h%07d.test/ \x00" % index for index in range(400_000))
    parser = UniversalArtifactParser()
    (strings, urls), peak = peak_of(lambda: (parser._extract_strings(data), parser._extract_urls(data)))
    assert len(strings) == 200 and urls == [f"https://h{index:07d}.test/" for index in range(100)]
    assert peak < len(data) // 4
