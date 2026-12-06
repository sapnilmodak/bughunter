"""
Tests for siorf.binary_analysis.fuzzer.afl_bridge — mocked which/subprocess.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from siorf.binary_analysis.fuzzer.afl_bridge import (
    afl_available,
    list_crashes,
    parse_fuzzer_stats,
    run_afl_cmin,
    run_afl_tmin,
    run_campaign,
)
from siorf.binary_analysis.fuzzer.mutation_engine import MutationEngine


def test_afl_available_false_when_missing():
    with patch("siorf.binary_analysis.fuzzer.afl_bridge.shutil.which", return_value=None):
        result = afl_available()
    assert result["available"] is False
    assert "afl-fuzz" in result["reason"]


def test_afl_available_true_when_present():
    def _which(name):
        return {
            "afl-fuzz": "/usr/bin/afl-fuzz",
            "afl-cmin": "/usr/bin/afl-cmin",
            "afl-tmin": "/usr/bin/afl-tmin",
        }.get(name)

    with patch("siorf.binary_analysis.fuzzer.afl_bridge.shutil.which", side_effect=_which):
        result = afl_available()
    assert result["available"] is True
    assert result["binary"] == "/usr/bin/afl-fuzz"
    assert result["afl_cmin"] == "/usr/bin/afl-cmin"


def test_run_campaign_falls_back_when_afl_missing(tmp_path):
    binary = tmp_path / "target"
    binary.write_bytes(b"\x7fELF")
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "seed").write_bytes(b"AAAA")
    out = tmp_path / "out"

    with patch("siorf.binary_analysis.fuzzer.afl_bridge.afl_available", return_value={
        "available": False,
        "reason": "afl-fuzz not found on PATH (install AFL++ to enable campaigns)",
    }):
        result = run_campaign(binary, seeds, out, duration_sec=5, mode="qemu")

    assert result["available"] is False
    assert "message" in result
    assert result["crashes"] == []


def test_run_campaign_parses_stats_and_updates_coverage(tmp_path):
    binary = tmp_path / "target"
    binary.write_bytes(b"\x7fELF")
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "seed").write_bytes(b"BBBB")
    out = tmp_path / "out"
    out.mkdir()
    default = out / "default"
    default.mkdir()
    (default / "fuzzer_stats").write_text(
        "edges_found     : 12\n"
        "unique_crashes  : 1\n"
        "execs_done      : 1000\n",
        encoding="utf-8",
    )
    crashes = default / "crashes"
    crashes.mkdir()
    (crashes / "id_000000_sig_11").write_bytes(b"CRASH")
    (crashes / "README.txt").write_text("ignore", encoding="utf-8")

    completed = MagicMock()
    completed.returncode = 0
    completed.stdout = "done"
    completed.stderr = ""

    engine = MutationEngine(strategy="coverage")

    with patch("siorf.binary_analysis.fuzzer.afl_bridge.afl_available", return_value={
        "available": True, "binary": "afl-fuzz",
    }):
        with patch("siorf.binary_analysis.fuzzer.afl_bridge.subprocess.run", return_value=completed) as mock_run:
            result = run_campaign(
                binary, seeds, out, duration_sec=10, mode="qemu", mutation_engine=engine,
            )

    assert result["available"] is True
    assert result["mode"] == "qemu"
    assert result["stats"]["edges_found"] == 12
    assert result["crash_count"] == 1
    assert result["coverage_updated"] is True
    assert engine._coverage_feedback  # populated via update_coverage
    cmd = mock_run.call_args[0][0]
    assert "-Q" in cmd
    assert "-V" in cmd


def test_parse_fuzzer_stats_and_list_crashes(tmp_path):
    stats_file = tmp_path / "fuzzer_stats"
    stats_file.write_text("bitmap_cvg : 3.14%\nexecs_done : 42\n", encoding="utf-8")
    parsed = parse_fuzzer_stats(stats_file)
    assert parsed["execs_done"] == 42
    assert parsed["bitmap_cvg"] == "3.14%"

    crash_dir = tmp_path / "crashes"
    crash_dir.mkdir()
    (crash_dir / "id_000001").write_bytes(b"x")
    crashes = list_crashes(tmp_path)
    assert len(crashes) == 1
    assert crashes[0]["name"] == "id_000001"


def test_run_afl_cmin_missing():
    with patch("siorf.binary_analysis.fuzzer.afl_bridge.shutil.which", return_value=None):
        result = run_afl_cmin("/bin/true", "/tmp/in", "/tmp/out")
    assert result["available"] is False
    assert "afl-cmin" in result["reason"]


def test_run_afl_tmin_invokes_subprocess(tmp_path):
    binary = tmp_path / "bin"
    binary.write_bytes(b"ELF")
    inp = tmp_path / "in.bin"
    inp.write_bytes(b"AAAA")
    out = tmp_path / "out.bin"

    completed = MagicMock(returncode=0, stdout="ok", stderr="")
    with patch("siorf.binary_analysis.fuzzer.afl_bridge.shutil.which", return_value="afl-tmin"):
        with patch("siorf.binary_analysis.fuzzer.afl_bridge.subprocess.run", return_value=completed) as mock_run:
            result = run_afl_tmin(binary, inp, out, mode="native")

    assert result["available"] is True
    assert result["returncode"] == 0
    cmd = mock_run.call_args[0][0]
    assert cmd[0] == "afl-tmin"
    assert "-Q" not in cmd  # native mode
