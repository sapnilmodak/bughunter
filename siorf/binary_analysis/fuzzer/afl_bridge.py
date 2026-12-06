"""
AFL++ / AFL bridge for SIORF binary fuzzing.

Gates on ``afl-fuzz`` being present on PATH. When available, runs a
time-bounded campaign (native or qemu mode), parses ``fuzzer_stats`` and
crash artifacts, and optionally feeds coverage back into
``MutationEngine.update_coverage`` when that method exists.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_STATS_KV = re.compile(r"^([a-zA-Z0-9_]+)\s*:\s*(.*)$")


def afl_available() -> Dict[str, Any]:
    """Return availability of the AFL++ CLI tools."""
    binary = shutil.which("afl-fuzz")
    if not binary:
        return {
            "available": False,
            "reason": "afl-fuzz not found on PATH (install AFL++ to enable campaigns)",
        }
    return {
        "available": True,
        "binary": binary,
        "afl_cmin": shutil.which("afl-cmin"),
        "afl_tmin": shutil.which("afl-tmin"),
    }


def parse_fuzzer_stats(stats_path: Union[str, Path]) -> Dict[str, Any]:
    """Parse an AFL ``fuzzer_stats`` key:value file into a dict."""
    path = Path(stats_path)
    if not path.is_file():
        return {}
    out: Dict[str, Any] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.debug("Failed to read fuzzer_stats %s: %s", path, exc)
        return {}
    for line in text.splitlines():
        match = _STATS_KV.match(line.strip())
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if value.isdigit():
            out[key] = int(value)
        else:
            try:
                out[key] = float(value)
            except ValueError:
                out[key] = value
    return out


def list_crashes(out_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """List crash inputs under ``out_dir/crashes`` (or ``default/crashes``)."""
    root = Path(out_dir)
    candidates = [
        root / "crashes",
        root / "default" / "crashes",
    ]
    crashes: List[Dict[str, Any]] = []
    for crash_dir in candidates:
        if not crash_dir.is_dir():
            continue
        for item in sorted(crash_dir.iterdir()):
            if not item.is_file():
                continue
            name = item.name
            if name.startswith("README"):
                continue
            crashes.append({
                "path": str(item),
                "name": name,
                "size_bytes": item.stat().st_size,
            })
    return crashes


def _coverage_from_stats(stats: Dict[str, Any]) -> Optional[Dict[int, int]]:
    """
    Best-effort coverage dict from AFL stats.

    AFL does not expose a full bitmap via fuzzer_stats; we synthesize a
    compact edge-hit map from ``edges_found`` / ``bitmap_cvg`` so callers
    can still feed ``MutationEngine.update_coverage``.
    """
    edges = stats.get("edges_found")
    if edges is None:
        return None
    try:
        edge_count = int(edges)
    except (TypeError, ValueError):
        return None
    if edge_count <= 0:
        return {}
    # Synthetic address -> hit-count map keyed by edge index.
    return {i: 1 for i in range(min(edge_count, 4096))}


def _maybe_update_mutation_coverage(
    mutation_engine: Any,
    coverage: Optional[Dict[int, int]],
) -> bool:
    if coverage is None or mutation_engine is None:
        return False
    updater = getattr(mutation_engine, "update_coverage", None)
    if not callable(updater):
        return False
    try:
        updater(coverage)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("MutationEngine.update_coverage failed: %s", exc)
        return False


def update_coverage(
    mutation_engine: Any,
    stats: Optional[Dict[str, Any]] = None,
    *,
    out_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Public helper: derive coverage from AFL stats and push into MutationEngine.

    Returns a small status dict (never fabricates coverage when stats are absent).
    """
    resolved = dict(stats or {})
    if not resolved and out_dir is not None:
        resolved = _load_stats(Path(out_dir))
    coverage = _coverage_from_stats(resolved)
    applied = _maybe_update_mutation_coverage(mutation_engine, coverage)
    return {
        "applied": applied,
        "coverage_edges": len(coverage) if coverage else 0,
        "stats_keys": sorted(resolved.keys())[:20],
        "reason": None if applied else ("no_coverage" if coverage is None else "engine_missing_update_coverage"),
    }


def run_campaign(
    binary_path: Union[str, Path],
    seed_dir: Union[str, Path],
    out_dir: Union[str, Path],
    duration_sec: float = 60.0,
    mode: str = "qemu",
    mutation_engine: Any = None,
    extra_args: Optional[List[str]] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Run a time-bounded AFL++ campaign.

    Args:
        binary_path: Target binary (or harness) path.
        seed_dir: Directory of seed inputs (``-i``).
        out_dir: AFL output directory (``-o``).
        duration_sec: Max wall-clock seconds to run afl-fuzz.
        mode: ``\"qemu\"`` (adds ``-Q``) or ``\"native\"`` (instrumented binary).
        mutation_engine: Optional MutationEngine instance; if it exposes
            ``update_coverage``, coverage derived from fuzzer_stats is applied.
        extra_args: Extra CLI flags appended before ``--`` / binary.
        env: Optional environment overrides (merged onto os.environ).

    Returns:
        Campaign result dict. When AFL is missing:
        ``{available: false, reason: ..., message: ...}``.
    """
    probe = afl_available()
    if not probe.get("available"):
        reason = probe.get("reason", "afl-fuzz unavailable")
        return {
            "available": False,
            "reason": reason,
            "message": f"AFL campaign skipped: {reason}",
            "crashes": [],
            "stats": {},
        }

    binary = Path(binary_path)
    seeds = Path(seed_dir)
    output = Path(out_dir)
    if not binary.is_file():
        return {
            "available": True,
            "error": f"binary not found: {binary}",
            "crashes": [],
            "stats": {},
        }
    if not seeds.is_dir():
        return {
            "available": True,
            "error": f"seed directory not found: {seeds}",
            "crashes": [],
            "stats": {},
        }

    output.mkdir(parents=True, exist_ok=True)
    mode_norm = (mode or "qemu").lower().strip()
    if mode_norm not in {"qemu", "native"}:
        return {
            "available": True,
            "error": f"unsupported mode '{mode}' (use 'qemu' or 'native')",
            "crashes": [],
            "stats": {},
        }

    cmd = [
        probe["binary"],
        "-i", str(seeds),
        "-o", str(output),
        "-V", str(max(1, int(duration_sec))),
    ]
    if mode_norm == "qemu":
        cmd.append("-Q")
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(["--", str(binary)])

    import os

    run_env = os.environ.copy()
    # Non-interactive defaults for headless CI / API workers.
    run_env.setdefault("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
    run_env.setdefault("AFL_SKIP_CPUFREQ", "1")
    if env:
        run_env.update(env)

    started = time.monotonic()
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=float(duration_sec) + 30.0,
            check=False,
            env=run_env,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - started
        stats = _load_stats(output)
        crashes = list_crashes(output)
        coverage = _coverage_from_stats(stats)
        coverage_updated = _maybe_update_mutation_coverage(mutation_engine, coverage)
        return {
            "available": True,
            "mode": mode_norm,
            "timed_out": True,
            "elapsed_sec": elapsed,
            "returncode": None,
            "stderr": (exc.stderr or b"").decode(errors="replace")[:1000] if isinstance(exc.stderr, bytes) else str(exc.stderr or "")[:1000],
            "stats": stats,
            "crashes": crashes,
            "coverage_updated": coverage_updated,
            "command": cmd,
        }
    except FileNotFoundError:
        return {
            "available": False,
            "reason": "afl-fuzz not found during invocation",
            "message": "AFL campaign skipped: afl-fuzz disappeared from PATH",
            "crashes": [],
            "stats": {},
        }

    elapsed = time.monotonic() - started
    stats = _load_stats(output)
    crashes = list_crashes(output)
    coverage = _coverage_from_stats(stats)
    coverage_updated = _maybe_update_mutation_coverage(mutation_engine, coverage)

    return {
        "available": True,
        "mode": mode_norm,
        "timed_out": False,
        "elapsed_sec": elapsed,
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "")[:1000],
        "stderr": (completed.stderr or "")[:1000],
        "stats": stats,
        "crashes": crashes,
        "crash_count": len(crashes),
        "coverage_updated": coverage_updated,
        "command": cmd,
    }


def _load_stats(out_dir: Path) -> Dict[str, Any]:
    for candidate in (
        out_dir / "fuzzer_stats",
        out_dir / "default" / "fuzzer_stats",
    ):
        parsed = parse_fuzzer_stats(candidate)
        if parsed:
            return parsed
    return {}


def run_afl_cmin(
    binary_path: Union[str, Path],
    input_dir: Union[str, Path],
    output_dir: Union[str, Path],
    mode: str = "qemu",
    extra_args: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Corpus minimization via ``afl-cmin`` when installed."""
    cmin = shutil.which("afl-cmin")
    if not cmin:
        return {
            "available": False,
            "reason": "afl-cmin not found on PATH",
            "message": "Corpus minimization skipped: install AFL++ tools including afl-cmin",
        }

    cmd = [cmin, "-i", str(input_dir), "-o", str(output_dir)]
    if (mode or "").lower() == "qemu":
        cmd.append("-Q")
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(["--", str(binary_path)])

    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False)
    except FileNotFoundError:
        return {"available": False, "reason": "afl-cmin not found during invocation"}
    except subprocess.TimeoutExpired:
        return {"available": True, "error": "afl-cmin timed out", "command": cmd}

    return {
        "available": True,
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "")[:1000],
        "stderr": (completed.stderr or "")[:1000],
        "output_dir": str(output_dir),
        "command": cmd,
    }


def run_afl_tmin(
    binary_path: Union[str, Path],
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    mode: str = "qemu",
    extra_args: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Test-case minimization via ``afl-tmin`` when installed."""
    tmin = shutil.which("afl-tmin")
    if not tmin:
        return {
            "available": False,
            "reason": "afl-tmin not found on PATH",
            "message": "Test-case minimization skipped: install AFL++ tools including afl-tmin",
        }

    cmd = [tmin, "-i", str(input_file), "-o", str(output_file)]
    if (mode or "").lower() == "qemu":
        cmd.append("-Q")
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(["--", str(binary_path)])

    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False)
    except FileNotFoundError:
        return {"available": False, "reason": "afl-tmin not found during invocation"}
    except subprocess.TimeoutExpired:
        return {"available": True, "error": "afl-tmin timed out", "command": cmd}

    return {
        "available": True,
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "")[:1000],
        "stderr": (completed.stderr or "")[:1000],
        "output_file": str(output_file),
        "command": cmd,
    }


def minify_crash(
    binary_path: Union[str, Path],
    crash_path: Union[str, Path],
    output_file: Optional[Union[str, Path]] = None,
    mode: str = "qemu",
    extra_args: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Minimize a single crash input via ``afl-tmin`` when installed.

    Returns available=False (never fabricated minimized bytes) when tools
    or inputs are missing.
    """
    crash = Path(crash_path)
    if not crash.is_file():
        return {
            "available": True,
            "error": f"crash input not found: {crash}",
            "message": "Crash minify skipped: input file missing",
        }
    out = Path(output_file) if output_file else crash.with_suffix(crash.suffix + ".min")
    result = run_afl_tmin(
        binary_path=binary_path,
        input_file=crash,
        output_file=out,
        mode=mode,
        extra_args=extra_args,
    )
    if result.get("available") and result.get("returncode") == 0 and out.is_file():
        result["minified_path"] = str(out)
        result["minified_size"] = out.stat().st_size
        result["original_size"] = crash.stat().st_size
    return result


def minify_crashes(
    binary_path: Union[str, Path],
    out_dir: Union[str, Path],
    mode: str = "qemu",
    limit: int = 20,
) -> Dict[str, Any]:
    """Minimize up to ``limit`` crash artifacts under an AFL output directory."""
    probe = afl_available()
    if not probe.get("available"):
        return {
            "available": False,
            "reason": probe.get("reason", "afl-fuzz unavailable"),
            "message": "Crash minify skipped: AFL tools not on PATH",
            "results": [],
        }
    if not probe.get("afl_tmin"):
        return {
            "available": False,
            "reason": "afl-tmin not found on PATH",
            "message": "Crash minify skipped: install AFL++ including afl-tmin",
            "results": [],
        }

    crashes = list_crashes(out_dir)[: max(0, int(limit))]
    results = []
    for crash in crashes:
        results.append(
            minify_crash(binary_path, crash["path"], mode=mode)
        )
    return {
        "available": True,
        "crash_count": len(crashes),
        "results": results,
    }
