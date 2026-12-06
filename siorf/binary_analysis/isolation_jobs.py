"""
The work done inside the analysis process (siorf/binary_analysis/isolation.py).

A job takes JSON parameters (``path`` is the artifact) and the progress callback,
and returns JSON-serializable data. The engine is imported inside the jobs
because the engine itself refers to this module.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

Progress = Optional[Callable[..., Any]]


def _engine(params: Dict[str, Any]) -> Any:
    from siorf.binary_analysis.engine import BinaryAnalysisEngine

    return BinaryAnalysisEngine(config={"binary_analysis": params.get("binary_config") or {}})


async def analyze(params: Dict[str, Any], progress: Progress) -> Dict[str, Any]:
    return await _engine(params).analyze_binary_in_process(
        params["path"], progress_callback=progress, **params["arguments"])


async def fuzz(params: Dict[str, Any], progress: Progress) -> Dict[str, Any]:
    return await _engine(params).fuzz_binary_in_process(
        params["path"], progress_callback=progress, **params["arguments"])


async def symbolic(params: Dict[str, Any], progress: Progress) -> Dict[str, Any]:
    return await _engine(params).explore_symbolically_in_process(
        params["path"], progress_callback=progress, **params["arguments"])


async def inspect(params: Dict[str, Any], progress: Progress) -> Dict[str, Any]:
    """Detect and parse only. ``parsed`` is None for an unknown format."""
    from siorf.binary_analysis.parsers.binary_detector import BinaryFormat

    engine = _engine(params)
    content = Path(params["path"]).read_bytes()
    format_type, confidence = engine.binary_detector.detect(content, hint_name=params.get("hint_name"))
    parsed = None
    if format_type != BinaryFormat.UNKNOWN:
        parsed = await engine._parse_binary(params["path"], format_type)
    return {"format": format_type.value, "confidence": confidence, "parsed": parsed}


async def disassemble(params: Dict[str, Any], progress: Progress) -> List[Dict[str, Any]]:
    """Disassemble consecutive slices of the input file, each at its own address,
    until ``max_instructions`` is reached."""
    engine = _engine(params)
    engine._initialize_architecture(params["architecture"])
    disassembler = (
        engine.x86_disassembler if params["architecture"] in {"x86", "x64"} else engine.arm_disassembler)
    if not disassembler:
        raise ValueError("No native disassembler is available for the detected architecture.")
    out: List[Dict[str, Any]] = []
    limit = params["max_instructions"]
    with open(params["path"], "rb") as handle:
        for length, start_address in params["slices"]:
            data = handle.read(length)
            if len(out) >= limit:
                break
            for inst in disassembler.disassemble_range(
                    data, start_address=start_address, max_instructions=limit - len(out)):
                out.append(dict(inst.__dict__))
    return out


async def dex_summaries(params: Dict[str, Any], progress: Progress) -> List[Dict[str, Any]]:
    """Summaries of a DEX file, or of every DEX entry of a ZIP/APK."""
    from siorf.binary_analysis.internal_re import dex_summary

    content = Path(params["path"]).read_bytes()
    max_strings = params["max_strings"]
    if content.startswith(b"dex\n"):
        return [{"name": params["name"], **dex_summary(content, max_strings=max_strings)}]
    summaries: List[Dict[str, Any]] = []
    if content[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                for name in zf.namelist():
                    if name.lower().endswith(".dex"):
                        summaries.append({"name": name, **dex_summary(zf.read(name), max_strings=max_strings)})
        except (zipfile.BadZipFile, OSError) as exc:
            raise ValueError(f"Unable to read APK/ZIP: {exc}") from exc
    return summaries


async def android_resources(params: Dict[str, Any], progress: Progress) -> Dict[str, Any]:
    from siorf.binary_analysis.internal_re import android_resource_summary

    return android_resource_summary(Path(params["path"]).read_bytes(), max_files=params["max_files"])
