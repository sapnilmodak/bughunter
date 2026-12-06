"""
Binary Analysis Engine - Main Orchestration Engine

Orchestrates all binary analysis modules for comprehensive analysis.
"""

from siorf.android_intel.flutter import dart_package_imports, is_dart_snapshot
from typing import Optional, Dict, Any, List, Callable, Tuple
from pathlib import Path
import asyncio
import hashlib
import random
import os
import re
import tempfile
import time
import zipfile

from siorf.android_intel.safezip import read_bounded
from siorf.core.attack_engine_base import AttackEngineBase
from siorf.utils.logger import Logger
from .models import Vulnerability, Exploit

from . import isolation, isolation_jobs
from .parsers.binary_detector import BinaryDetector, BinaryFormat
from .parsers.pe_parser import PEParser
from .parsers.elf_parser import ELFParser
from .parsers.apk_parser import APKParser
from .parsers.pkg_parser import PKGParser
from .parsers.universal_parser import UniversalArtifactParser

from .disassembler.x86_disassembler import X86Disassembler
from .disassembler.arm_disassembler import ARMDisassembler

from .static_analyzer.function_analyzer import FunctionAnalyzer
from .static_analyzer.cfg_builder import CFGBuilder
from .static_analyzer.vulnerability_scanner import VulnerabilityScanner
from .static_analyzer.mitigations import check_mitigations
from .static_analyzer.rop_gadget_finder import ROPGadgetFinder
from .static_analyzer.platform_posture import PlatformPostureAnalyzer
from .static_analyzer.correlation import CrossArtifactCorrelator, TaintAnalyzer
from .pipeline import AnalysisProfiles, RecursiveUnpacker

from .dynamic_emulator.cpu_emulator import CPUEmulator
from .dynamic_emulator.memory_manager import MemoryManager
from .dynamic_emulator.syscall_handler import SyscallHandler
from .dynamic_emulator.execution_tracer import ExecutionTracer

from .fuzzer.register_fuzzer import RegisterFuzzer
from .fuzzer.instruction_breaker import InstructionBreaker
from .fuzzer.function_breaker import FunctionBreaker
from .fuzzer.mutation_engine import MutationEngine

from .shellcode.generator import ShellcodeGenerator
from .shellcode.encoder import ShellcodeEncoder

from .exploit.exploit_builder import ExploitBuilder
from .exploit.rop_chain_builder import ROPChainBuilder
from .exploit.payload_crafter import PayloadCrafter
from .exploit.poc_generator import PoCGenerator
from .exploit.exploitability_scorer import ExploitabilityScorer
from .symbolic.symbolic_engine import SymbolicExecutionEngine
from .finding_labels import emulation_crash_class


def _section_display_name(section: Dict[str, Any]) -> str:
    return str(section.get("Name") or section.get("name") or "")


def _section_file_span(section: Dict[str, Any]) -> Tuple[int, int, int]:
    """
    Map PE, ELF, Mach-O, or generic section dicts to (file_offset, file_size, virtual_address).
    """
    raw_off = section.get("PointerToRawData")
    if raw_off is None:
        raw_off = section.get("sh_offset")
    if raw_off is None:
        raw_off = section.get("offset")

    raw_sz = section.get("SizeOfRawData")
    if raw_sz is None:
        raw_sz = section.get("sh_size")
    if raw_sz is None:
        raw_sz = section.get("size")

    vaddr = section.get("VirtualAddress")
    if vaddr is None:
        vaddr = section.get("sh_addr")
    if vaddr is None:
        vaddr = section.get("addr")

    try:
        o = int(raw_off or 0)
        s = int(raw_sz or 0)
        v = int(vaddr or 0)
    except (TypeError, ValueError):
        return 0, 0, 0
    return o, s, v


def _section_is_executable(section: Dict[str, Any]) -> bool:
    """True if section is likely native code (PE/ELF permissions, Mach-O flags, or common names)."""
    perms = section.get("Permissions") or []
    if isinstance(perms, str):
        perms = [perms]
    if "EXECUTE" in perms:
        return True

    flags = section.get("flags")
    if isinstance(flags, int) and (flags & (0x80000000 | 0x400)):
        return True

    n = _section_display_name(section).lower()
    if n in (".text", "__text", "code"):
        return True
    seg = str(section.get("segment") or "").lower()
    if seg in ("__text", "__code"):
        return True
    return False


_APK_NATIVE_ABI_PRIORITY = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86")
# Guard against decompression-bomb zip entries before reading a native
# library's bytes fully into memory for ELF parsing.
_MAX_APK_LIBRARY_ENTRY_SIZE = 64 * 1024 * 1024  # 64MB


def _pick_apk_native_library(native_libraries: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pick one embedded .so from APK metadata; prefer arm64-v8a then other common ABIs."""
    if not native_libraries:
        return None
    for abi in _APK_NATIVE_ABI_PRIORITY:
        for lib in native_libraries:
            if isinstance(lib, dict) and lib.get("architecture") == abi and lib.get("name"):
                return lib
    for lib in native_libraries:
        if isinstance(lib, dict) and lib.get("name"):
            return lib
    return None


def _apk_abi_sort_rank(abi: str) -> int:
    try:
        return _APK_NATIVE_ABI_PRIORITY.index(abi)
    except ValueError:
        return len(_APK_NATIVE_ABI_PRIORITY)


def _apk_secondary_so_cap() -> int:
    raw = (os.environ.get("SIORF_BINARY_APK_SECONDARY_SO_MAX") or "32").strip()
    try:
        n = int(raw)
    except ValueError:
        n = 32
    return max(0, min(n, 128))


_PT_LOAD = 1


def _elf_vaddr_to_file_offset(segments: List[Dict[str, Any]], vaddr: int) -> Optional[int]:
    """Map ELF virtual address to on-disk offset using PT_LOAD segments."""
    if vaddr < 0:
        return None
    for seg in segments:
        if not isinstance(seg, dict):
            continue
        try:
            p_type = int(seg.get("p_type") or 0)
        except (TypeError, ValueError):
            continue
        if p_type != _PT_LOAD:
            continue
        try:
            pv = int(seg.get("p_vaddr") or 0)
            po = int(seg.get("p_offset") or 0)
            pm = int(seg.get("p_memsz") or seg.get("p_filesz") or 0)
        except (TypeError, ValueError):
            continue
        if pm > 0 and pv <= vaddr < pv + pm:
            return po + (vaddr - pv)
    return None


def _apk_elf_dt_needed_import_rows(
    raw: bytes,
    elf_dict: Dict[str, Any],
    apk_so_path: str,
) -> List[Dict[str, Any]]:
    """Turn ELF dynamic DT_NEEDED entries into import rows for API merge."""
    dyn = elf_dict.get("dynamic_info")
    if not isinstance(dyn, dict):
        return []
    needed_offs = dyn.get("DT_NEEDED")
    if not isinstance(needed_offs, list) or not needed_offs:
        return []
    try:
        strtab_va = int(dyn.get("DT_STRTAB"))
    except (TypeError, ValueError):
        return []
    segs = elf_dict.get("segments") if isinstance(elf_dict.get("segments"), list) else []
    strtab_off = _elf_vaddr_to_file_offset(segs, strtab_va)
    if strtab_off is None or strtab_off < 0 or strtab_off >= len(raw):
        return []
    rows: List[Dict[str, Any]] = []
    for off in needed_offs:
        try:
            o = int(off)
        except (TypeError, ValueError):
            continue
        abs_off = strtab_off + o
        if abs_off < 0 or abs_off >= len(raw):
            continue
        end = raw.find(b"\x00", abs_off)
        if end == -1:
            continue
        name = raw[abs_off:end].decode("utf-8", errors="ignore").strip()
        if not name:
            continue
        rows.append(
            {
                "name": name,
                "function": name,
                "library": None,
                "module": None,
                "import_kind": "elf_dt_needed",
                "apk_native_library": apk_so_path,
            }
        )
    return rows


def _apk_scan_printable_strings(
    data: bytes,
    min_len: int = 4,
    max_strings: int = 2000,
) -> List[Dict[str, Any]]:
    """Extract ASCII printable runs (production IOC / JNI name recovery)."""
    if not data or max_strings <= 0:
        return []
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, min_len))
    out: List[Dict[str, Any]] = []
    for m in pattern.finditer(data):
        if len(out) >= max_strings:
            break
        out.append({"value": m.group().decode("ascii", errors="ignore"), "offset": m.start()})
    return out


def _native_printable_strings(
    data: bytes,
    sections: List[Dict[str, Any]],
    min_len: int = 6,
    max_strings: int = 5000,
    max_length: int = 500,
) -> List[Dict[str, Any]]:
    """Distinct ASCII strings of a native binary with their file offset, data sections first.

    Bounded: a large binary holds millions of printable runs. Data sections come before code,
    where printable runs are mostly instruction bytes.
    """
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    spans: List[Tuple[bool, int, int, str]] = []
    for section in sections:
        offset, size, _ = _section_file_span(section)
        if offset >= 0 and size > 0 and offset < len(data):
            name = str(section.get("Name") or section.get("name") or "")
            spans.append((_section_is_executable(section), offset, min(offset + size, len(data)), name))
    spans.sort(key=lambda span: (span[0], span[1]))
    if not spans:
        spans = [(False, 0, len(data), "")]
    seen: set = set()
    out: List[Dict[str, Any]] = []
    for _, start, end, name in spans:
        for match in pattern.finditer(data, start, end):
            value = match.group()[:max_length].decode("ascii")
            if value in seen:
                continue
            seen.add(value)
            out.append({"value": value, "offset": match.start(), "section": name})
            if len(out) >= max_strings:
                return out
    return out


def _apk_merge_import_rows(
    existing: List[Dict[str, Any]],
    new_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Dedupe merged APK native import rows (function, module, source path)."""
    seen: set[Tuple[str, str, str]] = set()
    out: List[Dict[str, Any]] = []

    def row_key(d: Dict[str, Any]) -> Tuple[str, str, str]:
        fn = str(d.get("function") or d.get("name") or "")
        lib = str(d.get("library") or d.get("module") or "")
        src = str(d.get("apk_native_library") or "")
        return (fn, lib, src)

    for bucket in (existing, new_rows):
        for item in bucket:
            if not isinstance(item, dict):
                continue
            k = row_key(item)
            if k in seen:
                continue
            seen.add(k)
            out.append(dict(item))
    return out


def _apk_coalesce_string_records(
    by_path: List[Tuple[str, List[Dict[str, Any]]]],
    max_values: int = 12000,
) -> List[Dict[str, Any]]:
    """Merge string scans from multiple embedded .so files; one record per value with library provenance."""
    merged: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for zpath, recs in by_path:
        for rec in recs:
            v = rec.get("value") if isinstance(rec, dict) else None
            if not isinstance(v, str) or not v:
                continue
            if v not in merged and len(order) >= max_values:
                continue
            ent = merged.get(v)
            if ent is None:
                ent = {
                    "value": v,
                    "source": "apk_embedded_native",
                    "apk_native_libraries": [],
                }
                merged[v] = ent
                order.append(v)
            libs = ent.setdefault("apk_native_libraries", [])
            if zpath and zpath not in libs:
                libs.append(zpath)
    return [merged[k] for k in order if k in merged]


class BinaryAnalysisEngine(AttackEngineBase):
    """
    Binary Analysis Engine.
    
    Orchestrates all binary analysis modules for comprehensive analysis.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize binary analysis engine.
        
        Args:
            config: Configuration dictionary
        """
        super().__init__(config)
        
        self.binary_config = config.get("binary_analysis", {}) if config else {}
        
        # Initialize parsers
        self.binary_detector = BinaryDetector()
        self.pe_parser = PEParser()
        self.elf_parser = ELFParser()
        self.apk_parser = APKParser()
        self.pkg_parser = PKGParser()
        self.universal_parser = UniversalArtifactParser()
        
        # Initialize disassemblers (will be set based on architecture)
        self.x86_disassembler = None
        self.arm_disassembler = None
        
        # Initialize static analyzers
        self.function_analyzer = None
        self.cfg_builder = CFGBuilder()
        self.vulnerability_scanner = VulnerabilityScanner()
        self.rop_gadget_finder = ROPGadgetFinder()
        self.platform_posture_analyzer = PlatformPostureAnalyzer()
        self.cross_artifact_correlator = CrossArtifactCorrelator()
        self.taint_analyzer = TaintAnalyzer()
        self.recursive_unpacker = RecursiveUnpacker(self.binary_detector)
        
        # Initialize dynamic emulators
        self.cpu_emulator = None
        self.memory_manager = MemoryManager()
        self.syscall_handler = None
        self.execution_tracer = ExecutionTracer()
        
        # Initialize fuzzers
        self.register_fuzzer = RegisterFuzzer()
        self.instruction_breaker = InstructionBreaker()
        self.function_breaker = FunctionBreaker()
        self.mutation_engine = MutationEngine()
        
        # Initialize shellcode/exploit
        self.shellcode_generator = ShellcodeGenerator()
        self.shellcode_encoder = ShellcodeEncoder()
        self.exploit_builder = ExploitBuilder()
        self.rop_chain_builder = ROPChainBuilder()
        self.payload_crafter = PayloadCrafter()
        self.poc_generator = PoCGenerator()
        self.exploitability_scorer = ExploitabilityScorer()
        self.symbolic_execution_engine = SymbolicExecutionEngine()

    @staticmethod
    def _normalize_disassembly_cpu(architecture: Optional[str]) -> str:
        """Use only known native ISAs for disassembly; do not guess x64."""
        a = (architecture or "generic").strip()
        if a in ("x86", "x64", "arm", "arm64"):
            return a
        if a.startswith("unknown_"):
            return "generic"
        return "generic"

    @staticmethod
    def _has_native_cpu_architecture(architecture: Optional[str]) -> bool:
        a = (architecture or "").strip()
        return a in ("x86", "x64", "arm", "arm64")

    @staticmethod
    def _supports_native_executable_analysis(
        architecture: Optional[str],
        format_name: Optional[str] = None,
        artifact_type: Optional[str] = None,
    ) -> bool:
        """Require both a supported ISA and a native executable/container format."""
        if not BinaryAnalysisEngine._has_native_cpu_architecture(architecture):
            return False
        normalized_type = (artifact_type or format_name or "").strip().lower()
        if not normalized_type:
            return True
        return normalized_type in {"pe", "elf", "macho"}
    
    async def _run_isolated(
        self,
        job: Callable[..., Any],
        binary_path: str,
        arguments: Dict[str, Any],
        progress_callback: Optional[Callable[[str, float], None]],
    ) -> Any:
        """Run one of the jobs in isolation_jobs in a killable, memory-limited process."""
        configured = self.binary_config.get("hard_timeout_seconds")
        return await isolation.run_job(
            job,
            {"path": str(binary_path), "arguments": arguments, "binary_config": self.binary_config},
            timeout_seconds=float(configured) if configured else None,
            progress_callback=progress_callback,
        )

    async def analyze_binary(
        self,
        binary_path: str,
        analysis_type: str = "comprehensive",
        profile: Optional[str] = None,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        original_filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Analyze binary file in a separate process; the caller's process never
        parses it. See ``analyze_binary_in_process`` for arguments and result.

        Raises ``isolation.AnalysisTimeout`` (an ``asyncio.TimeoutError``) when
        the hard timeout kills the process, and ``isolation.AnalysisProcessError``
        when it crashes or hits its memory limit.
        """
        return await self._run_isolated(
            isolation_jobs.analyze,
            binary_path,
            {"analysis_type": analysis_type, "profile": profile, "original_filename": original_filename},
            progress_callback,
        )

    async def analyze_binary_in_process(
        self,
        binary_path: str,
        analysis_type: str = "comprehensive",
        profile: Optional[str] = None,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        original_filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Analyze binary file in this process. Called inside the analysis process;
        services must use ``analyze_binary``.
        
        Args:
            binary_path: Path to binary file
            analysis_type: Type of analysis ("static", "dynamic", "comprehensive")
            progress_callback: Optional progress callback(status, progress)
            original_filename: Original client filename when ``binary_path`` is a temp file (improves format detection)
            
        Returns:
            Analysis result dictionary
        """
        started_at = time.monotonic()
        parse_seconds = 0.0
        static_seconds = 0.0
        dynamic_seconds = 0.0
        try:
            analysis_profile = AnalysisProfiles.get(profile or self.binary_config.get("profile"))
            if progress_callback:
                await progress_callback("Starting binary analysis...", 0.0)

            # Step 1: Detect binary format
            if progress_callback:
                await progress_callback("Detecting binary format...", 0.1)
            
            format_type, confidence = self.binary_detector.detect(
                binary_path, hint_name=original_filename
            )
            
            if format_type == BinaryFormat.UNKNOWN:
                raise ValueError(f"Unknown binary format: {binary_path}")
            
            # Step 2: Parse binary
            if progress_callback:
                await progress_callback("Parsing binary...", 0.2)
            
            binary_data = await self._parse_binary(binary_path, format_type)
            # APKData/PEData/ELFData carry no "format"/"artifact_type" field of
            # their own (see models.py) - without this, scan_artifact_metadata()
            # falls back to str(None or None or "") == "" and every metadata
            # finding's evidence.artifact_type is silently blank.
            binary_data.setdefault("artifact_type", format_type.value)
            binary_data.setdefault("format", format_type.value)
            architecture = binary_data.get('architecture', 'generic')
            disasm_cpu = self._normalize_disassembly_cpu(architecture)

            # Header-derived mitigation inventory (NX/PIE/RELRO/canary, DEP/ASLR/CFG/GS).
            if format_type in (BinaryFormat.ELF, BinaryFormat.PE):
                mitigations = await asyncio.to_thread(check_mitigations, binary_path)
                if mitigations:
                    binary_data["mitigations"] = mitigations

            # Save binary_info immediately after parsing
            if progress_callback and hasattr(progress_callback, '_save_partial'):
                try:
                    await progress_callback._save_partial({
                        "binary_info": {**binary_data, "disassembly_cpu": disasm_cpu}
                    })
                except:
                    pass
            
            # Initialize disassembly / emulation for supported native CPUs only (never default to x64)
            self._initialize_architecture(disasm_cpu)
            parse_seconds = round(time.monotonic() - started_at, 3)

            # Step 3: Static Analysis
            static_results: Dict[str, Any] = {}
            apk_native_meta: Optional[Dict[str, Any]] = None
            if analysis_profile.enable_static and analysis_type in ["static", "comprehensive"]:
                if progress_callback:
                    await progress_callback("Performing static analysis...", 0.3)

                if format_type == BinaryFormat.APK:
                    static_results = await self._apk_embedded_native_static_analysis(
                        apk_path=binary_path,
                        binary_data=dict(binary_data),
                        progress_callback=progress_callback,
                    )
                    apk_native_meta = static_results.pop("_apk_native_meta", None)
                    # Surfaced by _apk_embedded_native_static_analysis (GAP-10) -
                    # merge into binary_data so scan_artifact_metadata() below
                    # (which only reads binary_data, not static_results) picks
                    # up the embedded .so's own NX/PIE/RELRO/canary findings.
                    if static_results.get("mitigations"):
                        binary_data["mitigations"] = static_results["mitigations"]
                else:
                    static_results = await self.static_analysis(
                        binary_path,
                        progress_callback,
                        imports=binary_data.get("imports", []),
                        base_address=binary_data.get("base_address", 0),
                        sections=binary_data.get("sections", []),
                        binary_info=binary_data,
                    )
                metadata_vulns = await asyncio.to_thread(
                    self.vulnerability_scanner.scan_artifact_metadata,
                    binary_data,
                )
                static_results["vulnerabilities"] = self._merge_vulnerabilities(
                    static_results.get("vulnerabilities", []),
                    [v.__dict__ for v in metadata_vulns],
                )

            static_seconds = round(time.monotonic() - started_at - parse_seconds, 3)

            # Step 4: Dynamic Analysis
            dynamic_results = {}
            if (
                analysis_profile.enable_dynamic
                and analysis_type in ["dynamic", "comprehensive"]
                and self._supports_native_executable_analysis(
                    architecture,
                    format_name=format_type.value,
                    artifact_type=str(binary_data.get("artifact_type", "")),
                )
            ):
                if progress_callback:
                    await progress_callback("Performing dynamic analysis...", 0.6)
                
                dynamic_results = await self.dynamic_analysis(
                    binary_path,
                    progress_callback,
                    binary_info=binary_data
                )
            dynamic_seconds = round(time.monotonic() - started_at - parse_seconds - static_seconds, 3)

            # Step 5: Build results
            if progress_callback:
                await progress_callback("Building analysis results...", 0.9)

            if progress_callback:
                await progress_callback("Analysis complete!", 1.0)

            recursive_artifacts = await self.recursive_unpacker.unpack(binary_path, binary_data, analysis_profile)
            posture = self.platform_posture_analyzer.analyze({
                **binary_data,
                "format": format_type.value,
            }) if analysis_profile.enable_posture else {}
            if posture:
                static_results["posture"] = posture

            if analysis_profile.enable_taint:
                taint_flows = self.taint_analyzer.analyze(binary_data, static_results)
                static_results["taint_flows"] = taint_flows
                for flow in taint_flows:
                    static_results["vulnerabilities"] = self._merge_vulnerabilities(
                        static_results.get("vulnerabilities", []),
                        [{
                            "type": "taint_flow_risk",
                            "address": 0,
                            "severity": flow.get("risk", "medium"),
                            "description": flow.get("description", "Source-to-sink flow inferred"),
                            "evidence": flow,
                        }],
                    )

            correlation = self.cross_artifact_correlator.correlate(
                binary_data,
                static_results,
                recursive_artifacts,
                posture,
            ) if analysis_profile.enable_correlation else {}

            meta = binary_data.get("metadata") if isinstance(binary_data.get("metadata"), dict) else {}
            out_size = binary_data.get("file_size", 0) or meta.get("size", 0)
            if not out_size and binary_path and not isinstance(binary_path, (bytes, bytearray)):
                try:
                    p = Path(binary_path)
                    if p.is_file():
                        out_size = p.stat().st_size
                except OSError:
                    out_size = 0

            out_disasm_cpu = disasm_cpu
            if apk_native_meta and isinstance(apk_native_meta, dict):
                ea = str(apk_native_meta.get("elf_architecture") or "")
                if self._has_native_cpu_architecture(ea):
                    out_disasm_cpu = self._normalize_disassembly_cpu(ea)

            apk_native_secondary_n = 0
            if isinstance(apk_native_meta, dict):
                try:
                    apk_native_secondary_n = int(apk_native_meta.get("secondary_library_count") or 0)
                except (TypeError, ValueError):
                    ssum = apk_native_meta.get("secondary_summaries")
                    apk_native_secondary_n = len(ssum) if isinstance(ssum, list) else 0

            binary_info_out: Dict[str, Any] = {
                **dict(binary_data),
                "format": format_type.value,
                "format_confidence": confidence,
                "disassembly_cpu": out_disasm_cpu,
                "file_size": int(out_size) if out_size is not None else 0,
            }
            if apk_native_meta and isinstance(apk_native_meta, dict):
                binary_info_out["native_disassembly_source"] = apk_native_meta.get("library_zip_path")
                binary_info_out["native_disassembly_architecture"] = apk_native_meta.get("elf_architecture")
                binary_info_out["native_disassembly_abi"] = apk_native_meta.get("abi_folder")
                inv = apk_native_meta.get("native_library_inventory")
                if isinstance(inv, list) and inv:
                    binary_info_out["native_embedded_library_inventory"] = inv
                summaries = apk_native_meta.get("secondary_summaries")
                if isinstance(summaries, list) and summaries:
                    binary_info_out["native_secondary_library_summaries"] = summaries
                if apk_native_secondary_n > 0:
                    binary_info_out["native_secondary_library_count"] = apk_native_secondary_n
                if apk_native_meta.get("flutter_detected"):
                    binary_info_out["flutter"] = {
                        key: apk_native_meta.get(key)
                        for key in ("libapp_present", "libflutter_present", "dart_aot_disassembly",
                                    "dart_package_imports", "dart_package_import_count", "hardening_library")
                    }

            flow_arch = architecture
            flow_cpu = out_disasm_cpu
            if apk_native_meta and isinstance(apk_native_meta, dict):
                ea = str(apk_native_meta.get("elf_architecture") or "")
                if self._has_native_cpu_architecture(ea):
                    flow_arch = ea
                    flow_cpu = self._normalize_disassembly_cpu(ea)

            native_flow_mode = (
                static_results.get("analysis_mode", "metadata_only")
                if static_results
                else "metadata_only"
            )
            if native_flow_mode not in ("full", "metadata_only"):
                native_flow_mode = "metadata_only"

            return {
                "binary_info": binary_info_out,
                "static_analysis": static_results,
                "dynamic_analysis": dynamic_results,
                "format": format_type.value,
                "architecture": architecture,
                "file_size": int(out_size) if out_size is not None else 0,
                "profile": analysis_profile.name,
                "recursive_artifacts": recursive_artifacts,
                "correlation": correlation,
                "metrics": {
                    "parse_seconds": parse_seconds,
                    "static_analysis_seconds": static_seconds,
                    "dynamic_analysis_seconds": dynamic_seconds,
                    "total_seconds": round(time.monotonic() - started_at, 3),
                },
                "analysis_flow": {
                    "format": format_type.value,
                    "format_confidence": confidence,
                    "declared_architecture": flow_arch,
                    "disassembly_cpu": flow_cpu,
                    "native_static_analysis": native_flow_mode,
                    "apk_native_secondary_count": apk_native_secondary_n,
                    "dynamic_eligible": (
                        format_type != BinaryFormat.APK
                        and self._has_native_cpu_architecture(architecture)
                    ),
                },
            }
            
        except Exception as e:
            self.logger.error(f"Error analyzing binary: {e}")
            raise

    async def _apk_summarize_secondary_library(
        self,
        zf: zipfile.ZipFile,
        lib_meta: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Lightweight ELF pass for non-primary .so files: metadata, DT_NEEDED imports, strings.

        Returns (summary_dict, import_rows, string_records).
        """
        zpath = str(lib_meta.get("name") or "")
        summary_base: Dict[str, Any] = {
            "library_zip_path": zpath,
            "abi_folder": lib_meta.get("architecture"),
            "role": "secondary",
            "scan_status": "ok",
        }
        tmp_path: Optional[str] = None
        try:
            try:
                entry_info = zf.getinfo(zpath)
                if entry_info.file_size > _MAX_APK_LIBRARY_ENTRY_SIZE:
                    return (
                        {
                            **summary_base,
                            "scan_status": "skipped_too_large",
                            "detail": f"ZIP entry exceeds {_MAX_APK_LIBRARY_ENTRY_SIZE} byte cap",
                        },
                        [],
                        [],
                    )
                raw = read_bounded(zf, entry_info, _MAX_APK_LIBRARY_ENTRY_SIZE)
            except KeyError:
                return (
                    {
                        **summary_base,
                        "scan_status": "missing_from_zip",
                        "detail": "ZIP entry not found",
                    },
                    [],
                    [],
                )

            str_rows = _apk_scan_printable_strings(raw, max_strings=1500)
            fd, tmp_path = tempfile.mkstemp(suffix=".so")
            try:
                os.write(fd, raw)
            finally:
                os.close(fd)

            elf_parsed = await self.elf_parser.parse(tmp_path)
            elf_dict: Dict[str, Any] = dict(elf_parsed.__dict__)
            arch = str(elf_dict.get("architecture") or "generic")
            sections = elf_dict.get("sections") if isinstance(elf_dict.get("sections"), list) else []
            symbols = elf_dict.get("symbols") if isinstance(elf_dict.get("symbols"), list) else []
            exec_n = sum(1 for s in sections if isinstance(s, dict) and _section_is_executable(s))
            dyn = elf_dict.get("dynamic_info") if isinstance(elf_dict.get("dynamic_info"), dict) else {}
            needed_raw = dyn.get("DT_NEEDED")
            dt_n = len(needed_raw) if isinstance(needed_raw, list) else 0

            if not self._has_native_cpu_architecture(arch):
                return (
                    {
                        **summary_base,
                        "elf_architecture": arch,
                        "scan_status": "unsupported_isa",
                        "section_count": len(sections),
                        "symbol_count": len(symbols),
                        "dt_needed_count": dt_n,
                        "executable_section_count": exec_n,
                        "strings_recovered": len(str_rows),
                    },
                    [],
                    str_rows,
                )

            imp = _apk_elf_dt_needed_import_rows(raw, elf_dict, zpath)
            return (
                {
                    **summary_base,
                    "elf_architecture": arch,
                    "section_count": len(sections),
                    "symbol_count": len(symbols),
                    "dt_needed_count": dt_n,
                    "executable_section_count": exec_n,
                    "import_rows_recovered": len(imp),
                    "strings_recovered": len(str_rows),
                },
                imp,
                str_rows,
            )
        except MemoryError:
            raise
        except Exception as exc:
            self.logger.warning(f"Secondary native library scan failed for {zpath}: {exc}", exc_info=True)
            return (
                {**summary_base, "scan_status": "parse_error", "detail": str(exc)},
                [],
                [],
            )
        finally:
            if tmp_path:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass

    async def _apk_embedded_native_static_analysis(
        self,
        apk_path: str,
        binary_data: Dict[str, Any],
        progress_callback: Optional[Callable[[str, float], None]],
    ) -> Dict[str, Any]:
        """
        Run static disassembly on a primary embedded .so; summarize additional .so files.

        Merges DT_NEEDED-derived imports and printable strings across all scanned native libs.
        Full CFG / instruction list remains for the primary library only.

        Returns the same shape as ``static_analysis`` plus ``_apk_native_meta`` for the caller
        to merge into ``binary_info``.
        """
        empty: Dict[str, Any] = {
            "functions": [],
            "cfg": {"nodes": [], "edges": [], "basic_blocks": 0, "edge_count": 0},
            "vulnerabilities": [],
            "rop_gadgets": [],
            "instructions": [],
            "analysis_mode": "metadata_only",
            "instruction_heuristics_trusted": False,
            "static_analysis_note": (
                "This APK has no embedded .so libraries. "
                "Manifest, DEX, and resource metadata remain available; native disassembly applies only when JNI/native code is shipped."
            ),
        }

        libs = binary_data.get("native_libraries") if isinstance(binary_data.get("native_libraries"), list) else []
        inventory = [
            {
                "name": x.get("name"),
                "architecture": x.get("architecture"),
                "size": x.get("size"),
            }
            for x in libs
            if isinstance(x, dict) and x.get("name")
        ]
        # GAP-14 (scoped): identify Flutter/Dart AOT by the two libraries the
        # Flutter engine always ships (libapp.so = the compiled Dart
        # snapshot, libflutter.so = the engine runtime) - this is file
        # identification, not Dart bytecode disassembly (that format is a
        # much larger, separate effort). Honest about the boundary: no
        # function recovery, no method-channel mapping, just "is this
        # Flutter, and what's in libapp.so as printable strings."
        lib_names_lower = {str(x.get("name", "")).lower() for x in inventory}
        has_libapp = any(n.endswith("libapp.so") for n in lib_names_lower)
        has_libflutter = any(n.endswith("libflutter.so") for n in lib_names_lower)
        flutter_signal: Dict[str, Any] = {
            "flutter_detected": has_libapp or has_libflutter,
            "libapp_present": has_libapp,
            "libflutter_present": has_libflutter,
            "dart_aot_disassembly": "not_supported",  # honest, explicit - see module docstring
        }
        choice = _pick_apk_native_library(libs)
        if flutter_signal["flutter_detected"]:
            # Prefer libapp.so specifically over whatever _pick_apk_native_library's
            # plain ABI-priority rule would otherwise choose (likely libflutter.so,
            # the generic engine runtime) - libapp.so is the app's own compiled
            # Dart code, the one actually worth looking at here.
            libapp_lib = next(
                (x for x in libs if isinstance(x, dict) and str(x.get("name", "")).lower().endswith("libapp.so")),
                None,
            )
            if libapp_lib:
                choice = libapp_lib
        if not choice or not choice.get("name"):
            return empty

        tmp_path: Optional[str] = None
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                entry_info = zf.getinfo(choice["name"])
                if entry_info.file_size > _MAX_APK_LIBRARY_ENTRY_SIZE:
                    note = dict(empty)
                    note["static_analysis_note"] = (
                        f"Embedded library {choice['name']} exceeds the "
                        f"{_MAX_APK_LIBRARY_ENTRY_SIZE} byte analysis cap."
                    )
                    return note
                so_bytes = read_bounded(zf, entry_info, _MAX_APK_LIBRARY_ENTRY_SIZE)
            fd, tmp_path = tempfile.mkstemp(suffix=".so")
            try:
                os.write(fd, so_bytes)
            finally:
                os.close(fd)

            elf_parsed = await self.elf_parser.parse(tmp_path)
            elf_dict: Dict[str, Any] = dict(elf_parsed.__dict__)
            elf_arch = str(elf_dict.get("architecture") or "generic")
            disasm_cpu = self._normalize_disassembly_cpu(elf_arch)
            if not self._has_native_cpu_architecture(elf_arch):
                note = dict(empty)
                note["static_analysis_note"] = (
                    f"Embedded library {choice['name']} reports ISA {elf_arch}, which is not supported for disassembly."
                )
                return note

            self._initialize_architecture(disasm_cpu)
            if progress_callback:
                await progress_callback(
                    f"Disassembling embedded native library {choice['name']}...",
                    0.32,
                )

            static_out = await self.static_analysis(
                tmp_path,
                progress_callback,
                imports=[],
                base_address=int(elf_dict.get("entry_point", 0) or 0),
                sections=elf_dict.get("sections", []),
                binary_info={
                    **binary_data,
                    "format": "elf",
                    "architecture": elf_arch,
                    "entry_point": int(elf_dict.get("entry_point", 0) or 0),
                    "base_address": int(elf_dict.get("entry_point", 0) or 0),
                },
            )
            # GAP-10: the embedded native library never got NX/PIE/RELRO/canary
            # mitigation checks at all - the top-level analyze_binary() only
            # runs check_mitigations() for format_type ELF/PE directly (never
            # APK), so this is the only place it can happen for the .so an APK
            # actually ships. tmp_path is still the extracted .so on disk here.
            # A Dart AOT snapshot (libapp.so) is generated output, not a C/C++
            # library: missing RELRO or canaries there is not a weakness, so
            # hardening is judged on another bundled library.
            if is_dart_snapshot(str(choice["name"])):
                other = _pick_apk_native_library(
                    [x for x in libs if isinstance(x, dict) and not is_dart_snapshot(str(x.get("name", "")))])
                if other and other.get("name"):
                    with zipfile.ZipFile(apk_path, "r") as zf:
                        if zf.getinfo(other["name"]).file_size <= _MAX_APK_LIBRARY_ENTRY_SIZE:
                            with tempfile.TemporaryDirectory(prefix="siorf-so-") as folder:
                                target = os.path.join(folder, "library.so")
                                with open(target, "wb") as handle:
                                    handle.write(read_bounded(
                                        zf, zf.getinfo(other["name"]), _MAX_APK_LIBRARY_ENTRY_SIZE))
                                result = await asyncio.to_thread(check_mitigations, target)
                            if result:
                                static_out["mitigations"] = result
                                flutter_signal["hardening_library"] = other["name"]
            else:
                apk_native_mitigations = await asyncio.to_thread(check_mitigations, tmp_path)
                if apk_native_mitigations:
                    static_out["mitigations"] = apk_native_mitigations
            prim_imp = _apk_elf_dt_needed_import_rows(so_bytes, elf_dict, str(choice["name"]))
            prim_str = _apk_scan_printable_strings(so_bytes, max_strings=4000)
            if flutter_signal["flutter_detected"] and str(choice["name"]).lower().endswith("libapp.so"):
                # Dart AOT snapshots retain library import URIs as plain
                # strings (used for reflection/type metadata even with tree
                # shaking) - "package:name/path.dart" is Dart's own import
                # syntax, a reliable fingerprint distinct from any other
                # native library's strings. This is string recovery, not
                # instruction-level analysis - no function/route/channel
                # mapping is derived from it.
                # Search the whole library: the printable-string sample is capped.
                dart_imports = dart_package_imports(so_bytes)
                flutter_signal["dart_package_imports"] = dart_imports
                flutter_signal["dart_package_import_count"] = len(dart_imports)
            static_out["imports"] = _apk_merge_import_rows([], prim_imp)
            string_batches: List[Tuple[str, List[Dict[str, Any]]]] = [
                (str(choice["name"]), prim_str)
            ]

            secondary_summaries: List[Dict[str, Any]] = []
            cap = _apk_secondary_so_cap()
            others = [
                lib
                for lib in libs
                if isinstance(lib, dict) and lib.get("name") and lib["name"] != choice["name"]
            ]
            others.sort(
                key=lambda x: (_apk_abi_sort_rank(str(x.get("architecture") or "")), str(x.get("name") or ""))
            )

            if cap > 0 and others:
                if progress_callback:
                    await progress_callback(
                        f"Summarizing {min(len(others), cap)} additional native libraries (imports/strings)...",
                        0.34,
                    )
                with zipfile.ZipFile(apk_path, "r") as zf:
                    for lib_meta in others[:cap]:
                        summ, imp_rows, str_rows = await self._apk_summarize_secondary_library(zf, lib_meta)
                        secondary_summaries.append(summ)
                        cur_imp = static_out.get("imports")
                        if not isinstance(cur_imp, list):
                            cur_imp = []
                        static_out["imports"] = _apk_merge_import_rows(cur_imp, imp_rows)
                        string_batches.append((str(lib_meta.get("name")), str_rows))

            static_out["strings"] = _apk_coalesce_string_records(string_batches)
            static_out["_apk_native_meta"] = {
                "library_zip_path": choice["name"],
                "abi_folder": choice.get("architecture"),
                "elf_architecture": elf_arch,
                "native_library_inventory": inventory,
                "secondary_summaries": secondary_summaries,
                "secondary_library_count": len(secondary_summaries),
                **flutter_signal,
            }
            prior_note = static_out.get("static_analysis_note")
            prefix = f"Native disassembly is from embedded library {choice['name']} ({elf_arch}). "
            if secondary_summaries:
                prefix += (
                    f"{len(secondary_summaries)} additional .so libraries were summarized "
                    "(imports/strings/section metadata); instructions and CFG reflect the primary library only. "
                )
            if prior_note:
                static_out["static_analysis_note"] = prefix + str(prior_note)
            else:
                static_out["static_analysis_note"] = prefix.strip()
            return static_out
        except MemoryError:
            raise
        except Exception as exc:
            self.logger.error(f"APK embedded native static analysis failed: {exc}", exc_info=True)
            failed = dict(empty)
            failed["static_analysis_note"] = (
                f"Could not disassemble embedded native library {choice.get('name')}: {exc}"
            )
            return failed
        finally:
            if tmp_path:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass

    async def static_analysis(self, binary_path: str,
                             progress_callback: Optional[Callable[[str, float], None]] = None,
                             imports: Optional[List[Dict]] = None,
                             base_address: int = 0,
                             sections: Optional[List[Dict]] = None,
                             binary_info: Optional[Dict] = None) -> Dict[str, Any]:
        """Perform static analysis with symbol resolution."""
        results: Dict[str, Any] = {
            "functions": [],
            "cfg": {
                "nodes": [],
                "edges": [],
                "basic_blocks": 0,
                "edge_count": 0,
            },
            "vulnerabilities": [],
            "rop_gadgets": [],
            "instructions": [],
            "analysis_mode": "full",
        }
        
        try:
            if not (self.x86_disassembler or self.arm_disassembler):
                results["analysis_mode"] = "metadata_only"
                results["instruction_heuristics_trusted"] = False
                results["static_analysis_note"] = (
                    "Native disassembly, CFG, function recovery, and ROP require a supported CPU architecture "
                    "(x86, x64, arm, arm64). This artifact is non-native, container or metadata only, or the "
                    "ISA could not be determined from headers."
                )
                if progress_callback:
                    await progress_callback(
                        "Skipping native disassembly: unsupported or unknown CPU architecture for this artifact",
                        0.15,
                    )
                if progress_callback and hasattr(progress_callback, "_save_partial"):
                    try:
                        await progress_callback._save_partial({"static_analysis": results})
                    except Exception:
                        pass
                return results

            max_static_instructions = int(
                os.getenv(
                    "SIORF_BINARY_MAX_STATIC_INSTRUCTIONS",
                    str(self.binary_config.get("max_static_instructions", 100000))
                )
            )
            if max_static_instructions <= 0:
                max_static_instructions = 100000

            section_list: List[Dict[str, Any]] = list(sections) if sections else []
            if not section_list and isinstance(binary_info, dict):
                meta = binary_info.get("metadata")
                if isinstance(meta, dict):
                    nested = meta.get("sections")
                    if isinstance(nested, list):
                        section_list = [s for s in nested if isinstance(s, dict)]

            # Read binary data
            with open(binary_path, 'rb') as f:
                binary_data = f.read()

            # Printable strings of the artifact itself (APK analysis replaces these with its per-library records)
            results["strings"] = await asyncio.to_thread(_native_printable_strings, binary_data, section_list)

            # Disassemble
            if progress_callback:
                await progress_callback("Disassembling code...", 0.1)
            
            # Filter executable sections (PE uses Permissions; ELF/Mach-O need name/flags fallbacks)
            exec_sections: List[Dict[str, Any]] = []
            if section_list:
                exec_sections = [s for s in section_list if _section_is_executable(s)]
            
            instructions = []
            if exec_sections:
                for sec in exec_sections:
                    remaining_budget = max_static_instructions - len(instructions)
                    if remaining_budget <= 0:
                        break
                    offset, size, vaddr = _section_file_span(sec)
                    # Disassemble file-backed bytes only (offset may be 0 for rare layouts)
                    if size > 0 and offset >= 0 and (offset + size) <= len(binary_data):
                        sec_bytes = binary_data[offset : offset + size]
                        if self.x86_disassembler:
                            sec_inst = await asyncio.to_thread(
                                self.x86_disassembler.disassemble_range,
                                sec_bytes,
                                start_address=vaddr,
                                max_instructions=remaining_budget
                            )
                            instructions.extend(sec_inst)
                        elif self.arm_disassembler:
                            sec_inst = await asyncio.to_thread(
                                self.arm_disassembler.disassemble_range,
                                sec_bytes,
                                start_address=vaddr,
                                max_instructions=remaining_budget
                            )
                            instructions.extend(sec_inst)
            else:
                results["analysis_mode"] = "metadata_only"
                results["static_analysis_note"] = (
                    "No executable sections were identified for this artifact. Whole-file disassembly/CFG/ROP "
                    "fallback has been disabled to avoid generating misleading native-code analysis from data bytes."
                )

            had_executable_disassembly_targets = bool(exec_sections)
            instruction_heuristics_trusted = had_executable_disassembly_targets and len(instructions) > 0
            results["instruction_heuristics_trusted"] = instruction_heuristics_trusted
             
            # Save instructions immediately after disassembly
            results["instructions"] = [
                {
                    "address": i.address,
                    "bytes": i.bytes.hex() if hasattr(i.bytes, 'hex') else (i.bytes if isinstance(i.bytes, str) else ""),
                    "mnemonic": i.mnemonic,
                    "operands": i.operands,
                    "length": i.length,
                    "prefixes": i.prefixes if hasattr(i, 'prefixes') else []
                }
                for i in instructions
            ]
            
            # Save partial results after disassembly (instructions available)
            if progress_callback and hasattr(progress_callback, '_save_partial'):
                try:
                    await progress_callback._save_partial({
                        "static_analysis": {
                            "instructions": results["instructions"],
                            "analysis_mode": results.get("analysis_mode", "full"),
                            "instruction_heuristics_trusted": results.get(
                                "instruction_heuristics_trusted", False
                            ),
                            "static_analysis_note": results.get("static_analysis_note"),
                        },
                        "binary_info": binary_info or {}
                    })
                except:
                    pass

            if progress_callback:
                await progress_callback("Disassembly complete...", 0.25)
            
            # Analyze functions
            if progress_callback:
                await progress_callback("Analyzing functions...", 0.3)
            
            if self.function_analyzer:
                functions = await asyncio.to_thread(self.function_analyzer.find_functions, instructions)
                results["functions"] = [f.__dict__ for f in functions]
                
                # Save partial results after functions analysis
                if progress_callback and hasattr(progress_callback, '_save_partial'):
                    try:
                        await progress_callback._save_partial({
                            "static_analysis": {"functions": results["functions"]}
                        })
                    except:
                        pass
            
            cfg_allowed = bool(exec_sections) and bool(results["functions"])
            if cfg_allowed:
                if progress_callback:
                    await progress_callback("Building control flow graph...", 0.5)
                
                cfg = await asyncio.to_thread(self.cfg_builder.build, instructions)
                # Convert CFG to dict format with nodes and edges
                if hasattr(cfg, 'basic_blocks') and hasattr(cfg, 'edges'):
                    results["cfg"] = {
                        "nodes": [
                            {
                                "id": f"bb_{i}",
                                "address": bb.start_address if hasattr(bb, 'start_address') else 0,
                                "type": "basic_block",
                                "label": f"BB_{i}"
                            }
                            for i, bb in enumerate(cfg.basic_blocks)
                        ],
                        "edges": [
                            {
                                "from": f"bb_{e[0]}",
                                "to": f"bb_{e[1]}",
                                "type": "jump"
                            }
                            for e in cfg.edges
                        ],
                        "basic_blocks": len(cfg.basic_blocks),
                        "edge_count": len(cfg.edges)
                    }
                else:
                    results["cfg"] = {
                        "nodes": [],
                        "edges": [],
                        "basic_blocks": 0,
                        "edge_count": 0
                    }
            else:
                results["cfg"] = {
                    "nodes": [],
                    "edges": [],
                    "basic_blocks": 0,
                    "edge_count": 0
                }
                if not exec_sections:
                    results["cfg_note"] = (
                        "CFG generation skipped because no executable sections were identified."
                    )
                elif not results["functions"]:
                    results["cfg_note"] = (
                        "CFG generation skipped because no valid functions were recovered from the disassembly."
                    )
             
            # Save partial results after CFG
            if progress_callback and hasattr(progress_callback, '_save_partial'):
                try:
                    await progress_callback._save_partial({
                        "static_analysis": {
                            "cfg": results["cfg"],
                            "cfg_note": results.get("cfg_note"),
                            "analysis_mode": results.get("analysis_mode", "full"),
                            "static_analysis_note": results.get("static_analysis_note"),
                            "instruction_heuristics_trusted": results.get(
                                "instruction_heuristics_trusted", False
                            ),
                        }
                    })
                except:
                    pass
            
            # Scan vulnerabilities
            if progress_callback:
                await progress_callback("Scanning for vulnerabilities...", 0.7)
            
            def _run_vuln_scan():
                return self.vulnerability_scanner.scan(
                    instructions,
                    imports=imports,
                    base_address=base_address,
                    include_instruction_heuristics=instruction_heuristics_trusted,
                )

            vulnerabilities = await asyncio.to_thread(_run_vuln_scan)
            results["vulnerabilities"] = [v.__dict__ for v in vulnerabilities]
            
            # Save partial results after vulnerabilities
            if progress_callback and hasattr(progress_callback, '_save_partial'):
                try:
                    await progress_callback._save_partial({
                        "static_analysis": {"vulnerabilities": results["vulnerabilities"]}
                    })
                except:
                    pass
            
            # Find ROP gadgets
            if progress_callback:
                await progress_callback("Finding ROP gadgets...", 0.9)
            
            if instruction_heuristics_trusted and instructions:
                rop_gadgets = await asyncio.to_thread(
                    self.rop_gadget_finder.find_gadgets, instructions
                )
            else:
                rop_gadgets = []
            results["rop_gadgets"] = [g.__dict__ for g in rop_gadgets]
            
            # Save partial results after ROP gadgets
            if progress_callback and hasattr(progress_callback, '_save_partial'):
                try:
                    await progress_callback._save_partial({
                        "static_analysis": {"rop_gadgets": results["rop_gadgets"]}
                    })
                except:
                    pass
            
        except MemoryError:
            raise
        except Exception as e:
            self.logger.error(f"Error in static analysis: {e}", exc_info=True)
            # Ensure all required fields exist even on error
            if "instructions" not in results:
                results["instructions"] = []
            if "functions" not in results:
                results["functions"] = []
            if "cfg" not in results:
                results["cfg"] = {"nodes": [], "edges": [], "basic_blocks": 0, "edge_count": 0}
            if "vulnerabilities" not in results:
                results["vulnerabilities"] = []
            if "rop_gadgets" not in results:
                results["rop_gadgets"] = []
            if "instruction_heuristics_trusted" not in results:
                results["instruction_heuristics_trusted"] = False
        
        return results
    
    async def dynamic_analysis(self, binary_path: str,
                              progress_callback: Optional[Callable[[str, float], None]] = None,
                              binary_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Perform dynamic analysis using real Unicorn Engine CPU emulation."""
        results = {
            "execution_trace": [],
            "crashes": [],
            "coverage": {},
            "trace": [],
            "memory": {},
            "memory_map": []
        }

        try:
            # Setup emulator
            if not self.cpu_emulator:
                self.cpu_emulator = CPUEmulator()

            if not self.syscall_handler:
                self.syscall_handler = SyscallHandler()

            # Read binary code section
            with open(binary_path, 'rb') as f:
                binary_data = f.read(65536)

            # Run emulation via real Unicorn Engine
            if progress_callback:
                await progress_callback("Running dynamic emulation...", 0.3)

            emulation_result = await asyncio.to_thread(
                self.cpu_emulator.emulate_code,
                code=binary_data[:65536],   # First 64KB of raw code
                start_addr=0x400000,
                timeout_us=3_000_000,       # 3s timeout
                max_instructions=5_000,
                trace_enabled=True,
            )

            uc_avail = bool(getattr(self.cpu_emulator, "unicorn_available", False))
            results["emulation_engine"] = "unicorn" if uc_avail else "none"
            # What this run actually is - surfaced to API/UI so the trace is
            # never presented as the program's runtime behaviour.
            results["emulation_scope"] = "raw_file_bytes"
            results["emulation_scope_note"] = (
                "The first 64 KB of the file (including headers) were executed as code at 0x400000 "
                "without a loader, imports or input. Traces and faults here do not describe the "
                "program's behaviour and are not used as findings."
            )
            if not uc_avail:
                results["emulation_note"] = (
                    "Unicorn is not available in this environment; no instructions were executed. "
                    "Install dependencies (see requirements.txt: unicorn) for real CPU emulation."
                )
                results["emulation_degraded"] = True
            else:
                results["emulation_degraded"] = False
            require_uc = (os.environ.get("SIORF_BINARY_REQUIRE_UNICORN") or "").strip().lower() in (
                "1", "true", "yes", "on"
            )
            if require_uc and not uc_avail:
                results["emulation_require_unicorn_failed"] = True

            # Import trace into tracer
            await asyncio.to_thread(self.execution_tracer.record_from_emulation_trace, emulation_result.trace)

            # Populate results
            results["execution_trace"] = emulation_result.trace[:500]  # Limit to 500 entries
            results["coverage"] = {
                "unique_addresses": len(emulation_result.coverage),
                "instructions_executed": emulation_result.instructions_executed,
                "address_list": [hex(a) for a in sorted(emulation_result.coverage[:200])]
            }
            results["trace"] = self.execution_tracer.get_trace_dicts()[:200]
            results["loops_detected"] = self.execution_tracer.detect_loops()
            results["suspicious_activity"] = self.execution_tracer.get_suspicious_activity()
            memory_regions = self._build_dynamic_memory_regions(binary_info, emulation_result)
            results["memory_map"] = memory_regions
            results["memory"] = {
                "regions": memory_regions,
                "mapped_regions": len(memory_regions),
            }

            # Real program crashes from emulation only (not the "engine missing" sentinel)
            if emulation_result.crash and emulation_result.crash.crash_type != "UNICORN_NOT_INSTALLED":
                crash = emulation_result.crash
                _cc = emulation_crash_class(crash.crash_type)
                results["crashes"] = [{
                    "type": crash.crash_type,
                    "address": crash.address,
                    "address_hex": hex(crash.address),
                    "registers": crash.registers,
                    "message": crash.exception_message,
                    "crash_class": _cc,
                }]
                results["crash_class_summary"] = {
                    "emulated_target": 1 if _cc == "emulated_target" else 0,
                    "emulator_failure": 1 if _cc == "emulator_failure" else 0,
                }
            elif emulation_result.crash and emulation_result.crash.crash_type == "UNICORN_NOT_INSTALLED":
                results["crashes"] = []
                if not results.get("emulation_note"):
                    results["emulation_note"] = emulation_result.crash.exception_message or (
                        "Unicorn is required for real in-process CPU emulation."
                    )

        except MemoryError:
            raise
        except Exception as e:
            self.logger.error(f"Error in dynamic analysis: {e}", exc_info=True)

        return results

    def _build_dynamic_memory_regions(
        self,
        binary_info: Optional[Dict[str, Any]],
        emulation_result: Any,
    ) -> List[Dict[str, Any]]:
        """Build a stable memory map from emulator and binary metadata."""
        memory_regions: List[Dict[str, Any]] = []
        seen = set()

        def add_region(address: Any, size: Any, permissions: str, region_type: str, **extra: Any) -> None:
            try:
                normalized_address = int(address)
                normalized_size = int(size)
            except (TypeError, ValueError):
                return
            if normalized_size <= 0:
                return

            key = (normalized_address, normalized_size, permissions, region_type)
            if key in seen:
                return
            seen.add(key)

            region = {
                "address": normalized_address,
                "size": normalized_size,
                "permissions": permissions,
                "type": region_type,
            }
            region.update(extra)
            memory_regions.append(region)

        binary_info = binary_info if isinstance(binary_info, dict) else {}
        for region in getattr(emulation_result, "memory_map", []) or []:
            if not isinstance(region, dict):
                continue
            add_region(
                region.get("address", 0),
                region.get("size", 0),
                str(region.get("permissions", "rw-")),
                str(region.get("type", "emulated")),
                file_offset=region.get("file_offset"),
                virtual_address=region.get("address", 0),
            )

        try:
            base_address = int(binary_info.get("base_address", 0) or 0)
        except (TypeError, ValueError):
            base_address = 0

        for section in binary_info.get("sections", []) or []:
            if not isinstance(section, dict):
                continue
            token_set = {str(token).upper() for token in (section.get("Permissions", []) or [])}
            permissions = "".join([
                "r" if "READ" in token_set else "-",
                "w" if "WRITE" in token_set else "-",
                "x" if "EXECUTE" in token_set else "-",
            ])
            add_region(
                base_address + int(section.get("VirtualAddress", 0) or 0),
                int((section.get("SizeOfRawData") or section.get("VirtualSize") or 0) or 0),
                permissions,
                "section",
                name=section.get("Name"),
                file_offset=section.get("PointerToRawData"),
                virtual_address=base_address + int(section.get("VirtualAddress", 0) or 0),
            )

        crash_info = getattr(emulation_result, "crash", None)
        crash_address = getattr(crash_info, "address", 0) if crash_info else 0
        if crash_address:
            crash_page = int(crash_address) & ~(0x1000 - 1)
            add_region(crash_page, 0x1000, "---", "fault_region", virtual_address=crash_page)

        memory_regions.sort(key=lambda item: (item.get("address", 0), item.get("type", "")))
        return memory_regions
    
    async def fuzz_binary(
        self,
        binary_path: str,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        max_iterations: int = 500,
        strategy: str = "random",
        original_filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        """``fuzz_binary_in_process`` in a separate process. A timeout or a dead
        process is reported as ``status: "error"``, like other fuzzing errors."""
        try:
            return await self._run_isolated(
                isolation_jobs.fuzz,
                binary_path,
                {"max_iterations": max_iterations, "strategy": strategy,
                 "original_filename": original_filename},
                progress_callback,
            )
        except (isolation.AnalysisTimeout, isolation.AnalysisProcessError) as e:
            self.logger.error(f"Error in fuzz_binary: {e}")
            return {
                "test_cases": [],
                "crashes": [],
                "coverage": {},
                "unique_coverage": [],
                "status": "error",
                "error": str(e),
                "iterations": 0,
            }

    async def fuzz_binary_in_process(
        self,
        binary_path: str,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        max_iterations: int = 500,
        strategy: str = "random",
        original_filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Fuzz binary using real Unicorn emulation + AFL-style mutations.

        Each iteration:
          1. Mutate a copy of binary's code section
          2. Load mutated code into Unicorn emulator
          3. Execute and detect real crashes (SIGSEGV, SIGILL, timeout)
          4. Record crash info (type, address, register dump)
          5. Collect coverage (unique addresses hit)

        Args:
            binary_path: Path to binary file
            progress_callback: Optional async progress callback(msg, 0.0-1.0)
            max_iterations: Maximum fuzzing iterations
            strategy: Mutation strategy ("random", "guided", "coverage", "havoc")

        Returns:
            Dict with test_cases, crashes, coverage, iterations
        """
        try:
            if progress_callback:
                await progress_callback("Initializing fuzzer...", 0.0)

            results: Dict[str, Any] = {
                "test_cases": [],
                "crashes": [],
                "coverage": {},
                "unique_coverage": set(),
                "status": "running",
                "iterations": 0,
                "strategy": strategy,
            }

            # Initialize architecture — never default to x64 without header evidence
            if not self.cpu_emulator:
                format_type, _ = self.binary_detector.detect(
                    binary_path, hint_name=original_filename
                )
                binary_meta = await self._parse_binary(binary_path, format_type)
                disasm = self._normalize_disassembly_cpu(binary_meta.get("architecture", "generic"))
                if not self._has_native_cpu_architecture(disasm):
                    return {
                        "test_cases": [],
                        "crashes": [],
                        "coverage": {},
                        "unique_coverage": [],
                        "status": "skipped",
                        "error": (
                            f"Fuzzing requires a supported target ISA (x86, x64, arm, arm64); "
                            f"declared architecture was {binary_meta.get('architecture', 'generic')!r}."
                        ),
                        "iterations": 0,
                    }
                self._initialize_architecture(disasm)
            if not self.cpu_emulator:
                return {
                    "test_cases": [],
                    "crashes": [],
                    "coverage": {},
                    "unique_coverage": [],
                    "status": "error",
                    "error": "CPU emulator unavailable for the detected architecture.",
                    "iterations": 0,
                }

            if not getattr(self.cpu_emulator, "unicorn_available", False):
                require_uc = (os.environ.get("SIORF_BINARY_REQUIRE_UNICORN") or "").strip().lower() in (
                    "1", "true", "yes", "on"
                )
                out: Dict[str, Any] = {
                    "test_cases": [],
                    "crashes": [],
                    "coverage": {},
                    "unique_coverage": [],
                    "status": "emulation_unavailable",
                    "emulation_engine": "none",
                    "emulation_note": (
                        "Unicorn is not available; fuzzing was not run. "
                        "Install unicorn (see requirements.txt) for real in-process fuzzing."
                    ),
                    "emulation_degraded": True,
                    "iterations": 0,
                    "strategy": strategy,
                }
                if require_uc:
                    out["emulation_require_unicorn_failed"] = True
                return out

            # Read binary code section (limit to 64KB for emulation)
            with open(binary_path, "rb") as f:
                code_section = f.read(65536)

            # Configure mutation engine
            self.mutation_engine.strategy = strategy

            if progress_callback:
                await progress_callback(f"Fuzzing {max_iterations} iterations (strategy={strategy})...", 0.05)

            for i in range(max_iterations):
                progress = 0.05 + 0.9 * (i + 1) / max_iterations
                if progress_callback and (i % 50 == 0):
                    await progress_callback(
                        f"Iteration {i+1}/{max_iterations} — {len(results['crashes'])} crashes found",
                        progress
                    )

                try:
                    # Generate mutated code — once the seed corpus has entries,
                    # mutate from the seed that hit the rarest edges so far
                    # (coverage-guided scheduling) instead of always mutating
                    # the same static starting code section.
                    seed = self.mutation_engine.select_seed(fallback=code_section)
                    mutated_code = self.mutation_engine.mutate(seed)
                    input_hash = hashlib.sha256(mutated_code).hexdigest()[:16]

                    test_case: Dict[str, Any] = {
                        "iteration": i + 1,
                        "input_hash": input_hash,
                        "input_length": len(mutated_code),
                        "status": "pending",
                    }

                    # Run through Unicorn emulator for real crash detection.
                    # coverage_only installs a lightweight hit-address hook
                    # (needed to close the coverage-guided feedback loop)
                    # without paying for full per-instruction trace_enabled tracing.
                    emulation = self.cpu_emulator.emulate_code(
                        code=mutated_code,
                        start_addr=0x400000,
                        timeout_us=500_000,    # 0.5s per fuzz iteration
                        max_instructions=1000,
                        trace_enabled=False,
                        coverage_only=True,
                    )

                    # Track unique coverage
                    for addr in emulation.coverage:
                        results["unique_coverage"].add(addr)

                    # Feed this iteration's coverage back into the mutation
                    # engine's seed corpus so future iterations preferentially
                    # mutate from inputs that reached less-explored code.
                    self.mutation_engine.record_seed_coverage(mutated_code, emulation.coverage)

                    if emulation.crash:
                        ctyp = getattr(emulation.crash, "crash_type", None) or ""
                        if ctyp == "UNICORN_NOT_INSTALLED":
                            test_case["status"] = "emulation_unavailable"
                            results["test_cases"].append(test_case)
                            results["iterations"] = i + 1
                            results["emulation_engine"] = "none"
                            results["emulation_note"] = (
                                "Unicorn is not available; stopped fuzzing. "
                                "Install unicorn (see requirements.txt)."
                            )
                            results["emulation_degraded"] = True
                            results["status"] = "emulation_unavailable"
                            break
                        test_case["status"] = "crashed"
                        crash_record = {
                            "iteration": i + 1,
                            "input_hash": input_hash,
                            "type": emulation.crash.crash_type,
                            "address": emulation.crash.address,
                            "address_hex": hex(emulation.crash.address),
                            "registers": emulation.crash.registers,
                            "message": emulation.crash.exception_message,
                            "instructions_before_crash": emulation.instructions_executed,
                            "crash_class": emulation_crash_class(emulation.crash.crash_type),
                        }
                        if crash_record["crash_class"] == "emulated_target":
                            crash_record["exploitability"] = self.exploitability_scorer.score(
                                crash_record,
                                architecture=getattr(self.cpu_emulator, "architecture", "x64"),
                                code_load_addr=0x400000,
                                code_size=len(code_section),
                            )
                        results["crashes"].append(crash_record)
                        # Feed interesting input back to mutation engine
                        self.mutation_engine.add_interesting_input(mutated_code)
                        self.logger.info(
                            f"[CRASH] iter={i+1} type={emulation.crash.crash_type} "
                            f"addr={hex(emulation.crash.address)}"
                        )
                    else:
                        test_case["status"] = "executed"
                        test_case["instructions_executed"] = emulation.instructions_executed

                    results["test_cases"].append(test_case)
                    results["iterations"] = i + 1

                    # Stop after finding 25 unique crashes
                    if len(results["crashes"]) >= 25:
                        self.logger.info("Found 25 crashes — stopping fuzzing")
                        break

                except MemoryError:
                    raise
                except Exception as e:
                    self.logger.warning(f"Fuzzing iteration {i+1} error: {e}")
                    continue

            # Final coverage stats
            unique_addrs = sorted(results["unique_coverage"])
            _crashes = results["crashes"]
            _tgt = sum(
                1 for c in _crashes
                if isinstance(c, dict) and c.get("crash_class") == "emulated_target"
            )
            _eng = sum(
                1 for c in _crashes
                if isinstance(c, dict) and c.get("crash_class") == "emulator_failure"
            )
            results["crash_class_summary"] = {
                "emulated_target": _tgt,
                "emulator_failure": _eng,
            }
            results["exploitability_summary"] = self.exploitability_scorer.summarize([
                c["exploitability"] for c in _crashes
                if isinstance(c, dict) and isinstance(c.get("exploitability"), dict)
            ])
            results["coverage"] = {
                "unique_addresses_hit": len(unique_addrs),
                "address_list": [hex(a) for a in unique_addrs[:200]],
                "total_iterations": results["iterations"],
                "crash_count": len(_crashes),
                "crash_count_target": _tgt,
                "crash_count_emulator": _eng,
                "coverage_percentage": round(
                    min(100.0, len(unique_addrs) / max(1, results["iterations"]) * 100), 2
                ),
                # Coverage here is an emulation-trace approximation (Unicorn's
                # per-instruction hit-address log), not real compiler-instrumented
                # basic-block/edge coverage — scheduling built on it is
                # "emulation-trace-guided", not classic AFL edge-instrumented coverage.
                "coverage_method": "emulation_trace",
                "seed_corpus_size": self.mutation_engine.seed_corpus_size(),
            }
            results["unique_coverage"] = list(unique_addrs[:200])   # Convert set for JSON
            results["status"] = "completed"

            if progress_callback:
                await progress_callback(
                    f"Fuzzing complete — {results['iterations']} iterations, "
                    f"{len(results['crashes'])} crashes found",
                    1.0
                )

            return results

        except MemoryError:
            raise
        except Exception as e:
            self.logger.error(f"Error in fuzz_binary: {e}", exc_info=True)
            return {
                "test_cases": [],
                "crashes": [],
                "coverage": {},
                "unique_coverage": [],
                "status": "error",
                "error": str(e),
                "iterations": 0,
            }

    async def explore_symbolically(
        self,
        binary_path: str,
        target_address: int,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        original_filename: Optional[str] = None,
        max_paths: int = 32,
        timeout_seconds: float = 20.0,
    ) -> Dict[str, Any]:
        """``explore_symbolically_in_process`` in a separate process."""
        return await self._run_isolated(
            isolation_jobs.symbolic,
            binary_path,
            {"target_address": target_address, "original_filename": original_filename,
             "max_paths": max_paths, "timeout_seconds": timeout_seconds},
            progress_callback,
        )

    async def explore_symbolically_in_process(
        self,
        binary_path: str,
        target_address: int,
        progress_callback: Optional[Callable[[str, float], None]] = None,
        original_filename: Optional[str] = None,
        max_paths: int = 32,
        timeout_seconds: float = 20.0,
    ) -> Dict[str, Any]:
        """
        Symbolically explore the same 64KB code window fuzz_binary() reads
        (see the `code_section` slice below) to find a concrete input proven
        to reach `target_address` — typically a crash address surfaced by a
        prior fuzz_binary() run's crash records.

        Scope (v1): x86/x64 only (see SymbolicExecutionEngine/ConstraintBuilder
        docstrings for the exact modeled instruction subset); ARM binaries
        and unsupported instructions are reported via `status`/`unsupported_at`
        rather than silently producing an incomplete-but-confident result.
        """
        if progress_callback:
            await progress_callback("Initializing symbolic execution...", 0.0)

        if not self.symbolic_execution_engine.available:
            return {
                "status": "unavailable",
                "error": "z3-solver is not installed; pip install z3-solver (see requirements.txt).",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        if not self.x86_disassembler:
            format_type, _ = self.binary_detector.detect(binary_path, hint_name=original_filename)
            binary_meta = await self._parse_binary(binary_path, format_type)
            disasm = self._normalize_disassembly_cpu(binary_meta.get("architecture", "generic"))
            if not self._has_native_cpu_architecture(disasm):
                return {
                    "status": "error",
                    "error": (
                        f"Symbolic execution requires a supported target ISA (x86, x64, arm, arm64); "
                        f"declared architecture was {binary_meta.get('architecture', 'generic')!r}."
                    ),
                    "paths_explored": 0,
                    "satisfiable_paths": [],
                }
            self._initialize_architecture(disasm)

        if not self.x86_disassembler:
            return {
                "status": "error",
                "error": "Symbolic execution in v1 supports x86/x64 constraint translation only "
                         "(the detected architecture uses the ARM disassembler, which is not yet modeled).",
                "paths_explored": 0,
                "satisfiable_paths": [],
            }

        if progress_callback:
            await progress_callback(f"Exploring paths toward {hex(target_address)}...", 0.2)

        with open(binary_path, "rb") as f:
            code_section = f.read(65536)

        self.symbolic_execution_engine.max_paths = max_paths
        self.symbolic_execution_engine.timeout_seconds = timeout_seconds

        result = self.symbolic_execution_engine.explore(
            code_section=code_section,
            target_address=target_address,
            disassembler=self.x86_disassembler,
            base_address=0x400000,
        )

        if progress_callback:
            await progress_callback(
                f"Symbolic execution complete — {result.get('paths_explored', 0)} paths explored, "
                f"{len(result.get('satisfiable_paths', []))} reaching input(s) found",
                1.0,
            )

        return result

    def _build_mitigation_aware_rop_exploit(
        self,
        evidence: Dict[str, Any],
        mitigations_evidence: Dict[str, Any],
        architecture: str,
    ):
        """
        Build a ROP-based exploit that accounts for detected mitigations,
        via ROPChainBuilder.build_chain_full_with_mitigations. Requires
        evidence.rop_gadgets (a list of gadget dicts, e.g. from
        VulnerabilityScanner/ROPGadgetFinder's earlier static-analysis pass)
        rather than silently falling back to the non-mitigation-aware path,
        since a chain built without real gadgets would be misleading.
        """
        from .models import ROPGadget as ROPGadgetModel
        from .exploit.rop_chain_builder import MitigationContext

        raw_gadgets = evidence.get("rop_gadgets")
        if not isinstance(raw_gadgets, list) or not raw_gadgets:
            raise ValueError(
                "Mitigations were flagged (stack_canary/aslr/cfi) but evidence.rop_gadgets was not "
                "supplied; mitigation-aware exploit construction requires real discovered gadgets, "
                "not a guessed or empty gadget set."
            )
        gadgets = [
            ROPGadgetModel(
                address=int(g["address"]),
                instructions=[],
                type=str(g.get("type", "unknown")),
                quality_score=float(g.get("quality_score", 0.5)),
            )
            for g in raw_gadgets
            if isinstance(g, dict) and "address" in g
        ]
        if not gadgets:
            raise ValueError("evidence.rop_gadgets did not contain any entries with a valid 'address' field")

        mitigations = MitigationContext(
            stack_canary=bool(mitigations_evidence.get("stack_canary", False)),
            aslr=bool(mitigations_evidence.get("aslr", False)),
            nx=bool(mitigations_evidence.get("nx", False)),
            cfi=bool(mitigations_evidence.get("cfi", False)),
        )

        return self.rop_chain_builder.build_chain_full_with_mitigations(
            gadgets,
            mitigations,
            goal=str(evidence.get("rop_goal", "execve")),
            arch=architecture,
            libc_base=evidence.get("libc_base"),
            bin_sh_addr=evidence.get("bin_sh_addr"),
            info_leak_addr=evidence.get("info_leak_addr"),
            leaked_module_base=evidence.get("leaked_module_base"),
        )

    async def develop_exploit(self, vulnerability: Dict[str, Any],
                             progress_callback: Optional[Callable[[str, float], None]] = None) -> Dict[str, Any]:
        """Develop exploit for vulnerability. Returns success flag and error message on failure."""
        results: Dict[str, Any] = {
            "success": False,
            "error": None,
            "exploit": None,
            "poc": None,
        }

        try:
            vtype = vulnerability.get("type")
            if vtype is None or not str(vtype).strip():
                raise ValueError("vulnerability.type is required (e.g. buffer_overflow, format_string)")

            vuln_obj = Vulnerability(
                type=str(vtype).strip(),
                address=int(vulnerability.get("address", 0)),
                severity=str(vulnerability.get("severity", "high")),
                description=str(vulnerability.get("description", "")),
                evidence=vulnerability.get("evidence") if isinstance(vulnerability.get("evidence"), dict) else {},
            )

            evidence = vuln_obj.evidence or {}
            architecture = (evidence.get("architecture") or "").strip()
            if not architecture or not self._has_native_cpu_architecture(architecture):
                raise ValueError(
                    "exploit generation requires evidence.architecture to be one of: x86, x64, arm, arm64 "
                    f"(got {evidence.get('architecture')!r})"
                )
            platform = evidence.get("platform", "linux")
            shellcode_mode = evidence.get("shellcode_type", "execve")

            if shellcode_mode == "reverse_shell":
                host = evidence.get("host")
                port = int(evidence.get("port", 4444))
                if not host:
                    raise ValueError("reverse_shell exploit generation requires evidence.host")
                shellcode = self.shellcode_generator.generate_reverse_shell(
                    host, port, architecture=architecture, platform=platform
                )
            elif shellcode_mode == "bind_shell":
                shellcode = self.shellcode_generator.generate_bind_shell(
                    int(evidence.get("port", 4444)),
                    architecture=architecture,
                    platform=platform,
                )
            else:
                shellcode = self.shellcode_generator.generate_execve(
                    evidence.get("command", "/bin/sh"),
                    architecture=architecture,
                    platform=platform,
                )

            vuln_type = vuln_obj.type.lower()
            if vuln_type in {"buffer_overflow", "stack_overflow"}:
                mitigations_evidence = evidence.get("mitigations")
                if isinstance(mitigations_evidence, dict) and (
                    mitigations_evidence.get("stack_canary") or mitigations_evidence.get("aslr") or mitigations_evidence.get("cfi")
                ):
                    rop_result = self._build_mitigation_aware_rop_exploit(evidence, mitigations_evidence, architecture)
                    results["exploit"] = rop_result.__dict__
                    results["poc"] = self.poc_generator.generate_python(
                        Exploit(payload=rop_result.payload, description=rop_result.description,
                                requirements=rop_result.assumptions, poc_code="")
                    ).__dict__
                    results["success"] = True
                    return results
                exploit = self.exploit_builder.build_buffer_overflow(
                    vuln_obj,
                    shellcode,
                    offset=int(evidence.get("offset", 0)),
                    return_address=evidence.get("return_address"),
                    arch=architecture,
                )
            elif vuln_type == "format_string":
                if "target_address" not in evidence or "write_value" not in evidence:
                    raise ValueError("format_string exploit requires evidence.target_address and evidence.write_value")
                exploit = self.exploit_builder.build_format_string(
                    vuln_obj,
                    target_address=int(evidence["target_address"]),
                    write_value=int(evidence["write_value"]),
                    format_arg_offset=int(evidence.get("format_arg_offset", 6)),
                    arch=architecture,
                )
            elif vuln_type == "heap_overflow":
                exploit = self.exploit_builder.build_heap_overflow(
                    vuln_obj,
                    shellcode,
                    chunk_size=int(evidence.get("chunk_size", 128)),
                    next_chunk_offset=int(evidence.get("next_chunk_offset", 0)),
                )
            elif vuln_type in {"use_after_free", "uaf"}:
                exploit = self.exploit_builder.build_use_after_free(
                    vuln_obj,
                    shellcode,
                    object_size=int(evidence.get("object_size", 64)),
                    fake_vtable=evidence.get("fake_vtable"),
                )
            else:
                raise ValueError(f"Unsupported exploit type for real generation: {vuln_obj.type}")
            
            # Generate PoC
            poc = self.poc_generator.generate_python(exploit)

            results["exploit"] = exploit.__dict__
            results["poc"] = poc.__dict__
            results["success"] = True

        except Exception as e:
            self.logger.error(f"Error developing exploit: {e}", exc_info=True)
            results["error"] = str(e)

        return results
    
    async def cleanup(self) -> None:
        """Cleanup resources."""
        # Clear memory
        self.memory_manager = MemoryManager()
        self.execution_tracer.clear_trace()
        
        # Call parent cleanup
        await super().cleanup()
    
    async def _parse_binary(self, binary_path: str, format_type: BinaryFormat) -> Dict[str, Any]:
        """
        Parse binary based on detected format.

        This is now a proper async method — fixes the previous bug where it
        used loop.run_until_complete() inside an already-running event loop,
        causing RuntimeError: "This event loop is already running".
        """
        if format_type == BinaryFormat.PE:
            parser = self.pe_parser
        elif format_type == BinaryFormat.ELF:
            parser = self.elf_parser
        elif format_type == BinaryFormat.APK:
            parser = self.apk_parser
        elif format_type == BinaryFormat.PKG:
            parser = self.pkg_parser
        elif format_type in {
            BinaryFormat.MACHO,
            BinaryFormat.IPA,
            BinaryFormat.JAR,
            BinaryFormat.OFFICE,
            BinaryFormat.PDF,
            BinaryFormat.SCRIPT,
            BinaryFormat.ARCHIVE,
            BinaryFormat.WASM,
            BinaryFormat.MSI,
            BinaryFormat.ISO,
            BinaryFormat.FIRMWARE,
            BinaryFormat.DEX,
            BinaryFormat.OAT,
            BinaryFormat.VDEX,
        }:
            parser = self.universal_parser
        else:
            raise ValueError(f"Unsupported binary format: {format_type}")

        # Properly await the async parser
        if parser is self.universal_parser:
            parsed_data = await parser.parse(binary_path, artifact_type=format_type.value)
        else:
            parsed_data = await parser.parse(binary_path)
        return parsed_data.__dict__
    
    def _initialize_architecture(self, architecture: str) -> None:
        """Initialize architecture-specific components."""
        if architecture in ["x86", "x64"]:
            self.x86_disassembler = X86Disassembler(is_64bit=(architecture == "x64"))
            self.function_analyzer = FunctionAnalyzer(architecture=architecture)
            self.cpu_emulator = CPUEmulator(architecture=architecture)
            self.syscall_handler = SyscallHandler(platform="linux")
        elif architecture in ["arm", "arm64"]:
            self.arm_disassembler = ARMDisassembler(is_arm64=(architecture == "arm64"))
            self.function_analyzer = FunctionAnalyzer(architecture=architecture)
            self.cpu_emulator = CPUEmulator(architecture=architecture)
            self.syscall_handler = SyscallHandler(platform="linux")
            self.x86_disassembler = None
        else:
            self.x86_disassembler = None
            self.arm_disassembler = None
            self.function_analyzer = None
            self.cpu_emulator = None
            self.syscall_handler = None

    def _merge_vulnerabilities(
        self,
        primary: List[Dict[str, Any]],
        additional: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Merge vulnerability dicts without emitting duplicates."""
        merged: List[Dict[str, Any]] = []
        seen = set()
        for vuln in [*(primary or []), *(additional or [])]:
            if not isinstance(vuln, dict):
                continue
            key = (
                vuln.get("type"),
                vuln.get("address", 0),
                vuln.get("severity"),
                vuln.get("description"),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(vuln)
        return merged

