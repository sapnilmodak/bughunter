"""
Binary Analysis API Router

FastAPI endpoints for binary analysis functionality.
Complete production-ready implementation with all endpoints.
"""

from typing import Optional, Dict, Any, List, Union, Tuple
from fastapi import APIRouter, HTTPException, UploadFile, File, Query, Depends, Body
from pydantic import BaseModel, Field
from fastapi.responses import StreamingResponse, JSONResponse, Response
from pathlib import Path
import uuid
import tempfile
import os
import re
import io
import zipfile
import hashlib
import time
import json
import asyncio
import base64
from collections import Counter
from datetime import datetime

from siorf.utils.logger import Logger
from siorf.android_intel.safezip import MAX_ENTRY_SIZE, ArchiveError, read_bounded
from siorf.binary_analysis import BinaryAnalysisEngine, isolation, isolation_jobs
from siorf.binary_analysis.engine import _section_file_span, _section_is_executable
from siorf.binary_analysis.models import Instruction
from siorf.binary_analysis.exploit_formatting import (
    normalize_client_vulnerability,
    build_storage_blob,
    flatten_exploit_row,
    format_exploit_detail,
)
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner
from siorf.binary_analysis.finding_labels import infer_vulnerability_verification
from siorf.binary_analysis.findings import recover_vulnerabilities as recover_binary_findings, visible as visible_findings
from siorf.binary_analysis.sandbox import SandboxFuzzSession, elf_support, sandbox_status
from siorf.binary_analysis.shellcode.shellcode_errors import ShellcodeCapabilityUnavailable
from siorf.binary_analysis.internal_re import (
    apply_patches,
    debugger_plan,
    fuzz_strategy_plan,
    infer_types,
    instrumentation_plan,
    patch_preview,
    pseudo_decompile,
    recover_symbols,
    scan_rules,
)
from siorf.binary_analysis.adapters.external_tools import AdapterOptionError, adapter_status, run_adapter
from siorf.binary_analysis.debug.gdb_bridge import bridge_status as debugger_bridge_status
from siorf.binary_analysis.debug.gdb_bridge import DebuggerCommandError
from siorf.binary_analysis.debug.gdb_bridge import inspect_binary as debugger_inspect_binary
from siorf.binary_analysis.debug.gdb_bridge import probe_debugger
from siorf.config import Config
from siorf.api.services.file_service import FileService, get_file_service
from siorf.api.services.binary_analysis_service import BinaryAnalysisService, get_binary_analysis_service
from siorf.api.auth.dependencies import require_permission, require_admin_or_ciso
from siorf.binary_analysis.exploit.auth_gate_patch import (
    build_confirmation_brief,
    is_auth_gate_finding,
    propose_auth_bypass,
)
from siorf.api.dependencies import get_database
from siorf.api.auth.rbac import Permission, Role
from siorf.api.routers.campaigns import A, Corr, DB, Svc, W_EV, WS, _guard, _scope, rate_gate
from siorf.campaigns.service import CampaignService
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1/binary-analysis", tags=["binary-analysis"])
logger = Logger.get_logger(__name__)


class ExploitGenerationRequest(BaseModel):
    """Payload to generate an exploit from a concrete vulnerability description."""

    type: Optional[str] = Field(
        default=None,
        description="Vulnerability class (e.g. buffer_overflow, format_string, heap_overflow)",
    )
    exploit_type: Optional[str] = Field(
        default=None,
        description="Deprecated alias for type; ignored if type is set",
    )
    address: Union[int, str] = Field(default=0, description="Vulnerable site address (decimal or 0x hex string)")
    severity: str = Field(default="medium", description="low | medium | high | critical")
    description: str = Field(default="", description="Human-readable finding description")
    evidence: Optional[Any] = Field(
        default=None,
        description="Structured evidence dict, or JSON string (as from GET /vulnerabilities)",
    )

    model_config = {"extra": "forbid"}


class InternalRuleRequest(BaseModel):
    """Dependency-free YARA-like rule scan request."""

    rules: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Rules: {name, strings: ['ascii' or '{ hex }'], condition: any|all}",
    )


class PatchPreviewRequest(BaseModel):
    """Byte patch preview request; does not modify the stored file."""

    patches: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Patch hunks: {offset: 123 or '0x7b', hex: '9090'}",
    )


class InstrumentationPlanRequest(BaseModel):
    """Runtime instrumentation plan request; generation is dependency-free."""

    package_name: Optional[str] = Field(default=None, description="Android package/process name")
    hooks: List[Dict[str, Any]] = Field(default_factory=list, description="Hook specs for Java/native targets")


class AnalysisAdapterRunRequest(BaseModel):
    """Run an optional external binary tool adapter against an already-uploaded analysis.

    No binary_path field by design: the server resolves the stored artifact's
    own path from the analysis row (after the usual ownership check) so the
    UI never has to know, or supply, a server-local filesystem path.
    """

    tool: str = Field(..., description="Adapter tool: ghidra | rizin | radare2 | objdump | yara | jadx | angr")
    options: Dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "forbid"}


class AnalysisDebuggerInspectRequest(BaseModel):
    """Safe gdb/lldb batch inspect of an already-uploaded analysis's own artifact."""

    commands: Optional[List[str]] = None

    model_config = {"extra": "forbid"}


_EXPLOIT_SUPPORTED_TYPES = {"buffer_overflow", "stack_overflow", "format_string", "heap_overflow", "use_after_free", "uaf"}
_EXPLOIT_TYPE_ALIASES = {
    "stack_overflow": "buffer_overflow",
    "uaf": "use_after_free",
}

# Direct-disassembly endpoints run pure-Python, unbounded-work-shaped decoding
# synchronously in the request path (no asyncio.create_task job queue like
# /analyze has), so they need their own hard ceilings independent of caller input.
MAX_DIRECT_DISASSEMBLY_INSTRUCTIONS = 50_000
MAX_DIRECT_DISASSEMBLY_RANGE_BYTES = 4 * 1024 * 1024  # 4MB
DIRECT_DISASSEMBLY_TIMEOUT_SECONDS = 60.0
ANALYSIS_TIMEOUT_SECONDS = 1800.0  # active (un-paused) time
PAUSE_POLL_SECONDS = 1.0
MAX_FUZZ_ITERATIONS = 10_000  # /fuzz runs inside the request


def _is_admin(current_user: Dict[str, Any]) -> bool:
    if current_user.get("role") == Role.ADMIN.value:
        return True
    return any(p == "admin" for p in current_user.get("permissions", []) or [])


def _authorize_analysis_owner(analysis: Dict[str, Any], current_user: Dict[str, Any]) -> None:
    """Enforce per-user ownership on a binary_analyses row.

    binary_analyses has no owner column historically, so every by-ID endpoint
    only gated access via a role-level permission (SCANS_READ/CREATE/DELETE),
    letting any operator read/download/delete any other user's uploaded
    binary. Rows saved before the uploaded_by column existed have it as NULL;
    those are left accessible (can't retroactively attribute ownership) but
    every newly-created analysis is scoped to its uploader.
    """
    owner = analysis.get("uploaded_by")
    if not owner:
        return
    if _is_admin(current_user):
        return
    if owner != current_user.get("user_id"):
        raise HTTPException(status_code=403, detail="You do not have access to this analysis")


async def _require_owned_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService,
    current_user: Dict[str, Any],
) -> None:
    """404/403 unless the caller may access this analysis (does not load results JSON)."""
    analysis = await analysis_service.get_analysis_progress_only(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    _authorize_analysis_owner(analysis, current_user)


_HEX_OR_DEC = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")


def _parse_number(text: str) -> Optional[int]:
    return int(text, 0 if "x" in text else 10) if _HEX_OR_DEC.fullmatch(text) else None


def _operand_references(operand: Any, instruction: Dict[str, Any], address: int) -> bool:
    """True when a stored operand (disassemblers store text) points at ``address``.

    Memory operands count only when the target is static: ``[0x601000]`` or
    RIP-relative. Register-based ones such as ``[rbp+0x8]`` are not references.
    """
    if isinstance(operand, dict):
        return operand.get("value") == address
    text = str(operand).strip().lower()
    bracket = re.search(r"\[([^\]]*)\]", text)
    if not bracket:
        return _parse_number(text.lstrip("#")) == address
    inner = bracket.group(1).replace(" ", "")
    rip = re.fullmatch(r"rip(?:\++(-?(?:0x[0-9a-f]+|\d+)))?", inner)
    if rip:
        try:
            following = int(instruction.get("address")) + int(instruction.get("length"))
        except (TypeError, ValueError):
            return False
        return following + (_parse_number(rip.group(1) or "0") or 0) == address
    return _parse_number(inner.lstrip("+")) == address


async def _wait_while_paused(analysis_id: str, analysis_service: BinaryAnalysisService) -> None:
    """Hold the background analysis at its current checkpoint while the row says paused."""
    while await analysis_service.get_status(analysis_id) == "paused":
        await asyncio.sleep(PAUSE_POLL_SECONDS)


async def _run_with_active_timeout(
    coroutine: Any,
    analysis_id: str,
    analysis_service: BinaryAnalysisService,
    budget_seconds: float,
) -> Any:
    """``asyncio.wait_for`` whose budget is not consumed while the analysis is paused."""
    task = asyncio.ensure_future(coroutine)
    remaining = budget_seconds
    try:
        while True:
            started = time.monotonic()
            done, _ = await asyncio.wait({task}, timeout=min(PAUSE_POLL_SECONDS, max(remaining, 0)))
            if done:
                return task.result()
            if await analysis_service.get_status(analysis_id) != "paused":
                remaining -= time.monotonic() - started
                if remaining <= 0:
                    raise asyncio.TimeoutError()
    finally:
        if not task.done():
            task.cancel()
            # Let the cancellation finish: it is what kills the analysis process.
            await asyncio.wait({task})


def _build_binary_toolkit_manifest() -> Dict[str, Any]:
    """Static manifest describing bundled and optional binary-analysis coverage."""
    return {
        "version": "2026.04",
        "profiles": ["quick", "deep", "malware", "mobile", "firmware", "exploitability"],
        "artifact_support": {
            "native": ["pe", "elf", "macho", "wasm", "dll", "so", "dylib"],
            "mobile": ["apk", "ipa", "jar", "dex", "oat", "vdex"],
            "documents_and_archives": ["pdf", "office", "zip", "rar", "7z", "tar", "gz", "xz", "msi", "iso"],
            "firmware_and_images": [
                "raw .bin images",
                "bootloader-style blobs",
                "partition tables",
                "squashfs",
                "ubifs",
                "ubi",
                "cramfs",
                "filesystem containers",
            ],
        },
        "analysis_surfaces": [
            "recursive unpacking for nested bundles and embedded artifacts",
            "hex dump and hex viewer endpoints for raw byte inspection",
            "source and script triage for python, shell, go, c, c++, java, kotlin, rust, csharp, and typescript-style inputs",
            "native disassembly, function recovery, and CFG for supported executable ISAs",
            "dynamic memory-map and trace views when emulation is applicable",
            "imports, exports, strings, indicators, posture, and taint-flow summaries",
            "exploit scaffolding for selected memory-corruption classes",
            "dependency-free CFG/type-aware pseudo-decompilation, DEX/APK resource summaries, rich rule scans, symbol/type hints, patch export, debug plans, instrumentation plans, and fuzz plans",
        ],
        "tooling": {
            "built_in": [
                "static analyzer",
                "recursive artifact parser",
                "hex-view API",
                "AFL-style mutation engine",
                "register and function breakers",
                "direct disassembly endpoints",
                "internal pseudo-C decompiler",
                "internal DEX string/class parser",
                "internal APK resource/native-library inventory",
                "internal YARA-like string/hex/regex rule scanner",
                "internal symbol/type hint recovery",
                "internal byte patch preview/export",
                "internal runtime instrumentation script planner",
                "internal fuzz strategy planner",
            ],
            "optional_remote_packages": [
                "afl++",
                "binutils/readelf/objdump/strings",
                "patchelf",
                "binwalk",
                "sleuthkit",
                "mtd-utils",
                "squashfs-tools",
                "kpartx/fdisk/util-linux",
                "7z/tar/gzip/xz helpers",
                "hexedit/xxd/hexdump",
                "qemu-user-static",
            ],
            "manual_desktop_extras": [
                "Ghidra",
                "Cutter or Rizin",
                "IDA Free",
                "Binary Ninja",
            ],
        },
        "fuzzing": {
            "strategies": ["random", "guided", "coverage", "havoc"],
            "focus": [
                "interesting integer boundaries",
                "block duplication and deletion",
                "splicing and corpus-style mutation",
                "coverage-oriented havoc exploration",
            ],
            "note": "The platform includes AFL-style mutations in-app and can be paired with the optional host AFL++ toolkit for heavier external fuzzing workflows.",
        },
        "linker_and_interpreter_visibility": [
            "ELF interpreter and loader metadata via readelf and elfutils",
            "RPATH/RUNPATH patching via patchelf",
            "import and export inspection through parsed binary metadata",
        ],
    }


def _calculate_file_hash(content: bytes) -> str:
    """Calculate SHA256 hash of file content."""
    return hashlib.sha256(content).hexdigest()


def _normalize_exploit_architecture(raw_architecture: Any) -> Optional[str]:
    if raw_architecture is None:
        return None
    arch = str(raw_architecture).strip().lower()
    aliases = {
        "x86_64": "x64",
        "amd64": "x64",
        "i386": "x86",
        "i686": "x86",
        "aarch64": "arm64",
    }
    arch = aliases.get(arch, arch)
    return arch if arch in {"x86", "x64", "arm", "arm64"} else None


def _infer_exploit_platform(results: Dict[str, Any]) -> str:
    binary_info = _normalized_binary_info(results)
    fmt = str(
        binary_info.get("format")
        or results.get("format")
        or (results.get("analysis_flow") or {}).get("format")
        or ""
    ).strip().lower()
    if fmt == "pe":
        return "windows"
    return "linux"


def _derive_default_exploit_evidence(results: Dict[str, Any], vulnerability: Dict[str, Any]) -> Dict[str, Any]:
    binary_info = _normalized_binary_info(results)
    defaults: Dict[str, Any] = {
        "platform": _infer_exploit_platform(results),
        "shellcode_type": "execve",
    }

    architecture = _normalize_exploit_architecture(binary_info.get("architecture"))
    if architecture:
        defaults["architecture"] = architecture

    vuln_type = str(vulnerability.get("type", "") or "").strip().lower()
    if vuln_type in {"buffer_overflow", "stack_overflow"}:
        defaults.setdefault("offset", 0)
        defaults.setdefault("return_address", None)
    elif vuln_type == "format_string":
        defaults.setdefault("target_address", vulnerability.get("address", 0))
        defaults.setdefault("write_value", 0)
        defaults.setdefault("format_arg_offset", 6)
    elif vuln_type == "heap_overflow":
        defaults.setdefault("chunk_size", 128)
        defaults.setdefault("next_chunk_offset", 0)
        defaults.setdefault("fd_address", None)
        defaults.setdefault("bk_address", None)
    elif vuln_type in {"use_after_free", "uaf"}:
        defaults.setdefault("object_size", 64)
        defaults.setdefault("fake_vtable", None)
        defaults.setdefault("function_pointer", None)

    return defaults


def _canonicalize_vulnerability_for_exploit(vulnerability: Dict[str, Any], results: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(vulnerability, dict):
        raise ValueError("Exploit generation requires a vulnerability object")

    canonical = dict(vulnerability)
    vuln_type = str(canonical.get("type", "") or "").strip().lower()
    evidence = canonical.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}

    if vuln_type not in _EXPLOIT_SUPPORTED_TYPES:
        func_name = str(evidence.get("function") or "").strip().lower()
        if not func_name:
            func_name = str(canonical.get("description", "") or "").strip().lower()

        if vuln_type == "dangerous_function_call":
            if any(name in func_name for name in ("printf", "fprintf", "snprintf", "vsprintf")):
                vuln_type = "format_string"
            elif any(name in func_name for name in ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "memmove")):
                vuln_type = "buffer_overflow"

    vuln_type = _EXPLOIT_TYPE_ALIASES.get(vuln_type, vuln_type)
    if vuln_type not in _EXPLOIT_SUPPORTED_TYPES:
        supported = ", ".join(sorted(_EXPLOIT_SUPPORTED_TYPES))
        raise ValueError(
            f"Exploit generation is currently supported for: {supported}. "
            f"Received vulnerability type: {canonical.get('type')!r}"
        )

    merged_evidence = {
        **_derive_default_exploit_evidence(results, {**canonical, "type": vuln_type}),
        **evidence,
    }
    merged_evidence["platform"] = str(merged_evidence.get("platform", "linux")).strip().lower() or "linux"
    if _normalize_exploit_architecture(merged_evidence.get("architecture")):
        merged_evidence["architecture"] = _normalize_exploit_architecture(merged_evidence.get("architecture"))

    canonical["type"] = vuln_type
    canonical["evidence"] = merged_evidence
    return canonical


def _match_stored_finding_tier(
    vulnerability: Dict[str, Any], stored_findings: List[Dict[str, Any]]
) -> Optional[str]:
    """Find the stored finding this exploit request claims to target and
    return its real confidence_tier, or None if no stored finding matches.

    Matches on (normalized type, address) first, then prefers an exact
    description match among same-type/address candidates - the request body
    is client-supplied, so this never trusts a tier/confidence value carried
    in the request itself (ExploitGenerationRequest has no such field, and
    `evidence` is opaque free-form input).
    """
    claimed_type = _EXPLOIT_TYPE_ALIASES.get(
        str(vulnerability.get("type", "") or "").strip().lower(),
        str(vulnerability.get("type", "") or "").strip().lower(),
    )
    try:
        claimed_address = int(vulnerability.get("address", 0) or 0)
    except (TypeError, ValueError):
        claimed_address = 0
    claimed_description = str(vulnerability.get("description", "") or "").strip()

    candidates = []
    for finding in stored_findings:
        if not isinstance(finding, dict):
            continue
        finding_type = _EXPLOIT_TYPE_ALIASES.get(
            str(finding.get("type", "") or "").strip().lower(),
            str(finding.get("type", "") or "").strip().lower(),
        )
        if finding_type != claimed_type:
            continue
        try:
            finding_address = int(finding.get("address", 0) or 0)
        except (TypeError, ValueError):
            finding_address = 0
        if finding_address != claimed_address:
            continue
        candidates.append(finding)

    if not candidates:
        return None

    for finding in candidates:
        if str(finding.get("description", "") or "").strip() == claimed_description:
            return str(finding.get("confidence_tier") or "needs_review")

    # Same type+address but no exact description match: still a real stored
    # finding, so report its tier rather than treating it as unmatched.
    return str(candidates[0].get("confidence_tier") or "needs_review")


def _coalesce_artifact_file_size_from_disk(results: Dict[str, Any], tmp_path: Optional[str]) -> None:
    """Delegate to service (shared with orchestrator and tests)."""
    BinaryAnalysisService.coalesce_file_size_from_disk(results, tmp_path)


def _normalize_memory_region(region: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Normalize memory region data for frontend consumers."""
    if not isinstance(region, dict):
        return None

    try:
        address = region.get("address", region.get("start", 0))
        size = region.get("size")
        if size is None and region.get("start") is not None and region.get("end") is not None:
            size = int(region.get("end")) - int(region.get("start"))

        normalized = {
            "address": int(address or 0),
            "size": int(size or 0),
            "permissions": str(region.get("permissions", "rw-")),
            "type": str(region.get("type", "mapped")),
        }
        if normalized["size"] <= 0:
            return None

        file_offset = region.get("file_offset")
        if file_offset is not None:
            normalized["file_offset"] = int(file_offset)

        virtual_address = region.get("virtual_address")
        if virtual_address is not None:
            normalized["virtual_address"] = int(virtual_address)

        name = region.get("name")
        if name:
            normalized["name"] = str(name)

        return normalized
    except (TypeError, ValueError):
        return None


def _dynamic_output_present(dynamic_results: Dict[str, Any]) -> bool:
    """True when dynamic analysis produced runtime artifacts worth visualizing."""
    if not isinstance(dynamic_results, dict):
        return False
    for key in ("memory_map", "trace", "execution_trace", "crashes", "syscalls", "loops_detected", "suspicious_activity"):
        value = dynamic_results.get(key)
        if isinstance(value, list) and value:
            return True
    coverage = dynamic_results.get("coverage")
    if isinstance(coverage, dict) and coverage:
        return True
    memory = dynamic_results.get("memory")
    if isinstance(memory, dict) and any(memory.get(key) for key in ("regions", "mapped_regions", "heap", "stack")):
        return True
    return False


def _build_fallback_memory_map(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Synthesize a stable memory map from dynamic output and binary metadata."""
    binary_info = results.get("binary_info", {}) if isinstance(results.get("binary_info"), dict) else {}
    dynamic_results = results.get("dynamic_analysis", {}) if isinstance(results.get("dynamic_analysis"), dict) else {}
    regions: List[Dict[str, Any]] = []
    seen = set()
    runtime_regions_allowed = _dynamic_output_present(dynamic_results)

    def add_region(region: Dict[str, Any]) -> None:
        normalized = _normalize_memory_region(region)
        if not normalized:
            return
        key = (
            normalized["address"],
            normalized["size"],
            normalized["permissions"],
            normalized["type"],
        )
        if key in seen:
            return
        seen.add(key)
        regions.append(normalized)

    for region in dynamic_results.get("memory_map", []) or []:
        if isinstance(region, dict):
            add_region(region)

    memory_details = dynamic_results.get("memory", {})
    if isinstance(memory_details, dict):
        for region in memory_details.get("regions", []) or []:
            if isinstance(region, dict):
                add_region(region)

    try:
        base_address = int(binary_info.get("base_address", 0) or 0)
    except (TypeError, ValueError):
        base_address = 0

    for section in binary_info.get("sections", []) or []:
        if not isinstance(section, dict):
            continue
        permissions = {str(token).upper() for token in (section.get("Permissions", []) or [])}
        add_region({
            "address": base_address + int(section.get("VirtualAddress", 0) or 0),
            "size": int((section.get("SizeOfRawData") or section.get("VirtualSize") or 0) or 0),
            "permissions": "".join([
                "r" if "READ" in permissions else "-",
                "w" if "WRITE" in permissions else "-",
                "x" if "EXECUTE" in permissions else "-",
            ]),
            "type": "section",
            "file_offset": section.get("PointerToRawData"),
            "virtual_address": base_address + int(section.get("VirtualAddress", 0) or 0),
            "name": section.get("Name"),
        })

    if runtime_regions_allowed:
        add_region({
            "address": 0x400000,
            "size": 0x10000,
            "permissions": "r-x",
            "type": "emulated_code",
            "virtual_address": 0x400000,
        })
        add_region({
            "address": 0x7fff0000,
            "size": 0x10000,
            "permissions": "rw-",
            "type": "stack",
            "virtual_address": 0x7fff0000,
        })

    for crash in dynamic_results.get("crashes", []) or []:
        if not isinstance(crash, dict):
            continue
        if str(crash.get("crash_class", "") or "") == "emulator_failure":
            continue
        if str(crash.get("type", "") or "") in {"UNICORN_NOT_INSTALLED", "INTERNAL_ERROR"}:
            continue
        try:
            crash_address = int(crash.get("address", 0) or 0)
        except (TypeError, ValueError):
            continue
        if crash_address:
            crash_page = crash_address & ~(0x1000 - 1)
            add_region({
                "address": crash_page,
                "size": 0x1000,
                "permissions": "---",
                "type": "fault_region",
                "virtual_address": crash_page,
            })

    regions.sort(key=lambda item: (item.get("address", 0), item.get("type", "")))
    return regions


def _binary_info_has_executable_section(binary_info: Dict[str, Any]) -> bool:
    """True when parsed section metadata includes an executable segment."""
    for section in binary_info.get("sections") or []:
        if isinstance(section, dict) and _section_is_executable(section):
            return True
    meta = binary_info.get("metadata")
    if isinstance(meta, dict):
        for section in meta.get("sections") or []:
            if isinstance(section, dict) and _section_is_executable(section):
                return True
    return False


def _instruction_heuristics_trusted_for_recovery(
    static_results: Dict[str, Any],
    binary_info: Dict[str, Any],
) -> bool:
    """
    Whether instruction-pattern vulnerability heuristics should run on stored disassembly.
    Prefer the flag saved by the engine; fall back to section metadata and analysis_mode.
    """
    explicit = static_results.get("instruction_heuristics_trusted")
    if explicit is not None:
        return bool(explicit)
    if static_results.get("analysis_mode") == "metadata_only":
        return False
    return _binary_info_has_executable_section(binary_info)


def _normalized_static_results(results: Dict[str, Any]) -> Dict[str, Any]:
    """
    Read static-analysis payloads from both the current storage shape and older
    compatibility layouts that may have written instructions/functions elsewhere.
    """
    if not isinstance(results, dict):
        return {}

    static_results = results.get("static_analysis")
    normalized: Dict[str, Any] = dict(static_results) if isinstance(static_results, dict) else {}

    candidate_containers: List[Dict[str, Any]] = [results]
    for key in ("static_results", "static", "analysis_results"):
        candidate = results.get(key)
        if isinstance(candidate, dict):
            candidate_containers.append(candidate)
    disassembly = results.get("disassembly")
    if isinstance(disassembly, dict):
        candidate_containers.append(disassembly)

    for key in (
        "instructions",
        "functions",
        "cfg",
        "vulnerabilities",
        "rop_gadgets",
        "strings",
        "imports",
        "exports",
        "sections",
        "analysis_mode",
        "instruction_heuristics_trusted",
        "static_analysis_note",
        "cfg_note",
        "posture",
        "taint_flows",
    ):
        current = normalized.get(key)
        has_current = (
            isinstance(current, list)
            or isinstance(current, dict)
            or current not in (None, "")
        )
        if has_current:
            continue

        for container in candidate_containers:
            if key in container:
                value = container.get(key)
                if isinstance(value, (list, dict)) or value not in (None, ""):
                    normalized[key] = value
                    break

    disassembly_payload = results.get("disassembly")
    if not isinstance(normalized.get("instructions"), list) and isinstance(disassembly_payload, list):
        normalized["instructions"] = disassembly_payload

    return normalized


def _normalized_binary_info(results: Dict[str, Any]) -> Dict[str, Any]:
    """Return the canonical parsed binary metadata bucket."""
    if not isinstance(results, dict):
        return {}
    binary_info = results.get("binary_info")
    return dict(binary_info) if isinstance(binary_info, dict) else {}


def _canonical_sections(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Sections should come from parsed binary metadata first, then legacy static buckets."""
    def _normalize_section(section: Dict[str, Any]) -> Dict[str, Any]:
        normalized = dict(section)

        name = (
            normalized.get("name")
            or normalized.get("Name")
            or normalized.get("section_name")
            or normalized.get("segment_name")
            or normalized.get("segment")
        )
        if isinstance(name, str) and name.strip():
            normalized["name"] = name.strip()

        size_candidates: List[int] = []
        for key in (
            "size",
            "Size",
            "VirtualSize",
            "Misc_VirtualSize",
            "SizeOfRawData",
            "RawSize",
            "vmsize",
            "filesize",
        ):
            try:
                value = int(normalized.get(key) or 0)
            except (TypeError, ValueError):
                value = 0
            if value > 0:
                size_candidates.append(value)

        normalized["size"] = max(size_candidates) if size_candidates else 0
        return normalized

    binary_info = _normalized_binary_info(results)
    sections = binary_info.get("sections")
    if isinstance(sections, dict):
        sections = list(sections.values())
    if isinstance(sections, list) and sections:
        return [_normalize_section(section) for section in sections if isinstance(section, dict)]

    static_results = _normalized_static_results(results)
    fallback = static_results.get("sections")
    if isinstance(fallback, list):
        return [_normalize_section(section) for section in fallback if isinstance(section, dict)]
    return []


def _canonical_exports(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Exports should prefer parsed metadata, with static-analysis fallback for older rows."""
    binary_info = _normalized_binary_info(results)
    exports = binary_info.get("exports")
    if isinstance(exports, list) and exports:
        return [item for item in exports if isinstance(item, dict)]

    meta = binary_info.get("metadata")
    if isinstance(meta, dict):
        nested = meta.get("exports")
        if isinstance(nested, list) and nested:
            return [item for item in nested if isinstance(item, dict)]

    static_results = _normalized_static_results(results)
    fallback = static_results.get("exports")
    if isinstance(fallback, list):
        return [item for item in fallback if isinstance(item, dict)]
    return []


def _canonical_strings(results: Dict[str, Any]) -> List[Any]:
    """Merge recovered/static strings with parser-extracted string samples."""
    static_results = _normalized_static_results(results)
    merged: List[Any] = []

    def _extend(items: Any) -> None:
        if isinstance(items, list):
            merged.extend(items)

    _extend(static_results.get("strings"))

    binary_info = _normalized_binary_info(results)
    _extend(binary_info.get("extracted_strings"))

    meta = binary_info.get("metadata")
    if isinstance(meta, dict):
        _extend(meta.get("string_samples"))
        _extend(meta.get("strings"))

    return merged


def _canonical_rop_gadgets(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """ROP gadgets currently live in static analysis, but normalize legacy shapes consistently."""
    static_results = _normalized_static_results(results)
    rop_gadgets = static_results.get("rop_gadgets")
    if isinstance(rop_gadgets, list):
        return [item for item in rop_gadgets if isinstance(item, dict)]
    return []


def _canonical_functions(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Read normalized static functions without endpoint-only formatting."""
    static_results = _normalized_static_results(results)
    functions = static_results.get("functions")
    if isinstance(functions, list):
        return [item for item in functions if isinstance(item, dict)]
    return []


def _analysis_statistics_payload(results: Dict[str, Any]) -> Dict[str, Any]:
    """Compute statistics using normalized/canonical sources to avoid zero-count drift."""
    if not isinstance(results, dict):
        results = {}

    static_results = _normalized_static_results(results)
    dynamic_results = results.get("dynamic_analysis") or {}
    if not isinstance(dynamic_results, dict):
        dynamic_results = {}

    functions = _canonical_functions(results)
    instructions = static_results.get("instructions", []) if isinstance(static_results.get("instructions"), list) else []
    all_vulnerabilities = _recover_vulnerabilities(results)
    vulnerabilities = [v for v in all_vulnerabilities if v.get("confidence_tier") != "suppressed"]
    rop_gadgets = _canonical_rop_gadgets(results)
    strings = _canonical_strings(results)

    memory = dynamic_results.get("memory", {}) if isinstance(dynamic_results.get("memory"), dict) else {}
    memory_regions = memory.get("regions", []) if isinstance(memory.get("regions"), list) else []
    trace = dynamic_results.get("trace", []) if isinstance(dynamic_results.get("trace"), list) else []

    return {
        "static_analysis": {
            "functions_count": len(functions),
            "instructions_count": len(instructions),
            "vulnerabilities_count": len(vulnerabilities),
            "confirmed_count": sum(1 for v in vulnerabilities if v.get("confidence_tier") == "confirmed"),
            "needs_review_count": sum(1 for v in vulnerabilities if v.get("confidence_tier") == "needs_review"),
            "suppressed_count": len(all_vulnerabilities) - len(vulnerabilities),
            "rop_gadgets_count": len(rop_gadgets),
            "strings_count": len(strings),
        },
        "dynamic_analysis": {
            "trace_length": len(trace),
            "memory_regions": len(memory_regions),
        },
    }


def _safe_json_preview(value: Any, limit: int = 1800) -> str:
    """Compact structured binary evidence for report display."""
    if value is None:
        return ""
    try:
        text = json.dumps(value, indent=2, default=str) if isinstance(value, (dict, list)) else str(value)
    except (TypeError, ValueError):
        text = str(value)
    if len(text) > limit:
        return text[:limit] + "..."
    return text


def _hex_address(value: Any) -> str:
    try:
        if isinstance(value, str):
            number = int(value, 16) if value.lower().startswith("0x") else int(value)
        else:
            number = int(value or 0)
        return hex(number) if number else "N/A"
    except (TypeError, ValueError):
        return str(value or "N/A")


def _binary_payload_evidence(vuln: Dict[str, Any], results: Optional[Dict[str, Any]] = None) -> str:
    """Build a report-ready payload/evidence block for binary findings."""
    results = results or {}
    evidence = vuln.get("evidence", {})
    if not isinstance(evidence, dict):
        evidence = {"detail": evidence} if evidence else {}

    lines: List[str] = []
    address = vuln.get("address")
    if address not in (None, "", 0):
        lines.append(f"Address: {_hex_address(address)}")

    for key in ("function", "symbol", "instruction", "mnemonic", "operands", "api", "import", "offset", "register", "section"):
        value = evidence.get(key) or vuln.get(key)
        if value not in (None, "", [], {}):
            lines.append(f"{key.replace('_', ' ').title()}: {_safe_json_preview(value, 260)}")

    for key in ("pattern", "matched_bytes", "bytes", "string", "rule", "crash", "trace"):
        value = evidence.get(key) or vuln.get(key)
        if value not in (None, "", [], {}):
            lines.append(f"{key.replace('_', ' ').title()}: {_safe_json_preview(value, 420)}")

    exploit_poc = vuln.get("exploit_poc") or vuln.get("poc")
    if exploit_poc:
        lines.append("Exploit PoC Preview:")
        lines.append(_safe_json_preview(exploit_poc, 900))

    shellcode = vuln.get("shellcode") or evidence.get("shellcode")
    if shellcode:
        if isinstance(shellcode, bytes):
            shellcode_text = shellcode.hex()
        elif isinstance(shellcode, dict):
            shellcode_text = _safe_json_preview(shellcode, 700)
        else:
            shellcode_text = str(shellcode)
        lines.append(f"Shellcode Evidence: {shellcode_text[:900]}{'...' if len(shellcode_text) > 900 else ''}")

    rop_chain = vuln.get("rop_chain") or evidence.get("rop_chain")
    if rop_chain:
        lines.append("ROP Chain Evidence:")
        lines.append(_safe_json_preview(rop_chain, 900))

    if not lines and evidence:
        lines.append(_safe_json_preview(evidence, 1200))

    binary_info = _normalized_binary_info(results) if isinstance(results, dict) else {}
    if binary_info:
        context = []
        for key in ("format", "architecture", "entry_point", "base_address", "package_name"):
            value = binary_info.get(key)
            if value not in (None, "", [], {}):
                context.append(f"{key}={_hex_address(value) if key.endswith('address') or key == 'entry_point' else value}")
        if context:
            lines.append("Binary Context: " + ", ".join(str(item) for item in context[:6]))

    return "\n".join(lines)


def _report_finding_from_vulnerability(
    vuln: Dict[str, Any],
    results: Optional[Dict[str, Any]] = None,
    analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Shape used by report generators; includes binary payload/evidence for PDFs."""
    ev = vuln.get("evidence", {})
    if isinstance(ev, (dict, list)):
        evidence_out: Any = ev
    elif ev is None:
        evidence_out = {}
    else:
        evidence_out = {"detail": ev}
    address = vuln.get("address")
    location = _hex_address(address) if address not in (None, "", 0) else (analysis or {}).get("file_name") or "Binary artifact"
    payload_evidence = _binary_payload_evidence(vuln, results)
    return {
        "vulnerability": str(vuln.get("type", "unknown")),
        "severity": str(vuln.get("severity", "medium")),
        "description": str(vuln.get("description", "")),
        "endpoint": str(location),
        "parameter": str((ev.get("function") if isinstance(ev, dict) else None) or vuln.get("function") or vuln.get("cwe_id") or "binary"),
        "payload": payload_evidence,
        "evidence": evidence_out,
        "source": "Binary Analysis",
        "recommendation": str(vuln.get("recommendation", "") or (ev.get("recommendation", "") if isinstance(ev, dict) else "")),
        "verification": infer_vulnerability_verification(vuln),
        "confidence_tier": str(vuln.get("confidence_tier") or "needs_review"),
    }


def _visible_vulnerabilities(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Findings a reviewer is shown (confirmed + needs_review)."""
    return visible_findings(_recover_vulnerabilities(results))


def _recover_vulnerabilities(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Single source of binary findings; see siorf/binary_analysis/findings.py."""
    static_results = _normalized_static_results(results)
    binary_info = results.get("binary_info", {}) if isinstance(results.get("binary_info"), dict) else {}
    return recover_binary_findings(
        results,
        static_results,
        _instruction_heuristics_trusted_for_recovery(static_results, binary_info),
    )


def _resolve_analysis_format(results: Dict[str, Any], binary_info: Dict[str, Any]) -> str:
    """Resolve a stable artifact format label for API consumers."""
    format_value = results.get("format")
    if isinstance(format_value, str) and format_value:
        return format_value
    artifact_type = binary_info.get("artifact_type")
    if isinstance(artifact_type, str) and artifact_type:
        return artifact_type
    return str(binary_info.get("format", "unknown") or "unknown")


def _build_analysis_coverage(results: Dict[str, Any]) -> Dict[str, Any]:
    """Per-stage executed/degraded/unavailable breakdown.

    `analysis.status == "completed"` only means the pipeline ran to the end
    without raising - it says nothing about whether dynamic analysis (in-
    process emulation, or the Docker-based crash sandbox) actually executed.
    Both can silently no-op (no Unicorn installed; no docker CLI/daemon
    reachable) while the pipeline still reports "completed". This gives the
    frontend enough to show that honestly instead of a blanket green badge.
    """
    static_results = results.get("static_analysis") if isinstance(results.get("static_analysis"), dict) else {}
    dynamic_results = results.get("dynamic_analysis") if isinstance(results.get("dynamic_analysis"), dict) else {}
    sandbox = results.get("sandbox_dynamic") if isinstance(results.get("sandbox_dynamic"), dict) else {}

    static_mode = static_results.get("analysis_mode")
    static_stage = {
        "stage": "static_analysis",
        "status": "executed" if static_mode == "full" else ("degraded" if static_mode else "skipped"),
        "detail": static_results.get("static_analysis_note"),
    }

    if not dynamic_results:
        dynamic_stage = {"stage": "dynamic_emulation", "status": "skipped",
                         "detail": "Not requested for this analysis profile/type."}
    elif dynamic_results.get("emulation_degraded"):
        dynamic_stage = {"stage": "dynamic_emulation", "status": "unavailable",
                         "detail": dynamic_results.get("emulation_note") or "Unicorn CPU emulator unavailable."}
    else:
        dynamic_stage = {"stage": "dynamic_emulation", "status": "executed",
                         "detail": dynamic_results.get("emulation_note")}

    if not sandbox:
        sandbox_stage = {"stage": "sandbox_dynamic_analysis", "status": "skipped",
                         "detail": "Not requested for this analysis."}
    elif sandbox.get("status") == "error":
        sandbox_stage = {"stage": "sandbox_dynamic_analysis", "status": "unavailable",
                         "detail": sandbox.get("reason")}
    elif sandbox.get("status") in ("completed", "done"):
        sandbox_stage = {"stage": "sandbox_dynamic_analysis", "status": "executed",
                         "detail": f"{len(sandbox.get('crashes') or [])} crash(es) found"}
    else:
        sandbox_stage = {"stage": "sandbox_dynamic_analysis", "status": str(sandbox.get("status") or "unknown"),
                         "detail": sandbox.get("reason")}

    stages = [static_stage, dynamic_stage, sandbox_stage]
    unavailable = [s["stage"] for s in stages if s["status"] == "unavailable"]
    return {
        "stages": stages,
        "fully_executed": not unavailable,
        "unavailable_stages": unavailable,
    }


def _build_analysis_applicability(results: Dict[str, Any]) -> Dict[str, Any]:
    """Describe which analysis views are meaningful for the current artifact."""
    binary_info = results.get("binary_info", {}) if isinstance(results.get("binary_info"), dict) else {}
    metadata = binary_info.get("metadata", {}) if isinstance(binary_info.get("metadata"), dict) else {}
    indicators = [str(item) for item in (binary_info.get("indicators", []) or [])]
    format_value = _resolve_analysis_format(results, binary_info)
    architecture = str(binary_info.get("architecture", results.get("architecture", "generic")) or "generic")
    partition_table = metadata.get("partition_table") if isinstance(metadata.get("partition_table"), dict) else None

    executable_formats = {"pe", "elf", "macho"}
    disassembly_formats = {"pe", "elf", "macho"}
    dynamic_formats = {"pe", "elf", "macho"}

    executable = format_value in executable_formats and architecture in {"x86", "x64", "arm", "arm64"}
    disassembly = format_value in disassembly_formats and architecture in {"x86", "x64", "arm", "arm64"}
    dynamic = format_value in dynamic_formats and architecture in {"x86", "x64", "arm", "arm64"}

    summary_default_executable = "Executable binary analysis is available for this artifact."
    summary = summary_default_executable
    artifact_label = format_value
    native_so_path = binary_info.get("native_disassembly_source")
    treat_as_apk_jni = format_value == "apk" or (
        isinstance(native_so_path, str) and native_so_path.startswith("lib/")
    )

    if partition_table or "disk_layout_metadata" in indicators:
        summary = (
            "Partition table metadata was detected. Layout parsing is available, "
            "but executable disassembly, CFG, and function recovery do not apply."
        )
        artifact_label = "partition_table"
        executable = False
        disassembly = False
        dynamic = False
    elif treat_as_apk_jni:
        static_results = results.get("static_analysis") if isinstance(results.get("static_analysis"), dict) else {}
        instructions = static_results.get("instructions") if isinstance(static_results.get("instructions"), list) else []
        native_src = binary_info.get("native_disassembly_source")
        elf_arch = str(
            binary_info.get("native_disassembly_architecture")
            or binary_info.get("architecture")
            or results.get("architecture")
            or "generic"
        )
        isa_ok = elf_arch in {"x86", "x64", "arm", "arm64"}
        has_instructions = len(instructions) > 0
        if native_src and isa_ok and has_instructions:
            try:
                n_secondary = int(binary_info.get("native_secondary_library_count") or 0)
            except (TypeError, ValueError):
                n_secondary = 0
            summary = (
                "APK includes JNI/native code. Disassembly, CFG, and function recovery reflect the primary embedded "
                f".so ({native_src}, {elf_arch}). Java/DEX bytecode is not shown in the native disassembly view."
            )
            if n_secondary > 0:
                summary += (
                    f" {n_secondary} additional native .so libraries were summarized (imports/strings/section metadata merged "
                    "into static results; instruction list remains primary-only)."
                )
            architecture = elf_arch
            executable = True
            disassembly = True
            dynamic = False
        elif isinstance(binary_info.get("native_libraries"), list) and len(binary_info.get("native_libraries") or []) > 0:
            summary = (
                "APK lists native .so libraries, but disassembly was not recovered (unsupported ISA, corrupt ELF, or analysis error). "
                "Manifest, DEX metadata, resources, and indicators remain available."
            )
            executable = False
            disassembly = False
            dynamic = False
        else:
            summary = (
                "This APK ships Java/Kotlin code only (no embedded .so). "
                "Manifest, DEX, resources, and static metadata are the primary signals; native disassembly does not apply."
            )
            executable = False
            disassembly = False
            dynamic = False
    elif format_value in {"firmware", "archive", "office", "pdf", "script", "msi", "iso", "dex", "oat", "vdex", "jar", "ipa"}:
        summary = (
            f"{format_value.upper()} artifacts are analyzed as containers/metadata sources in this workflow. "
            "Static metadata, strings, indicators, and extracted child artifacts are meaningful; "
            "native-code disassembly views may be empty or not applicable."
        )
        executable = False
        disassembly = False
        dynamic = False

    if not disassembly and summary == summary_default_executable:
        summary = (
            "Native disassembly is not available for this artifact (container-only format, unsupported ISA, "
            "or instructions were not stored). Use Overview for metadata, strings, and nested artifacts."
        )

    return {
        "format": format_value,
        "artifact_label": artifact_label,
        "architecture": architecture,
        "supports_executable_analysis": executable,
        "supports_disassembly": disassembly,
        "supports_cfg": disassembly,
        "supports_functions": disassembly,
        "supports_dynamic_emulation": dynamic,
        "summary": summary,
    }


def _instruction_bytes_from_stored(raw: Any) -> bytes:
    """Decode instruction bytes from JSON-stored static analysis (hex string or raw)."""
    if raw is None:
        return b""
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    s = str(raw).strip().replace(" ", "")
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if not s:
        return b""
    if len(s) % 2 == 1:
        s = s[:-1]
    try:
        return bytes.fromhex(s)
    except ValueError:
        return b""


def _build_not_applicable_message(applicability: Dict[str, Any], feature: str) -> str:
    """Return a blunt, user-facing not-applicable message."""
    artifact_label = str(applicability.get("artifact_label") or applicability.get("format") or "artifact").replace("_", "-")
    return f"{feature} is not applicable for {artifact_label} artifact. {applicability.get('summary', '')}".strip()


def _parsed_sections_list(parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Top-level PE/ELF sections, or Mach-O/universal sections nested under metadata."""
    if not isinstance(parsed, dict):
        return []
    top = parsed.get("sections")
    if isinstance(top, list) and top:
        return [s for s in top if isinstance(s, dict)]
    meta = parsed.get("metadata")
    if isinstance(meta, dict):
        nested = meta.get("sections")
        if isinstance(nested, list):
            return [s for s in nested if isinstance(s, dict)]
    return []


def _select_executable_sections(sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Match engine executable-section selection for honest direct disassembly."""
    if not isinstance(sections, list):
        return []
    return [section for section in sections if isinstance(section, dict) and _section_is_executable(section)]


def _binary_config() -> Dict[str, Any]:
    return dict((Config().config or {}).get("binary_analysis") or {})


class _IsolatedDisassembler:
    """Disassembles in a killable child process. Blocking: call it from a worker thread."""

    def __init__(self, architecture: str) -> None:
        self.architecture = architecture

    def disassemble_chunks(self, chunks: List[Tuple[bytes, int]], max_instructions: int) -> List[Instruction]:
        """Consecutive (bytes, start_address) chunks, one process for all of them."""
        rows = asyncio.run(isolation.run_job(
            isolation_jobs.disassemble,
            {
                "architecture": self.architecture,
                "binary_config": _binary_config(),
                "max_instructions": max_instructions,
                "slices": [[len(data), start] for data, start in chunks],
            },
            timeout_seconds=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
            input_data=b"".join(data for data, _ in chunks),
        ))
        return [Instruction(**row) for row in rows]

    def disassemble_range(
        self, data: bytes, start_address: int = 0, max_instructions: Optional[int] = None,
    ) -> List[Instruction]:
        return self.disassemble_chunks(
            [(data, start_address)], max_instructions or MAX_DIRECT_DISASSEMBLY_INSTRUCTIONS)


def _disassemble_chunks(disassembler: Any, chunks: List[Tuple[bytes, int]], limit: int) -> List[Any]:
    batched = getattr(disassembler, "disassemble_chunks", None)
    if batched:
        return batched(chunks, limit) if chunks else []
    instructions: List[Any] = []
    for data, start_address in chunks:
        if len(instructions) >= limit:
            break
        instructions.extend(disassembler.disassemble_range(
            data, start_address=start_address, max_instructions=limit - len(instructions)))
    return instructions


async def _prepare_direct_disassembly_context(
    content: bytes,
    *,
    hint_name: Optional[str],
    requested_architecture: str,
) -> Dict[str, Any]:
    """Validate direct disassembly input and return parser-backed executable context."""
    try:
        inspected = await isolation.run_job(
            isolation_jobs.inspect,
            {"hint_name": hint_name, "binary_config": _binary_config()},
            timeout_seconds=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
            input_data=content,
            input_suffix=Path(hint_name or "uploaded.bin").suffix or ".bin",
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Parsing the artifact timed out.")

    parsed = inspected["parsed"]
    if parsed is None:
        raise HTTPException(status_code=400, detail="Unable to detect a supported executable format for direct disassembly.")

    format_name = inspected["format"]
    section_list = _parsed_sections_list(parsed)
    results = {
        "format": format_name,
        "architecture": parsed.get("architecture", "generic"),
        "binary_info": {
            "artifact_type": format_name,
            "format": format_name,
            "architecture": parsed.get("architecture", "generic"),
            "metadata": parsed.get("metadata", {}) if isinstance(parsed.get("metadata"), dict) else {},
        },
    }
    if section_list:
        results["binary_info"]["sections"] = section_list

    applicability = _build_analysis_applicability(results)
    if not applicability.get("supports_disassembly", False):
        raise HTTPException(
            status_code=400,
            detail=_build_not_applicable_message(applicability, "Direct disassembly"),
        )

    detected_architecture = str(parsed.get("architecture", "generic") or "generic")
    if requested_architecture not in {"auto", "", detected_architecture}:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Requested architecture '{requested_architecture}' does not match detected architecture "
                f"'{detected_architecture}'."
            ),
        )

    if detected_architecture not in {"x86", "x64", "arm", "arm64"}:
        raise HTTPException(status_code=400, detail="No native disassembler is available for the detected architecture.")

    exec_sections = _select_executable_sections(section_list)
    if not exec_sections:
        raise HTTPException(
            status_code=400,
            detail="No executable sections were identified. Whole-file direct disassembly has been disabled.",
        )

    return {
        "format_type": format_name,
        "format_confidence": inspected["confidence"],
        "architecture": detected_architecture,
        "sections": exec_sections,
        "disassembler": _IsolatedDisassembler(detected_architecture),
        "content": content,
    }


async def _cleanup_direct_disassembly_context(context: Dict[str, Any]) -> None:
    """Nothing is held in this process; kept as the pair of the prepare call."""
    context.clear()


async def _load_analysis_source_content(
    results: Dict[str, Any],
    file_service: FileService,
) -> tuple[Optional[bytes], Optional[str]]:
    """Return original analysis source bytes when the analysis preserved a retrievable source."""
    source = results.get("analysis_source")
    if not isinstance(source, dict):
        return None, None

    hint_name = source.get("filename") if isinstance(source.get("filename"), str) else None

    file_id = source.get("file_id")
    if isinstance(file_id, str) and file_id:
        try:
            content, metadata = await file_service.get_file(file_id, user_id=None)
            if isinstance(metadata, dict):
                hint_name = (
                    metadata.get("original_filename")
                    or metadata.get("filename")
                    or hint_name
                )
            return content, hint_name
        except Exception:
            pass

    storage_path = source.get("storage_path")
    if isinstance(storage_path, str) and storage_path:
        try:
            if os.path.exists(storage_path):
                with open(storage_path, "rb") as f:
                    return f.read(), hint_name
        except OSError:
            return None, hint_name

    return None, hint_name


async def _persist_uploaded_analysis_source(
    *,
    tmp_path: str,
    filename: str,
    content_type: Optional[str],
    uploaded_by: str,
    file_service: FileService,
) -> Dict[str, Any]:
    """Move a direct-upload analysis source into durable file storage."""
    file_size = Path(tmp_path).stat().st_size
    save_from_path = getattr(file_service.file_storage, "save_file_from_path", None)
    if callable(save_from_path):
        file_id, stored_path, content_hash = await save_from_path(
            source_path=tmp_path,
            original_filename=filename,
        )
    else:
        with open(tmp_path, "rb") as f:
            content = f.read()
        file_id, stored_path, content_hash = await file_service.file_storage.save_file(
            file_content=content,
            original_filename=filename,
        )

    async with file_service.db.transaction():
        await file_service.db.save_file_metadata(
            file_id=file_id,
            original_filename=filename,
            stored_path=str(stored_path),
            content_type=content_type,
            size=file_size,
            uploaded_by=uploaded_by,
        )
        await file_service.db.execute(
            """
            INSERT INTO file_versions (file_id, version, content_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (file_id, 1, content_hash, time.time())
        )

    return {
        "file_id": file_id,
        "storage_path": str(stored_path),
        "filename": filename,
        "temporary": False,
    }


async def _recover_instructions_from_analysis_source(
    results: Dict[str, Any],
    file_service: FileService,
    *,
    address: Optional[int] = None,
    limit: int = 1000,
) -> List[Dict[str, Any]]:
    """Best-effort disassembly regeneration when stored instructions are missing."""
    content, hint_name = await _load_analysis_source_content(results, file_service)
    if not content:
        return []

    binary_info = results.get("binary_info") if isinstance(results.get("binary_info"), dict) else {}
    native_zip_path = binary_info.get("native_disassembly_source")
    if (
        isinstance(native_zip_path, str)
        and native_zip_path.startswith("lib/")
        and len(content) >= 2
        and content[:2] == b"PK"
    ):
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                so_bytes = read_bounded(zf, zf.getinfo(native_zip_path), MAX_ENTRY_SIZE)
        except (KeyError, zipfile.BadZipFile, OSError, ArchiveError):
            so_bytes = b""
        if so_bytes:
            content = so_bytes
            hint_name = Path(native_zip_path).name

    flow = results.get("analysis_flow") if isinstance(results.get("analysis_flow"), dict) else {}
    requested_architecture = str(
        flow.get("disassembly_cpu")
        or results.get("architecture")
        or binary_info.get("native_disassembly_architecture")
        or binary_info.get("architecture")
        or "auto"
    )
    if binary_info.get("native_disassembly_source"):
        requested_architecture = "auto"

    context = await _prepare_direct_disassembly_context(
        content,
        hint_name=hint_name,
        requested_architecture=requested_architecture,
    )
    try:
        selected_sections = context["sections"]
        if address:
            selected_sections = [
                section for section in selected_sections
                if (lambda o, s, v: v <= address < v + s)(*_section_file_span(section))
            ]
            if not selected_sections:
                return []

        chunks: List[Tuple[bytes, int]] = []
        for section in selected_sections:
            offset, size, virtual_address = _section_file_span(section)
            if size <= 0:
                continue
            section_data = content[offset:offset + size]
            if not section_data:
                continue
            start_address = virtual_address
            if address and address > virtual_address:
                byte_delta = address - virtual_address
                if byte_delta >= size:
                    continue
                section_data = section_data[byte_delta:]
                start_address = address
            chunks.append((section_data, start_address))

        instructions = await asyncio.to_thread(
            _disassemble_chunks, context["disassembler"], chunks, max(1, limit))

        return [
            {
                "address": inst.address,
                "bytes": inst.bytes.hex() if hasattr(inst.bytes, "hex") else "",
                "mnemonic": inst.mnemonic,
                "operands": inst.operands,
                "length": inst.length,
            }
            for inst in instructions
        ]
    finally:
        await _cleanup_direct_disassembly_context(context)


# ============================================================================
# Analysis Management
# ============================================================================

async def _run_analysis_background(
    analysis_id: str,
    tmp_path: str,
    analysis_type: str,
    profile: str,
    filename: str,
    file_hash: str,
    analysis_service: BinaryAnalysisService,
    source_metadata: Optional[Dict[str, Any]] = None,
    cleanup_temp_file: bool = True,
) -> None:
    """Run binary analysis in background task."""
    import os
    from siorf.config import Config
    from siorf.binary_analysis import BinaryAnalysisEngine
    from siorf.utils.logger import Logger
    
    logger = Logger.get_logger(__name__)
    
    try:
        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)
        
        # Track partial results as analysis progresses
        partial_results = {
            "binary_info": {},
            "static_analysis": {
                "instructions": [],
                "functions": [],
                "cfg": {"nodes": [], "edges": [], "basic_blocks": 0},
                "vulnerabilities": [],
                "rop_gadgets": []
            },
            "dynamic_analysis": {}
        }
        
        # Store partial results accumulator
        partial_results_accumulator = {
            "binary_info": {},
            "static_analysis": {
                "instructions": [],
                "functions": [],
                "cfg": {"nodes": [], "edges": []},
                "vulnerabilities": [],
                "rop_gadgets": []
            },
            "dynamic_analysis": {}
        }
        
        async def save_partial_results(partial_data: Dict[str, Any]):
            """Helper to save partial results."""
            try:
                await _wait_while_paused(analysis_id, analysis_service)
                # Merge into accumulator
                for key, value in partial_data.items():
                    if key == "static_analysis" and isinstance(value, dict):
                        for sub_key, sub_value in value.items():
                            if isinstance(sub_value, list):
                                # Append to accumulator (will deduplicate on save)
                                partial_results_accumulator["static_analysis"][sub_key].extend(sub_value)
                            elif isinstance(sub_value, dict):
                                partial_results_accumulator["static_analysis"][sub_key].update(sub_value)
                            else:
                                partial_results_accumulator["static_analysis"][sub_key] = sub_value
                    elif isinstance(value, dict):
                        partial_results_accumulator[key].update(value)
                    else:
                        partial_results_accumulator[key] = value
                
                # Get current analysis and merge
                current_analysis = await analysis_service.get_analysis(analysis_id)
                if current_analysis:
                    current_results: Dict[str, Any] = dict(current_analysis.get("results") or {})
                    # Carry effective file_size from get_analysis (not always duplicated inside results JSON)
                    top_fs = int(current_analysis.get("file_size") or 0)
                    if top_fs and int(current_results.get("file_size") or 0) < top_fs:
                        current_results["file_size"] = top_fs
                        bi0 = current_results.get("binary_info")
                        if isinstance(bi0, dict) and not int(bi0.get("file_size") or 0):
                            current_results["binary_info"] = {**bi0, "file_size": top_fs}
                    
                    # Ensure structure
                    if "static_analysis" not in current_results:
                        current_results["static_analysis"] = {
                            "instructions": [],
                            "functions": [],
                            "cfg": {"nodes": [], "edges": []},
                            "vulnerabilities": [],
                            "rop_gadgets": []
                        }
                    
                    # Merge accumulator into current results
                    for key, value in partial_results_accumulator.items():
                        if key == "static_analysis" and isinstance(value, dict):
                            for sub_key, sub_value in value.items():
                                if isinstance(sub_value, list) and sub_value:
                                    # Deduplicate by address for instructions/functions
                                    existing = current_results["static_analysis"].get(sub_key, [])
                                    if sub_key in ["instructions", "functions"]:
                                        seen = {item.get("address") for item in existing if isinstance(item, dict)}
                                        new_items = [item for item in sub_value if isinstance(item, dict) and item.get("address") not in seen]
                                        current_results["static_analysis"][sub_key] = existing + new_items
                                    else:
                                        # For vulnerabilities and rop_gadgets, just append
                                        current_results["static_analysis"][sub_key] = existing + sub_value
                                elif isinstance(sub_value, dict):
                                    current_results["static_analysis"][sub_key] = {**current_results["static_analysis"].get(sub_key, {}), **sub_value}
                                elif sub_value:
                                    current_results["static_analysis"][sub_key] = sub_value
                        elif isinstance(value, dict):
                            current_results[key] = {**current_results.get(key, {}), **value}
                        else:
                            current_results[key] = value
                    
                    # Save updated results
                    progress = current_analysis.get("progress", {})
                    await analysis_service.save_analysis(
                        analysis_id=analysis_id,
                        file_path=filename,
                        file_hash=file_hash,
                        analysis_type=analysis_type,
                        results=current_results,
                        status="running",
                        progress=progress
                    )
            except Exception as e:
                logger.debug(f"Error saving partial results: {e}")
        
        async def progress_callback(stage: str, progress: float):
            try:
                await _wait_while_paused(analysis_id, analysis_service)
                # Normalize stage name
                normalized_stage = stage.lower().replace(" ", "_").replace("...", "").replace("!", "").replace(".", "")
                
                progress_data = {
                    "stage": normalized_stage,
                    "progress": progress,
                    "percentage": int(progress * 100) if isinstance(progress, (int, float)) else 0
                }
                
                # Update progress
                await analysis_service.update_analysis_status(
                    analysis_id,
                    "running",
                    progress_data,
                    keep_paused=True,
                )
            except Exception as e:
                logger.debug(f"Progress callback error: {e}")
                pass
        
        # Attach save_partial method to callback
        progress_callback._save_partial = save_partial_results
        
        # Analyze with timeout (30 minutes max)
        try:
            results = await _run_with_active_timeout(
                engine.analyze_binary(
                    tmp_path,
                    analysis_type=analysis_type,
                    profile=profile,
                    progress_callback=progress_callback,
                    original_filename=filename,
                ),
                analysis_id,
                analysis_service,
                ANALYSIS_TIMEOUT_SECONDS,
            )

            if isinstance(results, dict):
                _coalesce_artifact_file_size_from_disk(results, tmp_path)
                if source_metadata:
                    results["analysis_source"] = dict(source_metadata)
            
            # Save complete results (a pause requested during the last stage holds here)
            await _wait_while_paused(analysis_id, analysis_service)
            await analysis_service.save_analysis(
                analysis_id=analysis_id,
                file_path=filename,
                file_hash=file_hash,
                analysis_type=analysis_type,
                results=results,
                status="completed",
                progress={"stage": "completed", "progress": 1.0}
            )
            await engine.cleanup()
        except asyncio.TimeoutError:
            logger.error(f"Analysis timeout for {analysis_id} after 30 minutes")
            # Save partial results if available; coalesce size from temp file while it still exists
            try:
                current_analysis = await analysis_service.get_analysis(analysis_id)
                if current_analysis:
                    res = dict(current_analysis.get("results") or {})
                    if os.path.exists(tmp_path):
                        BinaryAnalysisService.coalesce_file_size_from_disk(res, tmp_path)
                    if source_metadata and "analysis_source" not in res:
                        res["analysis_source"] = dict(source_metadata)
                    await analysis_service.save_analysis(
                        analysis_id=analysis_id,
                        file_path=filename,
                        file_hash=file_hash,
                        analysis_type=analysis_type,
                        results=res,
                        status="failed",
                        progress={
                            "stage": "timeout",
                            "progress": current_analysis.get("progress", {}).get("progress", 0.0),
                            "error": "Analysis timed out after 30 minutes",
                        },
                    )
                else:
                    await analysis_service.update_analysis_status(
                        analysis_id,
                        "failed",
                        {"error": "Analysis timed out after 30 minutes", "progress": 0.0}
                    )
            except Exception as save_error:
                logger.error(f"Failed to save timeout status: {save_error}")
                raise
    except Exception as e:
        logger.error(f"Background analysis failed for {analysis_id}: {e}", exc_info=True)
        try:
            current_analysis = await analysis_service.get_analysis(analysis_id)
            current_progress = current_analysis.get("progress", {}).get("progress", 0.0) if current_analysis else 0.0
            if current_analysis and os.path.exists(tmp_path):
                res = dict(current_analysis.get("results") or {})
                BinaryAnalysisService.coalesce_file_size_from_disk(res, tmp_path)
                if source_metadata and "analysis_source" not in res:
                    res["analysis_source"] = dict(source_metadata)
                await analysis_service.save_analysis(
                    analysis_id=analysis_id,
                    file_path=filename,
                    file_hash=file_hash,
                    analysis_type=analysis_type,
                    results=res,
                    status="failed",
                    progress={"error": str(e), "stage": "failed", "progress": current_progress},
                )
            else:
                await analysis_service.update_analysis_status(
                    analysis_id,
                    "failed",
                    {"error": str(e), "progress": current_progress}
                )
        except Exception as update_error:
            logger.error(f"Failed to persist failed status: {update_error}")
            try:
                await analysis_service.update_analysis_status(
                    analysis_id,
                    "failed",
                    {"error": str(e), "progress": 0.0}
                )
            except Exception:
                pass
    finally:
        # Cleanup temp file
        try:
            if cleanup_temp_file and os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except Exception as e:
            logger.error(f"Failed to cleanup temp file {tmp_path}: {e}")


class SandboxFuzzRequest(BaseModel):
    """Run the uploaded ELF for real inside the hardened container sandbox."""
    duration_seconds: int = Field(300, ge=10, le=21600, description="Fuzzing wall time")
    input_mode: str = Field("stdin", pattern="^(stdin|file)$", description="Deliver inputs on stdin or as a file path argument")
    seeds_b64: Optional[List[str]] = Field(None, max_length=64, description="Optional seed inputs (base64), e.g. valid sample files")


def _sandbox_config() -> Dict[str, Any]:
    return dict((Config().config.get("binary_analysis") or {}).get("sandbox") or {})


@router.get("/sandbox/status")
async def get_sandbox_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Whether sandboxed execution (Docker daemon + sandbox image) is available."""
    return await asyncio.to_thread(sandbox_status, _sandbox_config())


async def _run_sandbox_job(
    analysis_id: str,
    request: SandboxFuzzRequest,
    analysis_service: "BinaryAnalysisService",
    binary_path: str,
) -> None:
    async def store(state: Dict[str, Any]) -> None:
        current = await analysis_service.get_analysis(analysis_id)
        if not current:
            return
        results = dict(current.get("results") or {})
        results["sandbox_dynamic"] = state
        await analysis_service.save_analysis(
            analysis_id=analysis_id,
            file_path=current.get("file_path") or "",
            file_hash=current.get("file_hash") or "",
            analysis_type=current.get("analysis_type") or "comprehensive",
            results=results,
            status=current.get("status") or "completed",
            progress=current.get("progress") or {},
        )

    try:
        seeds = [base64.b64decode(s, validate=True) for s in (request.seeds_b64 or [])] or None
        session = SandboxFuzzSession(config=_sandbox_config())
        outcome = await asyncio.to_thread(
            session.run, binary_path,
            duration_seconds=request.duration_seconds, input_mode=request.input_mode, seeds=seeds,
        )
        outcome["finished_at"] = time.time()
        await store(outcome)
    except Exception as exc:  # noqa: BLE001
        logger.error("Sandbox job failed for %s: %s", analysis_id, exc, exc_info=True)
        await store({"status": "error", "reason": str(exc)[:500], "crashes": [], "finished_at": time.time()})


@router.get("/toolkit")
async def get_binary_toolkit(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Describe bundled and optional binary-analysis toolkit coverage."""
    return _build_binary_toolkit_manifest()


@router.get("/adapters/status")
@router.post("/adapters/status")
async def get_external_adapters_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """Report PATH/install availability for Ghidra headless, rizin, and objdump."""
    status = adapter_status()
    status["debugger"] = debugger_bridge_status()
    return status


@router.get("/debug/status")
async def get_debugger_bridge_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    """gdb/lldb bridge availability (never fakes success)."""
    return probe_debugger()


def _stored_artifact_path(analysis: Dict[str, Any], file_service: FileService) -> Optional[str]:
    """The server's stored copy of an analysis upload, or None.

    Only ever a file inside upload storage. The row's file_path is the name the
    client gave the upload and must never be opened as a server path.
    """
    results = analysis.get("results")
    source = results.get("analysis_source") if isinstance(results, dict) else None
    if not isinstance(source, dict):
        return None
    storage = file_service.file_storage
    root = Path(storage.storage_path).resolve()
    candidates: List[Path] = []
    file_id = source.get("file_id")
    if isinstance(file_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{2,128}", file_id):
        candidates.append(root / file_id[:2] / file_id)
    stored = source.get("storage_path")
    if isinstance(stored, str) and stored:
        candidates.append(Path(stored))
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_relative_to(root) and resolved.is_file():
            return str(resolved)
    return None


async def _resolve_analysis_binary_path(
    analysis_id: str,
    analysis_service: BinaryAnalysisService,
    current_user: Dict[str, Any],
    file_service: FileService,
) -> str:
    """Look up the stored artifact path for an analysis the caller owns.

    Used by the analysis-scoped adapter/debugger routes below so the client
    never has to supply a raw server-local path (which it has no way to
    obtain for an uploaded artifact anyway).
    """
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    _authorize_analysis_owner(analysis, current_user)
    binary_path = _stored_artifact_path(analysis, file_service)
    if not binary_path:
        raise HTTPException(status_code=409, detail="The stored artifact for this analysis is no longer available on disk")
    return binary_path


@router.post("/{analysis_id}/adapters/run", dependencies=[Depends(require_entitlement("binary"))])
async def run_external_adapter_for_analysis(
    analysis_id: str,
    body: AnalysisAdapterRunRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    file_service: FileService = Depends(get_file_service),
) -> Dict[str, Any]:
    """Run an optional external adapter (Ghidra/rizin/radare2/objdump/yara/jadx/angr)
    against this analysis's own uploaded artifact. Returns available=False when the
    tool is missing from the server image rather than faking success."""
    binary_path = await _resolve_analysis_binary_path(analysis_id, analysis_service, current_user, file_service)
    try:
        return await asyncio.to_thread(run_adapter, body.tool, binary_path, options=body.options or {})
    except AdapterOptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/{analysis_id}/debug/inspect", dependencies=[Depends(require_entitlement("binary"))])
async def debugger_inspect_for_analysis(
    analysis_id: str,
    body: AnalysisDebuggerInspectRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    file_service: FileService = Depends(get_file_service),
) -> Dict[str, Any]:
    """Batch inspect this analysis's own uploaded artifact with gdb/lldb when installed."""
    binary_path = await _resolve_analysis_binary_path(analysis_id, analysis_service, current_user, file_service)
    try:
        return await asyncio.to_thread(debugger_inspect_binary, binary_path, commands=body.commands)
    except DebuggerCommandError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/analyze", dependencies=[Depends(require_entitlement("binary"))])
async def analyze_binary(
    file: Optional[UploadFile] = File(None),
    file_id: Optional[str] = Query(None, description="File ID from /api/v1/files/upload"),
    analysis_type: str = Query("comprehensive", description="Analysis type: static, dynamic, or comprehensive"),
    profile: str = Query("deep", description="Analysis profile: quick, deep, malware, mobile, firmware, exploitability"),
    file_service: FileService = Depends(get_file_service),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """
    Analyze binary file.
    
    This endpoint accepts either a direct file upload or a file_id reference
    to an already uploaded file. The analysis runs asynchronously in the background.
    
    Args:
        file: Binary file to analyze (optional if file_id provided)
        file_id: File ID from files upload endpoint (optional if file provided)
        analysis_type: Type of analysis ("static", "dynamic", "comprehensive")
        file_service: File service for retrieving files by ID
        analysis_service: Binary analysis service
        current_user: Current authenticated user dictionary with user_id, username, role, and permissions
        
    Returns:
        Dict containing:
            - analysis_id: Unique identifier for the analysis
            - status: Initial status (typically "running")
            - message: Confirmation message
            
    Raises:
        HTTPException: 400 if neither file nor file_id is provided
        HTTPException: 404 if file_id is provided but file not found
        HTTPException: 500 if analysis initialization fails
    """
    try:
        # Get file content from either direct upload or file_id
        source_metadata: Dict[str, Any] = {}
        cleanup_temp_file = True
        if file_id:
            # Direct path lookup instead of full content buffer loading
            metadata = await file_service.db.get_file_metadata(file_id)
            if not metadata or (
                metadata.get("uploaded_by") != str(current_user.get("user_id"))
                and not _is_admin(current_user)
            ):
                raise HTTPException(status_code=404, detail="File not found")
                
            suffix = Path(metadata.get("original_filename", "binary")).suffix
            filename = metadata.get("original_filename", "binary")
            
            stored_path = file_service.file_storage._get_stored_path(file_id)
            if not stored_path.exists():
                raise HTTPException(status_code=404, detail="File not found in storage")
                
            tmp_path = str(stored_path)
            file_size = stored_path.stat().st_size
            file_hash = metadata.get("content_hash", "")
            cleanup_temp_file = False
            source_metadata = {
                "file_id": file_id,
                "storage_path": str(stored_path),
                "filename": filename,
                "temporary": False,
            }
        elif file:
            suffix = Path(file.filename).suffix if file.filename else ""
            filename = file.filename or "binary"
            
            # Stream directly to temp file and calculate hash on the fly
            sha256 = hashlib.sha256()
            file_size = 0
            max_upload_size = file_service.max_file_size
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp_file:
                await file.seek(0)
                while chunk := await file.read(81920):  # 80KB chunks
                    file_size += len(chunk)
                    if file_size > max_upload_size:
                        tmp_file.close()
                        os.unlink(tmp_file.name)
                        raise HTTPException(
                            status_code=413,
                            detail=f"File size exceeds maximum allowed size of {max_upload_size} bytes",
                        )
                    tmp_file.write(chunk)
                    sha256.update(chunk)
                tmp_path = tmp_file.name

            file_hash = sha256.hexdigest()
            source_metadata = await _persist_uploaded_analysis_source(
                tmp_path=tmp_path,
                filename=filename,
                content_type=file.content_type,
                uploaded_by=str(current_user.get("user_id", "system")),
                file_service=file_service,
            )
        else:
            raise HTTPException(status_code=400, detail="Either file or file_id must be provided")
            
        # Generate analysis ID
        analysis_id = str(uuid.uuid4())
        
        try:
            # Save analysis record with "running" status
            await analysis_service.save_analysis(
                analysis_id=analysis_id,
                file_path=filename,
                file_hash=file_hash,
                analysis_type=analysis_type,
                results={
                    "file_size": file_size,
                    "analysis_source": source_metadata,
                } if 'file_size' in locals() else {"analysis_source": source_metadata},
                status="running",
                progress={"stage": "initializing", "progress": 0.0},
                uploaded_by=str(current_user.get("user_id", "system")),
            )
            
            # Run in background: on a queue worker, or as a task in this process
            import asyncio
            from siorf.durable_queue.jobs import binary_source
            from siorf.durable_queue.runtime import get_queue, launch

            job = {
                "analysis_id": analysis_id, "analysis_type": analysis_type, "profile": profile,
                "filename": filename, "file_hash": file_hash, "source_metadata": source_metadata,
            }
            stored, blob = ({}, None)
            if get_queue() is not None:
                stored, blob = binary_source(tmp_path, source_metadata, cleanup_temp_file)
            await launch(
                "binary", analysis_id,
                lambda: _run_analysis_background(
                    tmp_path=tmp_path, analysis_service=analysis_service,
                    cleanup_temp_file=cleanup_temp_file, **job),
                {**job, **stored}, blob=blob, owner_id=current_user.get("user_id"),
                spawn=asyncio.create_task,
            )
            
            return {
                "status": "success",
                "analysis_id": analysis_id,
                "progress": 0,
                "message": "Analysis started in background"
            }
        
        except Exception as e:
            # Update status to failed
            try:
                await analysis_service.update_analysis_status(
                    analysis_id,
                    "failed",
                    {"error": str(e), "progress": 0.0}
                )
            except:
                pass
            raise
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error analyzing binary: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("")
async def list_analyses(
    status: Optional[str] = Query(None, description="Filter by status"),
    analysis_type: Optional[str] = Query(None, description="Filter by analysis type"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    List all binary analyses with optional filtering.
    
    Args:
        status: Filter by status (running, completed, failed, paused)
        analysis_type: Filter by analysis type (static, dynamic, comprehensive)
        limit: Maximum number of results
        offset: Offset for pagination
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        List of analyses
    """
    try:
        analyses = await analysis_service.list_analyses(
            status=status,
            analysis_type=analysis_type,
            limit=limit,
            offset=offset,
            uploaded_by=None if _is_admin(current_user) else str(current_user.get("user_id") or ""),
            include_unowned=True,
        )

        return {
            "items": analyses,
            "total": len(analyses),
            "limit": limit,
            "offset": offset,
            "has_more": len(analyses) >= limit
        }
    except Exception as e:
        logger.error(f"Error listing analyses: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# Static paths must be registered before /{analysis_id}, which would otherwise capture them.
@router.get("/statistics")
async def get_global_statistics(
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get global binary analysis statistics across every analysis the caller can see."""
    try:
        is_admin = _is_admin(current_user)
        all_analyses = await analysis_service.list_analyses(
            limit=10000,
            uploaded_by=None if is_admin else current_user.get("user_id"),
        )

        statistics = {
            "total_analyses": len(all_analyses),
            "by_status": {},
            "by_type": {},
            "by_format": {},
            "total_vulnerabilities": 0,
            "total_functions": 0,
            "total_instructions": 0,
            "total_file_size": 0,
        }

        for analysis in all_analyses:
            status = analysis.get("status", "unknown")
            analysis_type = analysis.get("analysis_type", "unknown")

            statistics["by_status"][status] = statistics["by_status"].get(status, 0) + 1
            statistics["by_type"][analysis_type] = statistics["by_type"].get(analysis_type, 0) + 1

            results = analysis.get("results")
            if not isinstance(results, dict):
                results = {}

            fmt = _resolve_analysis_format(results, results.get("binary_info") if isinstance(results.get("binary_info"), dict) else {})
            statistics["by_format"][fmt] = statistics["by_format"].get(fmt, 0) + 1

            # Rows missing a results payload (still queued/failed before anything was
            # recovered) correctly contribute 0 here rather than raising.
            try:
                payload = _analysis_statistics_payload(results)
                statistics["total_vulnerabilities"] += int(payload["static_analysis"].get("vulnerabilities_count") or 0)
                statistics["total_functions"] += int(payload["static_analysis"].get("functions_count") or 0)
                statistics["total_instructions"] += int(payload["static_analysis"].get("instructions_count") or 0)
            except Exception:
                pass

            try:
                statistics["total_file_size"] += int(analysis.get("file_size") or 0)
            except (TypeError, ValueError):
                pass

        return statistics

    except Exception as e:
        logger.error(f"Error getting global statistics: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}")
async def get_analysis_results(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    Get analysis results.
    
    Args:
        analysis_id: Analysis ID
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        Analysis results
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)

        results = analysis.get("results", {})
        if not isinstance(results, dict):
            results = {}
        binary_info = results.get("binary_info", {})
        if not isinstance(binary_info, dict):
            binary_info = {}
        results["static_analysis"] = _normalized_static_results(results)
        applicability = _build_analysis_applicability(results)
        binary_info["analysis_applicability"] = applicability
        binary_info["format"] = applicability["format"]
        results["binary_info"] = binary_info
        analysis["results"] = results
        analysis["format"] = applicability["format"]
        analysis["analysis_applicability"] = applicability
        analysis["analysis_summary_message"] = applicability["summary"]
        analysis["analysis_coverage"] = _build_analysis_coverage(results)

        return analysis
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/{analysis_id}")
async def delete_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_DELETE))
) -> Dict[str, Any]:
    """
    Delete binary analysis.
    
    Args:
        analysis_id: Analysis ID
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        Success message
    """
    try:
        # Check if analysis exists
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        await analysis_service.delete_analysis(analysis_id)
        
        return {"status": "success", "message": f"Analysis {analysis_id} deleted"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/clone", dependencies=[Depends(require_entitlement("binary"))])
async def clone_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """
    Clone an existing analysis.
    
    Args:
        analysis_id: Analysis ID to clone
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        New analysis ID
    """
    try:
        original = await analysis_service.get_analysis(analysis_id)
        if not original:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(original, current_user)

        new_analysis_id = str(uuid.uuid4())
        # Re-normalize file_size from results payload (metadata / binary_info) for cloned row
        cloned_results = analysis_service._normalize_results_file_size(
            dict(original.get("results") or {})
        )

        await analysis_service.save_analysis(
            analysis_id=new_analysis_id,
            file_path=original["file_path"],
            file_hash=original["file_hash"],
            analysis_type=original["analysis_type"],
            results=cloned_results,
            status="completed",
            progress=original.get("progress") or {"stage": "completed", "progress": 1.0},
            uploaded_by=str(current_user.get("user_id", "system")),
        )
        
        return {
            "status": "success",
            "original_analysis_id": analysis_id,
            "new_analysis_id": new_analysis_id
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error cloning analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Analysis Operations
# ============================================================================

@router.post("/{analysis_id}/pause")
async def pause_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Pause a running analysis."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if analysis["status"] != "running":
            raise HTTPException(status_code=400, detail="Analysis is not running")
        
        await analysis_service.update_analysis_status(
            analysis_id,
            "paused",
            {"paused_at": time.time()}
        )
        
        return {"status": "success", "message": f"Analysis {analysis_id} paused"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error pausing analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/resume")
async def resume_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Resume a paused analysis."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if analysis["status"] != "paused":
            raise HTTPException(status_code=400, detail="Analysis is not paused")
        
        await analysis_service.update_analysis_status(
            analysis_id,
            "running",
            {"resumed_at": time.time()}
        )
        
        return {"status": "success", "message": f"Analysis {analysis_id} resumed"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error resuming analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/status")
async def get_analysis_status(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get analysis status and progress."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        progress = analysis.get("progress", {})
        progress_value = progress.get("progress", 0)
        if isinstance(progress_value, (int, float)):
            percentage = int(progress_value * 100)
        else:
            percentage = 0
        
        # If status is completed, set percentage to 100
        if analysis.get("status") == "completed":
            percentage = 100
        
        return {
            "analysis_id": analysis_id,
            "status": analysis["status"],
            "progress": progress,
            "percentage": percentage,
            "stage": progress.get("stage", "unknown"),
            "created_at": analysis["created_at"],
            "updated_at": analysis["updated_at"]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting analysis status {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/progress")
async def get_analysis_progress(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    Get detailed analysis progress information.
    
    Returns:
        - analysis_id: Analysis ID
        - status: Current status (running, completed, failed, paused)
        - percentage: Progress percentage (0-100)
        - stage: Current stage description
        - stage_message: Human-readable message about current stage
        - progress_details: Detailed progress information
        - statistics: Analysis statistics (functions, vulnerabilities, etc.)
    """
    import asyncio
    from siorf.config import get_config
    
    async def _get_progress():
        try:
            # Use lightweight method that doesn't load full results JSON
            analysis = await analysis_service.get_analysis_progress_only(analysis_id)
            if not analysis:
                raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
            _authorize_analysis_owner(analysis, current_user)

            status = analysis.get("status", "unknown")
            progress = analysis.get("progress") or {}  # Handle None case
            
            # Get pre-calculated statistics from lightweight query (no need to load full results)
            # Statistics are stored separately when saving analysis, so we don't need to load 100MB+ JSON
            statistics = analysis.get("statistics") or {}
            if not isinstance(statistics, dict):
                statistics = {}
            
            # Calculate percentage
            progress_value = progress.get("progress", 0) if isinstance(progress, dict) else 0
            if isinstance(progress_value, (int, float)):
                percentage = int(progress_value * 100)
            else:
                percentage = 0
            
            # Get current stage
            stage = progress.get("stage", "unknown") if isinstance(progress, dict) else "unknown"
            
            # Create human-readable stage messages
            stage_messages = {
                "initializing": "Initializing analysis...",
                "loading_binary": "Loading binary file...",
                "parsing_headers": "Parsing binary headers...",
                "extracting_sections": "Extracting sections...",
                "analyzing_functions": "Analyzing functions...",
                "building_cfg": "Building control flow graph...",
                "disassembling": "Disassembling code...",
                "detecting_vulnerabilities": "Detecting vulnerabilities...",
                "analyzing_imports": "Analyzing imports...",
                "analyzing_exports": "Analyzing exports...",
                "extracting_strings": "Extracting strings...",
                "finding_rop_gadgets": "Finding ROP gadgets...",
                "dynamic_analysis": "Running dynamic analysis...",
                "completed": "Analysis completed",
                "failed": "Analysis failed",
                "paused": "Analysis paused",
                "unknown": "Processing..."
            }
            
            stage_message = stage_messages.get(stage, f"Processing: {stage}")
            
            # If status is completed, set percentage to 100
            if status == "completed":
                percentage = 100
                stage = "completed"
                stage_message = "Analysis completed successfully"
            elif status == "failed":
                percentage = 0
                stage_message = f"Analysis failed: {progress.get('error', 'Unknown error') if isinstance(progress, dict) else 'Unknown error'}"
            elif status == "paused":
                stage_message = "Analysis paused"
            
            # Build progress details
            progress_details = {
                "stage": stage,
                "progress": progress_value,
                "percentage": percentage,
                "message": stage_message,
                "timestamp": analysis.get("updated_at", time.time())
            }
            
            return {
                "analysis_id": analysis_id,
                "status": status,
                "percentage": percentage,
                "stage": stage,
                "stage_message": stage_message,
                "progress_details": progress_details,
                "statistics": statistics,
                "created_at": analysis.get("created_at"),
                "updated_at": analysis.get("updated_at")
            }
        except HTTPException:
            raise
        except Exception as e:
            # Check if it's a database timeout/connection error
            error_str = str(e).lower()
            if "timeout" in error_str or "statement timeout" in error_str or "canceling statement" in error_str:
                logger.warning(f"Database timeout getting analysis progress {analysis_id}: {e}")
                raise HTTPException(
                    status_code=504,
                    detail="Database query timed out. The analysis may have very large results. Please try again."
                )
            logger.error(f"Error getting analysis progress {analysis_id}: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=str(e))
    
    try:
        # Use a reasonable timeout (10 seconds) since we now use lightweight queries
        # The lightweight get_analysis_progress_only should be fast, and statistics
        # have their own 2s timeout
        config = get_config()
        progress_timeout = config.get("timeouts.progress", 10.0)
        return await asyncio.wait_for(_get_progress(), timeout=progress_timeout)
    except asyncio.TimeoutError:
        logger.warning(f"Progress endpoint timeout for {analysis_id}")
        raise HTTPException(
            status_code=504,
            detail="Progress request timed out. Please try again."
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in progress endpoint {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")


@router.get("/{analysis_id}/progress/summary")
async def get_analysis_progress_summary(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    Get simplified progress summary for UI display.
    
    Returns a simple format with:
    - percentage: 0-100
    - message: What's currently happening
    - status: running/completed/failed/paused
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        status = analysis.get("status", "unknown")
        progress = analysis.get("progress", {})
        
        # Calculate percentage
        progress_value = progress.get("progress", 0)
        if isinstance(progress_value, (int, float)):
            percentage = int(progress_value * 100)
        else:
            percentage = 0
        
        # Get stage and create message
        stage = progress.get("stage", "unknown")
        
        stage_messages = {
            "initializing": "Initializing analysis...",
            "loading_binary": "Loading binary file...",
            "parsing_headers": "Parsing binary headers...",
            "extracting_sections": "Extracting sections...",
            "analyzing_functions": "Analyzing functions...",
            "building_cfg": "Building control flow graph...",
            "disassembling": "Disassembling code...",
            "detecting_vulnerabilities": "Detecting vulnerabilities...",
            "analyzing_imports": "Analyzing imports...",
            "analyzing_exports": "Analyzing exports...",
            "extracting_strings": "Extracting strings...",
            "finding_rop_gadgets": "Finding ROP gadgets...",
            "dynamic_analysis": "Running dynamic analysis...",
            "completed": "Analysis completed",
            "failed": "Analysis failed",
            "paused": "Analysis paused",
            "unknown": "Processing..."
        }
        
        message = stage_messages.get(stage, f"Processing: {stage}")
        
        # Override for status
        if status == "completed":
            percentage = 100
            message = "Analysis completed successfully"
        elif status == "failed":
            error_msg = progress.get("error", "Unknown error")
            message = f"Analysis failed: {error_msg}"
        elif status == "paused":
            message = "Analysis paused"
        
        return {
            "analysis_id": analysis_id,
            "percentage": percentage,
            "message": message,
            "status": status,
            "stage": stage
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting progress summary {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Static Analysis
# ============================================================================

@router.post("/{analysis_id}/static-evidence", status_code=201, dependencies=[
    Depends(rate_gate), Depends(require_permission(Permission.SCANS_READ)),
])
async def publish_static_evidence(
    analysis_id: str,
    workspace_id: str = WS,
    user=W_EV,
    db=DB,
    svc: CampaignService = Svc,
    corr: str = Corr,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
):
    ws = await _scope(user, workspace_id, db)
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    _authorize_analysis_owner(analysis, user)
    if not analysis.get("uploaded_by") and not _is_admin(user):
        raise HTTPException(status_code=403, detail="Publishing legacy analysis requires administrator access")
    results = analysis.get("results")
    if analysis.get("status") != "completed" or not isinstance(results, dict) or not _normalized_binary_info(results):
        raise HTTPException(status_code=409, detail="Completed parsed binary results are required")
    binary = _normalized_binary_info(results)
    file_hash = analysis.get("file_hash")
    size = analysis_service._effective_file_size_from_results(results)
    architecture = binary.get("architecture")
    report = {
        "schema_version": 1,
        "source": "binary-analysis",
        "analysis_id": analysis_id,
        "format": _resolve_analysis_format(results, binary)[:64],
        "architecture": architecture[:64] if isinstance(architecture, str) else None,
        "file_size": size if isinstance(size, int) and size > 0 else None,
        "source_sha256": file_hash.lower() if isinstance(file_hash, str) and re.fullmatch(r"[0-9a-fA-F]{64}", file_hash) else None,
    }
    content = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    artifact = await _guard(svc.store_artifact)(
        ws, A(user), "binary-static-summary.json", "scan_output", content, "application/json",
        collection={"source": "binary-analysis", "method": "stored-static-metadata"},
        corr=corr,
    )
    return {"evidence_id": artifact["artifact_id"], "sha256": hashlib.sha256(content).hexdigest(), "summary": report}


@router.get("/{analysis_id}/static")
async def get_static_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get static analysis results."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        binary_info = results.get("binary_info") or {}
        if not isinstance(binary_info, dict):
            binary_info = {}
        static_results = _normalized_static_results(results)
        applicability = _build_analysis_applicability(results)
        
        sections = binary_info.get("sections", [])
        if isinstance(sections, dict):
            sections = list(sections.values())
            
        imports_raw = binary_info.get("imports", [])
        if isinstance(imports_raw, dict):
            imports_raw = list(imports_raw.values())
        static_imports_extra = static_results.get("imports", [])
        if not isinstance(static_imports_extra, list):
            static_imports_extra = []
        imports_merged: List[Any] = []
        if isinstance(imports_raw, list):
            imports_merged.extend(imports_raw)
        imports_merged.extend(static_imports_extra)
        meta = binary_info.get("metadata") if isinstance(binary_info.get("metadata"), dict) else {}
        imports = BinaryAnalysisService.normalize_imports_for_api(imports_merged, meta)

        # Format file_info from binary_info (file_size: prefer top-level / metadata when binary_info omits it)
        eff_sz = analysis_service._effective_file_size_from_results(results)
        file_info = {
            "format": applicability["format"],
            "architecture": binary_info.get("architecture", "unknown"),
            "entry_point": binary_info.get("entry_point", 0),
            "base_address": binary_info.get("base_address", 0),
            "file_size": eff_sz or binary_info.get("file_size", 0),
        }
        
        # Ensure all required fields exist
        return {
            "analysis_id": analysis_id,
            "profile": results.get("profile", "deep"),
            "file_info": file_info,
            "sections": sections if isinstance(sections, list) else [],
            "imports": imports if isinstance(imports, list) else [],
            "functions": static_results.get("functions", []),
            "cfg": static_results.get("cfg", {}),
            "vulnerabilities": static_results.get("vulnerabilities", []),
            "rop_gadgets": static_results.get("rop_gadgets", []),
            "instructions": static_results.get("instructions", []),
            "analysis_mode": static_results.get("analysis_mode", "full"),
            "static_analysis_note": static_results.get("static_analysis_note"),
            "posture": static_results.get("posture", {}),
            "taint_flows": static_results.get("taint_flows", []),
            "recursive_artifacts": results.get("recursive_artifacts", []),
            "correlation": results.get("correlation", {}),
            "analysis_flow": results.get("analysis_flow"),
            "capabilities": binary_info.get("capabilities", []),
            "indicators": binary_info.get("indicators", []),
            "urls": binary_info.get("urls", []),
            "secrets": binary_info.get("secrets", []),
            "binary_info": {
                **binary_info,
                "analysis_applicability": applicability,
                "format": applicability["format"],
                "imports": imports,
            },
            "metadata": binary_info.get("metadata", {}),
            "resources": binary_info.get("resources", {}),
            "analysis_applicability": applicability,
            "summary_message": applicability["summary"],
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting static analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/functions")
async def get_functions(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get discovered functions from analysis."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        static_results = _normalized_static_results(results)
        applicability = _build_analysis_applicability(results)
        functions = static_results.get("functions", [])
        instructions = static_results.get("instructions", [])
        binary_info = results.get("binary_info") or {}
        
        # Ensure functions is a list
        if not isinstance(functions, list):
            functions = []

        if (not isinstance(instructions, list) or not instructions) and applicability.get("supports_functions", True):
            try:
                instructions = await _recover_instructions_from_analysis_source(
                    results,
                    file_service,
                    limit=5000,
                )
            except Exception as exc:
                logger.warning(f"Failed to regenerate instructions for function recovery on demand for {analysis_id}: {exc}")
                instructions = []
        
        if not functions and isinstance(instructions, list) and instructions:
            try:
                from siorf.binary_analysis.models import Instruction
                from siorf.binary_analysis.static_analyzer.function_analyzer import FunctionAnalyzer

                applicability = _build_analysis_applicability(results)
                flow = results.get("analysis_flow") if isinstance(results.get("analysis_flow"), dict) else {}
                architecture = str(
                    binary_info.get("architecture")
                    or results.get("architecture")
                    or flow.get("declared_architecture")
                    or "generic"
                )
                if not applicability.get("supports_functions", True):
                    return {
                        "analysis_id": analysis_id,
                        "functions": [],
                        "count": 0,
                        "applicable": False,
                        "message": _build_not_applicable_message(applicability, "Function recovery"),
                    }
                analyzer = FunctionAnalyzer(architecture=architecture)
                instruction_models: List[Instruction] = []
                for inst in instructions:
                    if not isinstance(inst, dict):
                        continue
                    try:
                        addr = int(inst.get("address", 0) or 0)
                        ibytes = _instruction_bytes_from_stored(inst.get("bytes"))
                        mnemonic = str(inst.get("mnemonic", ""))
                        operands = inst.get("operands", [])
                        if not isinstance(operands, list):
                            operands = [str(operands)] if operands else []
                        length = int(inst.get("length", 0) or 0)
                        if length <= 0 and ibytes:
                            length = len(ibytes)
                        prefixes = inst.get("prefixes", [])
                        if not isinstance(prefixes, list):
                            prefixes = []
                        instruction_models.append(
                            Instruction(
                                address=addr,
                                bytes=ibytes,
                                mnemonic=mnemonic,
                                operands=operands,
                                length=length,
                                prefixes=prefixes,
                            )
                        )
                    except (TypeError, ValueError):
                        continue
                inferred_functions = analyzer.find_functions(instruction_models)
                functions = [f.__dict__ for f in inferred_functions]
            except Exception as exc:
                logger.warning(f"Failed to infer functions on demand for {analysis_id}: {exc}")
        
        # Ensure functions have required fields
        formatted_functions = []
        for func in functions:
            if isinstance(func, dict):
                try:
                    # Safely convert address to int
                    address = func.get("address", 0)
                    if isinstance(address, str):
                        address = int(address, 16) if address.startswith("0x") else int(address)
                    elif address is None:
                        address = 0
                    else:
                        address = int(address)
                    
                    # Safely convert size to int
                    size = func.get("size", 0)
                    if isinstance(size, str):
                        size = int(size, 16) if size.startswith("0x") else int(size)
                    elif size is None:
                        size = 0
                    else:
                        size = int(size)
                    
                    # Safely convert stack_frame_size to int
                    stack_frame_size = func.get("stack_frame_size", 0)
                    if isinstance(stack_frame_size, str):
                        stack_frame_size = int(stack_frame_size, 16) if stack_frame_size.startswith("0x") else int(stack_frame_size)
                    elif stack_frame_size is None:
                        stack_frame_size = 0
                    else:
                        stack_frame_size = int(stack_frame_size)
                    
                    formatted_functions.append({
                        "name": func.get("name", "<unnamed>"),
                        "address": address,
                        "size": size,
                        "calling_convention": func.get("calling_convention", "unknown"),
                        "parameters": func.get("parameters", []) if isinstance(func.get("parameters"), list) else [],
                        "local_vars": func.get("local_vars", []) if isinstance(func.get("local_vars"), list) else [],
                        "stack_frame_size": stack_frame_size
                    })
                except (ValueError, TypeError) as e:
                    # Skip invalid function entries
                    logger.warning(f"Skipping invalid function entry: {e}")
                    continue
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "functions": formatted_functions,
            "count": len(formatted_functions),
            "applicable": applicability.get("supports_functions", True),
            "message": None if applicability.get("supports_functions", True) else _build_not_applicable_message(applicability, "Function recovery"),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting functions {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/cfg")
async def get_cfg(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get Control Flow Graph."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        # Return partial data even if analysis is still running
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        static_results = _normalized_static_results(results)
        applicability = _build_analysis_applicability(results)
        cfg = static_results.get("cfg") or {}
        if not isinstance(cfg, dict):
            cfg = {}

        if not applicability.get("supports_cfg", True):
            return {
                "analysis_id": analysis_id,
                "nodes": [],
                "edges": [],
                "basic_blocks": 0,
                "edge_count": 0,
                "applicable": False,
                "message": _build_not_applicable_message(applicability, "CFG"),
            }

        if static_results.get("analysis_mode") == "metadata_only":
            return {
                "analysis_id": analysis_id,
                "nodes": [],
                "edges": [],
                "basic_blocks": 0,
                "edge_count": 0,
                "applicable": False,
                "message": static_results.get("cfg_note")
                or static_results.get("static_analysis_note")
                or _build_not_applicable_message(applicability, "CFG"),
            }

        functions = static_results.get("functions", [])
        if not isinstance(functions, list):
            functions = []
        if not functions:
            return {
                "analysis_id": analysis_id,
                "nodes": [],
                "edges": [],
                "basic_blocks": 0,
                "edge_count": 0,
                "applicable": False,
                "message": static_results.get("cfg_note")
                or "CFG is not available because no valid functions were recovered from executable sections.",
            }
        
        # Ensure frontend expected arrays exist to avoid .length read crashes
        if "nodes" not in cfg:
            cfg["nodes"] = []
        if "edges" not in cfg:
            cfg["edges"] = []

        # Return CFG directly for frontend
        # Build proper nodes and edges from basic_blocks if needed
        nodes = cfg.get("nodes", [])
        edges = cfg.get("edges", [])
        
        # If nodes/edges are not in expected format, build them
        if not isinstance(nodes, list):
            nodes = []
        if not isinstance(edges, list):
            edges = []
        
        return {
            "analysis_id": analysis_id,
            "nodes": nodes,
            "edges": edges,
            "basic_blocks": cfg.get("basic_blocks", len(nodes)),
            "edge_count": len(edges),
            "applicable": True,
            "message": None,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting CFG {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/vulnerabilities")
async def get_vulnerabilities(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get discovered vulnerabilities."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        static_results = results.get("static_analysis") or {}
        if not isinstance(static_results, dict):
            static_results = {}
        vulnerabilities = _recover_vulnerabilities(results)
        
        # Ensure vulnerabilities is a list
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []
        
        # Ensure vulnerabilities have required fields
        formatted_vulnerabilities = []
        for vuln in vulnerabilities:
            if isinstance(vuln, dict):
                try:
                    # Safely convert address to int
                    address = vuln.get("address", 0)
                    if isinstance(address, str):
                        address = int(address, 16) if address.startswith("0x") else int(address)
                    elif address is None:
                        address = 0
                    else:
                        address = int(address)
                    
                    evidence = vuln.get("evidence", {})
                    formatted_vulnerabilities.append({
                        "type": str(vuln.get("type", "unknown")),
                        "severity": str(vuln.get("severity", "medium")),
                        "address": address,
                        "description": str(vuln.get("description", "")),
                        "evidence": json.dumps(evidence, default=str) if isinstance(evidence, (dict, list)) else str(evidence or ""),
                        "cwe_id": vuln.get("cwe_id") or (evidence.get("cwe") if isinstance(evidence, dict) else None),
                        "recommendation": str(vuln.get("recommendation", "") or (evidence.get("recommendation", "") if isinstance(evidence, dict) else "")),
                        "verification": infer_vulnerability_verification(vuln),
                        "confidence_tier": str(vuln.get("confidence_tier") or "needs_review"),
                    })
                except (ValueError, TypeError) as e:
                    # Skip invalid vulnerability entries
                    logger.warning(f"Skipping invalid vulnerability entry: {e}")
                    continue

        # The full list (including suppressed signals) is returned so list
        # indices stay stable for other views; clients filter on confidence_tier.
        tier_counts = Counter(v["confidence_tier"] for v in formatted_vulnerabilities)
        return {
            "analysis_id": analysis_id,
            "vulnerabilities": formatted_vulnerabilities,
            "count": len(formatted_vulnerabilities),
            "tier_counts": {
                "confirmed": tier_counts.get("confirmed", 0),
                "needs_review": tier_counts.get("needs_review", 0),
                "suppressed": tier_counts.get("suppressed", 0),
            },
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting vulnerabilities {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/sandbox-fuzz", dependencies=[Depends(require_entitlement("binary"))])
async def start_sandbox_fuzz(
    analysis_id: str,
    request: SandboxFuzzRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    file_service: FileService = Depends(get_file_service),
) -> Dict[str, Any]:
    """
    Run the uploaded Linux ELF for real in the hardened container sandbox:
    AFL++ (QEMU mode) feeds it inputs, and every crashing input is replayed
    twice under gdb. Reproduced crashes become confirmed findings.
    """
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    _authorize_analysis_owner(analysis, current_user)

    status = await asyncio.to_thread(sandbox_status, _sandbox_config())
    if not status.get("available"):
        raise HTTPException(status_code=503, detail=f"Sandbox unavailable: {status.get('reason')}")
    binary_path = _stored_artifact_path(analysis, file_service)
    if not binary_path:
        raise HTTPException(status_code=409, detail="The uploaded binary is no longer stored on the server; re-upload it")
    support = await asyncio.to_thread(elf_support, binary_path)
    if not support.get("supported"):
        raise HTTPException(status_code=400, detail=f"Sandbox cannot run this file: {support.get('reason')}")
    existing = (analysis.get("results") or {}).get("sandbox_dynamic") or {}
    if _sandbox_state_is_live(existing):
        raise HTTPException(status_code=409, detail="A sandbox run is already in progress for this analysis")

    for seed in request.seeds_b64 or []:
        try:
            base64.b64decode(seed, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Invalid base64 seed: {exc}") from exc

    results = dict(analysis.get("results") or {})
    results["sandbox_dynamic"] = {
        "status": "running", "started_at": time.time(), "duration_seconds": request.duration_seconds,
        "input_mode": request.input_mode, "crashes": [],
    }
    await analysis_service.save_analysis(
        analysis_id=analysis_id, file_path=analysis.get("file_path") or "",
        file_hash=analysis.get("file_hash") or "",
        analysis_type=analysis.get("analysis_type") or "comprehensive", results=results,
        status=analysis.get("status") or "completed", progress=analysis.get("progress") or {},
    )
    from siorf.durable_queue.authz import actor
    from siorf.durable_queue.runtime import launch

    await launch(
        "binary_sandbox", analysis_id,
        lambda: _run_sandbox_job(analysis_id, request, analysis_service, binary_path),
        {"analysis_id": analysis_id, "request": request.model_dump(), "binary_path": binary_path,
         "who": actor(current_user, Permission.SCANS_CREATE.value)},
        owner_id=current_user.get("user_id"), spawn=asyncio.create_task,
    )
    return {"analysis_id": analysis_id, "status": "running", "duration_seconds": request.duration_seconds}


@router.get("/{analysis_id}/sandbox-fuzz")
async def get_sandbox_fuzz(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ)),
) -> Dict[str, Any]:
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    _authorize_analysis_owner(analysis, current_user)
    state = dict((analysis.get("results") or {}).get("sandbox_dynamic") or {"status": "not_run", "crashes": []})
    if state.get("status") == "running" and not _sandbox_state_is_live(state):
        state["status"] = "interrupted"
        state["reason"] = "The run did not finish (server restart or crash); start it again."
    return {"analysis_id": analysis_id, **state}


def _sandbox_state_is_live(state: Dict[str, Any]) -> bool:
    """A 'running' marker counts only while within its time budget (+ replay margin)."""
    if state.get("status") != "running":
        return False
    started = float(state.get("started_at") or 0)
    budget = int(state.get("duration_seconds") or 0) + 1800
    return time.time() - started < budget


@router.get("/{analysis_id}/rop-gadgets")
async def get_rop_gadgets(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get ROP gadgets."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        rop_gadgets = _canonical_rop_gadgets(results)
        
        # Ensure rop_gadgets is a list
        if not isinstance(rop_gadgets, list):
            rop_gadgets = []
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "rop_gadgets": rop_gadgets,
            "count": len(rop_gadgets)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting ROP gadgets {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Dynamic Analysis
# ============================================================================

@router.get("/{analysis_id}/dynamic")
async def get_dynamic_analysis(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get dynamic analysis results."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        applicability = _build_analysis_applicability(results)
        if not applicability.get("supports_dynamic_emulation", True):
            return {
                "analysis_id": analysis_id,
                "memory_map": [],
                "execution_trace": [],
                "crashes": [],
                "coverage": {},
                "trace": [],
                "applicable": False,
                "message": _build_not_applicable_message(applicability, "Dynamic emulation"),
            }
        dynamic_results = results.get("dynamic_analysis") or {}
        if not isinstance(dynamic_results, dict):
            dynamic_results = {}
        
        # Return properly formatted dynamic analysis for frontend
        if not isinstance(dynamic_results, dict):
            dynamic_results = {}
        
        formatted_memory_map = _build_fallback_memory_map(results)
        
        # Ensure all fields are proper types
        execution_trace = dynamic_results.get("execution_trace", [])
        if not isinstance(execution_trace, list):
            execution_trace = []
        
        crashes = dynamic_results.get("crashes", [])
        if not isinstance(crashes, list):
            crashes = []
        
        coverage = dynamic_results.get("coverage", {})
        if not isinstance(coverage, dict):
            coverage = {}
        
        trace = dynamic_results.get("trace", [])
        if not isinstance(trace, list):
            trace = []
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "memory_map": formatted_memory_map,
            "execution_trace": execution_trace,
            "crashes": crashes,
            "coverage": coverage,
            "trace": trace,
            "applicable": True,
            "message": None,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting dynamic analysis {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/trace")
async def get_execution_trace(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get execution trace."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        dynamic_results = results.get("dynamic_analysis") or {}
        if not isinstance(dynamic_results, dict):
            dynamic_results = {}
        trace = dynamic_results.get("trace", [])
        
        # Ensure trace is a list
        if not isinstance(trace, list):
            trace = []
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "trace": trace,
            "count": len(trace)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting execution trace {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/memory")
async def get_memory_map(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get memory map."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        applicability = _build_analysis_applicability(results)
        if not applicability.get("supports_dynamic_emulation", True):
            return {
                "analysis_id": analysis_id,
                "memory": {
                    "regions": [],
                    "mapped_regions": 0,
                },
                "applicable": False,
                "message": _build_not_applicable_message(applicability, "Memory map"),
            }
        dynamic_results = results.get("dynamic_analysis") or {}
        if not isinstance(dynamic_results, dict):
            dynamic_results = {}
        memory_regions = _build_fallback_memory_map(results)
        memory = dynamic_results.get("memory", {})
        if not isinstance(memory, dict):
            memory = {}
        memory = {
            **memory,
            "regions": memory_regions,
            "mapped_regions": len(memory_regions),
        }
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "memory": memory,
            "applicable": True,
            "message": None,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting memory map {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Disassembly
# ============================================================================

@router.get("/{analysis_id}/disassembly")
async def get_disassembly(
    analysis_id: str,
    address: Optional[int] = Query(None, description="Optional instruction address to jump to"),
    limit: int = Query(1000, ge=1, le=10000),
    offset: Optional[int] = Query(None, ge=0, description="Page offset; omit with address to start at it"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get disassembly results."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        # Return partial data even if analysis is still running
        results = analysis.get("results", {})
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])
        applicability = _build_analysis_applicability(results if isinstance(results, dict) else {})
        
        # Ensure instructions is a list
        if not isinstance(instructions, list):
            instructions = []

        if not instructions and applicability.get("supports_disassembly", True):
            try:
                recovered = await _recover_instructions_from_analysis_source(
                    results,
                    file_service,
                    address=address,
                    limit=limit + (offset or 0),
                )
                if recovered:
                    instructions = recovered
            except Exception as exc:
                logger.warning(f"Failed to regenerate disassembly on demand for {analysis_id}: {exc}")
        
        # Format instructions properly for frontend
        formatted_instructions = []
        requested_address = address

        for inst in instructions:
            if isinstance(inst, dict):
                # Ensure address is a number (handle hex strings or None)
                instruction_address = inst.get("address")
                if isinstance(instruction_address, str):
                    try:
                        instruction_address = int(instruction_address, 16) if instruction_address.startswith("0x") else int(instruction_address)
                    except (ValueError, TypeError):
                        instruction_address = 0
                elif instruction_address is None:
                    instruction_address = 0
                elif not isinstance(instruction_address, (int, float)):
                    try:
                        instruction_address = int(instruction_address)
                    except (ValueError, TypeError):
                        instruction_address = 0
                
                # Ensure bytes is a hex string
                bytes_str = inst.get("bytes", "")
                if isinstance(bytes_str, bytes):
                    bytes_str = bytes_str.hex()
                elif not isinstance(bytes_str, str):
                    bytes_str = ""
                
                # Ensure operands is a list
                operands = inst.get("operands", [])
                if not isinstance(operands, list):
                    operands = [str(operands)] if operands else []
                
                formatted_instructions.append({
                    "address": int(instruction_address),
                    "bytes": bytes_str,
                    "mnemonic": str(inst.get("mnemonic", "")),
                    "operands": operands,
                    "length": int(inst.get("length", 0))
                })
        
        if offset is None and requested_address is not None and formatted_instructions:
            target_index = next(
                (index for index, inst in enumerate(formatted_instructions) if inst.get("address") == requested_address),
                None
            )
            if target_index is not None:
                offset = max(0, target_index)
        offset = offset or 0

        # Paginate
        total = len(formatted_instructions)
        paginated = formatted_instructions[offset:offset + limit]
        has_more = (offset + limit) < total

        response_message: Optional[str] = None
        if not applicability.get("supports_disassembly", True):
            response_message = str(applicability.get("summary") or "")
        elif total == 0 and str(analysis.get("status") or "").lower() == "completed":
            response_message = (
                "No instructions are stored for this analysis. On-demand recovery was attempted from the uploaded file "
                "(for APKs, the primary embedded .so from native_disassembly_source). If this stays empty, re-run a "
                "comprehensive or static analysis."
            )

        return {
            "items": paginated,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "analysis_applicability": applicability,
            "message": response_message,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting disassembly {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/instructions")
async def get_instructions(
    analysis_id: str,
    limit: int = Query(1000, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get instructions list."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        # Return partial data even if analysis is still running
        results = analysis.get("results", {})
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])
        
        # Ensure instructions is a list
        if not isinstance(instructions, list):
            instructions = []
        
        # Format instructions properly for frontend
        formatted_instructions = []
        for inst in instructions:
            if isinstance(inst, dict):
                # Ensure address is a number (handle hex strings or None)
                address = inst.get("address")
                if isinstance(address, str):
                    try:
                        address = int(address, 16) if address.startswith("0x") else int(address)
                    except (ValueError, TypeError):
                        address = 0
                elif address is None:
                    address = 0
                elif not isinstance(address, (int, float)):
                    try:
                        address = int(address)
                    except (ValueError, TypeError):
                        address = 0
                
                # Ensure bytes is a hex string
                bytes_str = inst.get("bytes", "")
                if isinstance(bytes_str, bytes):
                    bytes_str = bytes_str.hex()
                elif not isinstance(bytes_str, str):
                    bytes_str = ""
                
                # Ensure operands is a list
                operands = inst.get("operands", [])
                if not isinstance(operands, list):
                    operands = [str(operands)] if operands else []
                
                formatted_instructions.append({
                    "address": int(address),
                    "bytes": bytes_str,
                    "mnemonic": str(inst.get("mnemonic", "")),
                    "operands": operands,
                    "length": int(inst.get("length", 0))
                })
        
        # Paginate
        total = len(formatted_instructions)
        paginated = formatted_instructions[offset:offset + limit]
        has_more = (offset + limit) < total
        
        return {
            "items": paginated,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": has_more
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting instructions {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Exploit Development
# ============================================================================

@router.post("/{analysis_id}/exploit", dependencies=[Depends(require_entitlement("binary", charge=False))])
async def generate_exploit(
    analysis_id: str,
    body: ExploitGenerationRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """
    Generate exploit for a concrete vulnerability (type, address, evidence).

    Evidence must include parameters required by the exploit builder (e.g. offset and
    return_address for full stack-buffer chains; target_address/write_value for format string).
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)

        results_blob = analysis.get("results") or {}
        if not isinstance(results_blob, dict):
            results_blob = {}
        applicability = _build_analysis_applicability(results_blob)
        if not applicability.get("supports_executable_analysis", True):
            raise HTTPException(
                status_code=400,
                detail=_build_not_applicable_message(applicability, "Exploit generation"),
            )

        try:
            vulnerability = normalize_client_vulnerability(body.model_dump())
            vulnerability = _canonicalize_vulnerability_for_exploit(vulnerability, results_blob)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))

        # Exploit Builder must only run against a finding this analysis actually
        # produced, at "confirmed" confidence - not an arbitrary client-supplied
        # type/address/evidence tuple, and not a "needs_review"/"suppressed"
        # (indicator-only) finding. Resolve the client's claim against the
        # analysis's own stored findings (the same list GET /vulnerabilities
        # serves) and use ITS confidence_tier, never one trusted from the request.
        stored_findings = _recover_vulnerabilities(results_blob)
        matched_tier = _match_stored_finding_tier(vulnerability, stored_findings)
        if matched_tier is None:
            raise HTTPException(
                status_code=422,
                detail=(
                    "No stored finding on this analysis matches this vulnerability "
                    "(type/address/description). Exploit generation must target a "
                    "finding this analysis actually produced."
                ),
            )
        if matched_tier != "confirmed":
            raise HTTPException(
                status_code=422,
                detail=(
                    f"This finding is '{matched_tier}', not 'confirmed'. Exploit Builder "
                    "requires confirmed evidence - review the finding (reachability, "
                    "cross-references) before requesting exploit generation."
                ),
            )

        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)

        try:
            results = await engine.develop_exploit(vulnerability)
        finally:
            await engine.cleanup()

        if not results.get("success"):
            raise HTTPException(
                status_code=400,
                detail=results.get("error") or "Exploit generation failed",
            )

        exploit_id = str(uuid.uuid4())
        storage = build_storage_blob(True, vulnerability, results, None)
        await analysis_service.save_exploit(analysis_id, exploit_id, storage)

        return {
            "status": "success",
            "exploit_id": exploit_id,
            "exploit": results,
            "summary": flatten_exploit_row(
                {
                    "exploit_id": exploit_id,
                    "analysis_id": analysis_id,
                    "exploit_data": storage,
                    "created_at": time.time(),
                },
                analysis_id,
            ),
        }

    except HTTPException:
        raise
    except (ValueError, NotImplementedError, ShellcodeCapabilityUnavailable) as e:
        logger.warning(f"Exploit generation rejected: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Error generating exploit: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


class AndroidExploitRequest(BaseModel):
    type: str = Field(..., description="Android finding type/rule_id, e.g. android_exported_component")
    component: Optional[str] = Field(default=None, description="Fully-qualified component, when the finding targets one")


@router.post("/{analysis_id}/android-exploit", dependencies=[Depends(require_entitlement("binary", charge=False))])
async def generate_android_exploit(
    analysis_id: str,
    body: AndroidExploitRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
) -> Dict[str, Any]:
    """Generate a concrete, authorized-use Android PoC (adb / MITM / WebView) for an
    APK finding this analysis produced, and save it as an exploit record. Text only -
    nothing is executed here (the ADB runner acts against an authorized device separately)."""
    from siorf.binary_analysis.android_exploit import generate_android_poc, is_android_exploitable

    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    _authorize_analysis_owner(analysis, current_user)

    results_blob = analysis.get("results") or {}
    if not isinstance(results_blob, dict):
        results_blob = {}
    static = results_blob.get("static_analysis") if isinstance(results_blob.get("static_analysis"), dict) else {}
    findings = static.get("vulnerabilities") or []
    pkg = results_blob.get("package_name") or (results_blob.get("binary_info") or {}).get("package_name")

    want_type = body.type.strip().lower()
    match = None
    for f in findings:
        ev = f.get("evidence") or {}
        ftype = (f.get("type") or ev.get("rule_id") or "").lower()
        if ftype != want_type:
            continue
        if body.component and (ev.get("component") or "") != body.component:
            continue
        match = f
        break
    if match is None:
        raise HTTPException(status_code=422, detail="No matching Android finding on this analysis (type/component).")
    if not is_android_exploitable(match):
        raise HTTPException(status_code=422, detail=f"Finding {want_type} has no Android PoC.")

    try:
        poc = generate_android_poc(match, package=pkg)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    lines: List[str] = []
    if poc.get("commands"):
        lines.append("# adb commands (authorized device only):")
        lines.extend(poc["commands"])
    if poc.get("steps"):
        lines.append("# steps:")
        lines.extend(f"{i + 1}. {s}" for i, s in enumerate(poc["steps"]))
    lines.append(f"# requires: {poc.get('requires', '')}")
    poc_text = "\n".join(lines)

    vulnerability = {
        "type": f"android:{poc['technique']}", "address": 0,
        "severity": poc.get("severity", "medium"), "description": poc.get("note", ""),
    }
    engine_results = {
        "exploit": {"description": poc.get("note", "")},
        "poc": {"code": poc_text, "language": poc.get("poc_type", "shell"), "description": poc.get("note", "")},
    }
    exploit_id = str(uuid.uuid4())
    storage = build_storage_blob(True, vulnerability, engine_results, None)
    await analysis_service.save_exploit(analysis_id, exploit_id, storage)
    logger.info("Android PoC generated: analysis=%s type=%s by=%s", analysis_id, want_type, current_user.get("user_id"))
    return {
        "status": "success", "exploit_id": exploit_id, "poc": poc,
        "summary": flatten_exploit_row(
            {"exploit_id": exploit_id, "analysis_id": analysis_id, "exploit_data": storage, "created_at": time.time()},
            analysis_id,
        ),
    }


@router.get("/{analysis_id}/exploits")
async def list_exploits(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List all exploits for an analysis."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        exploits = await analysis_service.list_exploits(analysis_id)
        
        # Return array directly for frontend
        if not isinstance(exploits, list):
            exploits = []
        
        formatted_exploits = []
        for exploit in exploits:
            if isinstance(exploit, dict):
                formatted_exploits.append(flatten_exploit_row(exploit, analysis_id))
        
        return {
            "analysis_id": analysis_id,
            "exploits": formatted_exploits,
            "count": len(formatted_exploits)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error listing exploits {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/exploit/{exploit_id}")
async def get_exploit(
    analysis_id: str,
    exploit_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get specific exploit."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        exploit = await analysis_service.get_exploit(exploit_id)
        if not exploit:
            raise HTTPException(status_code=404, detail=f"Exploit {exploit_id} not found")
        
        if exploit["analysis_id"] != analysis_id:
            raise HTTPException(status_code=400, detail="Exploit does not belong to this analysis")

        return format_exploit_detail(exploit)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting exploit {exploit_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/poc")
async def get_poc(
    analysis_id: str,
    exploit_id: Optional[str] = Query(None, description="Specific exploit ID"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """
    Get PoC for analysis.
    
    Args:
        analysis_id: Analysis ID
        exploit_id: Optional specific exploit ID
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        PoC code
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if exploit_id:
            exploit = await analysis_service.get_exploit(exploit_id)
            if not exploit or exploit.get("analysis_id") != analysis_id:
                raise HTTPException(status_code=404, detail=f"Exploit {exploit_id} not found")

            poc = exploit.get("exploit_data", {}).get("poc", {})
            return {
                "analysis_id": analysis_id,
                "exploit_id": exploit_id,
                "poc": poc
            }
        else:
            # Get PoC from analysis results
            results = analysis.get("results", {})
            exploit_results = results.get("exploit_development", {})
            poc = exploit_results.get("poc", {})
            
            return {
                "analysis_id": analysis_id,
                "poc": poc
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting PoC {analysis_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Bulk Operations
# ============================================================================

@router.post("/bulk/delete")
async def bulk_delete_analyses(
    analysis_ids: List[str] = Body(..., description="List of analysis IDs to delete"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_DELETE))
) -> Dict[str, Any]:
    """Bulk delete analyses.

    Enforces the same per-analysis ownership check as the single DELETE
    endpoint before removing each row - without it, any caller holding the
    blanket SCANS_DELETE permission could delete another user's analyses in
    bulk even though single-delete already scopes that by owner.
    """
    try:
        deleted = []
        failed = []

        for analysis_id in analysis_ids:
            try:
                analysis = await analysis_service.get_analysis(analysis_id)
                if not analysis:
                    failed.append({"analysis_id": analysis_id, "error": "Analysis not found"})
                    continue
                _authorize_analysis_owner(analysis, current_user)
                await analysis_service.delete_analysis(analysis_id)
                deleted.append(analysis_id)
            except HTTPException as e:
                failed.append({"analysis_id": analysis_id, "error": str(e.detail)})
            except Exception as e:
                logger.error(f"Failed to delete {analysis_id}: {e}")
                failed.append({"analysis_id": analysis_id, "error": str(e)})
        
        return {
            "status": "success",
            "deleted": deleted,
            "failed": failed,
            "deleted_count": len(deleted),
            "failed_count": len(failed)
        }
    except Exception as e:
        logger.error(f"Error in bulk delete: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Fuzzing Operations
# ============================================================================

@router.post("/{analysis_id}/fuzz", dependencies=[Depends(require_entitlement("binary"))])
async def start_fuzzing(
    analysis_id: str,
    fuzz_config: Dict[str, Any] = Body(default={}, description="Fuzzing configuration"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    file_service: FileService = Depends(get_file_service),
) -> Dict[str, Any]:
    """
    Start fuzzing for binary analysis.
    
    Args:
        analysis_id: Analysis ID
        fuzz_config: Fuzzing configuration (strategy, max_iterations, etc.)
        analysis_service: Binary analysis service
        current_user: Current authenticated user
        
    Returns:
        Fuzzing job information
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)

        results_blob = analysis.get("results") or {}
        if not isinstance(results_blob, dict):
            results_blob = {}
        applicability = _build_analysis_applicability(results_blob)
        if not applicability.get("supports_dynamic_emulation", True):
            raise HTTPException(
                status_code=400,
                detail=_build_not_applicable_message(applicability, "Fuzzing"),
            )
        
        # Get file path from analysis
        file_path = _stored_artifact_path(analysis, file_service)
        if not file_path:
            raise HTTPException(status_code=409, detail="The uploaded binary is no longer stored on the server; re-upload it")
        
        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)
        
        # Extract fuzzing configuration
        try:
            max_iterations = int(fuzz_config.get("max_iterations", 1000))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="max_iterations must be an integer")
        max_iterations = max(1, min(max_iterations, MAX_FUZZ_ITERATIONS))
        strategy = fuzz_config.get("strategy", "random")
        
        # Start fuzzing
        fuzz_results = await engine.fuzz_binary(
            file_path,
            max_iterations=max_iterations,
            strategy=strategy,
            original_filename=analysis.get("file_path") or "",
        )
        
        # Save fuzzing results
        fuzz_id = str(uuid.uuid4())
        await analysis_service.save_fuzzing_results(analysis_id, fuzz_id, fuzz_results)
        
        await engine.cleanup()
        
        return {
            "status": "success",
            "fuzz_id": fuzz_id,
            "analysis_id": analysis_id,
            "results": fuzz_results
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error starting fuzzing: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/fuzz/results")
async def get_fuzzing_results(
    analysis_id: str,
    fuzz_id: Optional[str] = Query(None, description="Specific fuzz ID"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get fuzzing results."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if fuzz_id:
            fuzz_results = await analysis_service.get_fuzzing_results(fuzz_id)
            if not fuzz_results or fuzz_results.get("analysis_id") != analysis_id:
                raise HTTPException(status_code=404, detail=f"Fuzzing results {fuzz_id} not found")
            
            return {
                "analysis_id": analysis_id,
                "fuzz_id": fuzz_id,
                "results": fuzz_results
            }
        else:
            # Get all fuzzing results for this analysis
            all_results = await analysis_service.list_fuzzing_results(analysis_id)
            
            return {
                "analysis_id": analysis_id,
                "fuzzing_results": all_results,
                "count": len(all_results)
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting fuzzing results: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/symbolic-execution", dependencies=[Depends(require_entitlement("binary"))])
async def run_symbolic_execution(
    analysis_id: str,
    target_address: str = Body(..., embed=True, description="Address to prove reachability for, e.g. a crash address (hex string like '0x401025' or decimal)"),
    max_paths: int = Body(32, embed=True, description="Maximum number of paths to explore"),
    timeout_seconds: float = Body(20.0, embed=True, description="Wall-clock budget for path exploration"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE)),
    file_service: FileService = Depends(get_file_service),
) -> Dict[str, Any]:
    """
    Symbolically explore the fuzzed code window to find a concrete input
    proven to reach `target_address` (typically a crash address surfaced by
    a prior /fuzz run's crash records). Requires z3-solver to be installed;
    returns status="unavailable" (not an error) if it is not.
    """
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)

        results_blob = analysis.get("results") or {}
        if not isinstance(results_blob, dict):
            results_blob = {}
        applicability = _build_analysis_applicability(results_blob)
        if not applicability.get("supports_dynamic_emulation", True):
            raise HTTPException(
                status_code=400,
                detail=_build_not_applicable_message(applicability, "Symbolic execution"),
            )

        file_path = _stored_artifact_path(analysis, file_service)
        if not file_path:
            raise HTTPException(status_code=409, detail="The uploaded binary is no longer stored on the server; re-upload it")

        try:
            addr = int(target_address, 16) if target_address.lower().startswith("0x") else int(target_address)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"target_address {target_address!r} is not a valid address")

        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)

        result = await engine.explore_symbolically(
            file_path,
            target_address=addr,
            original_filename=analysis.get("file_path") or "",
            max_paths=max_paths,
            timeout_seconds=timeout_seconds,
        )

        await engine.cleanup()

        return {
            "analysis_id": analysis_id,
            "target_address": target_address,
            "results": result,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error running symbolic execution: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/fuzz/status")
async def get_fuzzing_status(
    analysis_id: str,
    fuzz_id: Optional[str] = Query(None, description="Specific fuzz ID"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get fuzzing status."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        fuzzing_results = results.get("fuzzing", {})
        
        return {
            "analysis_id": analysis_id,
            "fuzz_id": fuzz_id,
            "status": fuzzing_results.get("status", "unknown"),
            "progress": fuzzing_results.get("progress", {})
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting fuzzing status: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/fuzz/pause")
async def pause_fuzzing(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Pause fuzzing."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        # Update fuzzing status
        await analysis_service.update_fuzzing_status(analysis_id, "paused")
        
        return {"status": "success", "message": f"Fuzzing for analysis {analysis_id} paused"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error pausing fuzzing: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/fuzz/resume")
async def resume_fuzzing(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Resume fuzzing."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        # Update fuzzing status
        await analysis_service.update_fuzzing_status(analysis_id, "running")
        
        return {"status": "success", "message": f"Fuzzing for analysis {analysis_id} resumed"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error resuming fuzzing: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Shellcode Generation (Standalone)
# ============================================================================

@router.post("/shellcode/generate")
async def generate_shellcode(
    shellcode_type: str = Body(..., description="Shellcode type: reverse_shell, bind_shell, execve"),
    host: Optional[str] = Body(None, description="Host for reverse shell"),
    port: int = Body(4444, description="Port number"),
    command: Optional[str] = Body(None, description="Command for execve"),
    architecture: str = Body("x64", description="Architecture: x64, x86, arm, arm64"),
    platform: str = Body("linux", description="Platform: linux, windows"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """
    Generate shellcode directly.
    
    Args:
        shellcode_type: Type of shellcode to generate
        host: Host for reverse shell
        port: Port number
        command: Command for execve
        architecture: Target architecture
        platform: Target platform
        current_user: Current authenticated user
        
    Returns:
        Generated shellcode
    """
    try:
        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)
        
        generator = engine.shellcode_generator
        
        if shellcode_type == "reverse_shell":
            if not host:
                raise HTTPException(status_code=400, detail="Host required for reverse shell")
            shellcode = generator.generate_reverse_shell(host, port, architecture, platform)
        elif shellcode_type == "bind_shell":
            shellcode = generator.generate_bind_shell(port, architecture, platform)
        elif shellcode_type == "execve":
            if not command:
                raise HTTPException(status_code=400, detail="Command required for execve")
            shellcode = generator.generate_execve(command, architecture, platform)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown shellcode type: {shellcode_type}")
        
        await engine.cleanup()
        
        return {
            "status": "success",
            "shellcode_type": shellcode_type,
            "architecture": architecture,
            "platform": platform,
            "shellcode": {
                "bytes": shellcode.bytes.hex(),
                "length": len(shellcode.bytes),
                "description": shellcode.description
            }
        }
    
    except HTTPException:
        raise
    except (ValueError, NotImplementedError, ShellcodeCapabilityUnavailable) as e:
        logger.warning(f"Shellcode generation rejected: {e}")
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Error generating shellcode: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/shellcode/templates")
async def list_shellcode_templates(
    platform: Optional[str] = Query(None, description="Filter by platform"),
    architecture: Optional[str] = Query(None, description="Filter by architecture"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List available shellcode templates."""
    try:
        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)
        
        templates = engine.shellcode_generator.templates.list_templates(platform, architecture)
        
        await engine.cleanup()
        
        return {
            "templates": [
                {
                    "name": t.name,
                    "platform": t.platform,
                    "architecture": t.architecture,
                    "description": t.description
                }
                for t in templates
            ],
            "count": len(templates)
        }
    except Exception as e:
        logger.error(f"Error listing shellcode templates: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/shellcode/encode")
async def encode_shellcode(
    shellcode_hex: str = Body(..., description="Shellcode as hex string"),
    encoding: str = Body("xor", description="Encoding type: xor, rot, base64, null_elimination"),
    key: Optional[int] = Body(None, description="Key for XOR/ROT encoding"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Encode shellcode."""
    try:
        from siorf.binary_analysis.models import Shellcode
        
        # Decode hex string
        shellcode_bytes = bytes.fromhex(shellcode_hex)
        shellcode = Shellcode(bytes=shellcode_bytes, description="User provided")
        
        config = Config()
        engine = BinaryAnalysisEngine(config=config.config)
        
        encoder = engine.shellcode_encoder
        
        if encoding == "xor":
            encoded = encoder.encode_xor(shellcode, key or 0xAA)
        elif encoding == "rot":
            encoded = encoder.encode_rot(shellcode, key or 13)
        elif encoding == "base64":
            encoded = encoder.encode_base64(shellcode)
        elif encoding == "null_elimination":
            encoded = encoder.eliminate_null_bytes(shellcode)
        else:
            raise HTTPException(status_code=400, detail=f"Unknown encoding type: {encoding}")
        
        await engine.cleanup()
        
        return {
            "status": "success",
            "encoding": encoding,
            "original_length": len(shellcode.bytes),
            "encoded_length": len(encoded.bytes),
            "encoded_shellcode": encoded.bytes.hex()
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error encoding shellcode: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Direct Disassembly
# ============================================================================

@router.post("/disassemble", dependencies=[Depends(require_entitlement("binary"))])
async def disassemble_binary(
    file: Optional[UploadFile] = File(None),
    file_id: Optional[str] = Query(None, description="File ID from /api/v1/files/upload"),
    address: int = Body(0, description="Starting address"),
    limit: int = Body(1000, ge=1, le=MAX_DIRECT_DISASSEMBLY_INSTRUCTIONS, description="Maximum instructions"),
    architecture: str = Body("auto", description="Architecture: auto, x64, x86, arm, arm64"),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """
    Disassemble binary directly without full analysis.
    
    Args:
        file: Binary file to disassemble
        file_id: File ID from files upload endpoint
        address: Starting address
        limit: Maximum number of instructions
        architecture: Target architecture
        file_service: File service
        current_user: Current authenticated user
        
    Returns:
        Disassembly results
    """
    try:
        # Get file content
        hint_name: Optional[str] = None
        if file_id:
            content, metadata = await file_service.get_file(file_id, user_id=current_user.get("user_id"))
            hint_name = metadata.get("filename") if isinstance(metadata, dict) else None
        elif file:
            content = await file.read()
            hint_name = file.filename
        else:
            raise HTTPException(status_code=400, detail="Either file or file_id must be provided")
        context = await _prepare_direct_disassembly_context(
            content,
            hint_name=hint_name,
            requested_architecture=architecture,
        )
        try:
            capped_limit = max(1, min(limit, MAX_DIRECT_DISASSEMBLY_INSTRUCTIONS))
            selected_sections = context["sections"]
            if address:
                selected_sections = [
                    section for section in selected_sections
                    if (lambda o, s, v: v <= address < v + s)(*_section_file_span(section))
                ]
                if not selected_sections:
                    raise HTTPException(
                        status_code=400,
                        detail="Requested address is not inside a detected executable section.",
                    )

            def _run_disassembly() -> List[Any]:
                chunks: List[Tuple[bytes, int]] = []
                for section in selected_sections:
                    offset, size, virtual_address = _section_file_span(section)
                    if offset < 0 or size <= 0 or offset + size > len(content):
                        continue
                    section_bytes = content[offset:offset + size]
                    start_address = virtual_address
                    if address and address > virtual_address:
                        byte_delta = address - virtual_address
                        if byte_delta >= len(section_bytes):
                            continue
                        section_bytes = section_bytes[byte_delta:]
                        start_address = address
                    chunks.append((section_bytes, start_address))
                return _disassemble_chunks(context["disassembler"], chunks, capped_limit)

            try:
                instructions = await asyncio.wait_for(
                    asyncio.to_thread(_run_disassembly),
                    timeout=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
                )
            except asyncio.TimeoutError:
                raise HTTPException(
                    status_code=504,
                    detail="Disassembly timed out. Reduce the instruction limit or narrow the address range.",
                )

            return {
                "status": "success",
                "architecture": context["architecture"],
                "format": context["format_type"],
                "start_address": address or _section_file_span(selected_sections[0])[2],
                "instructions": [
                    {
                        "address": hex(inst.address),
                        "bytes": inst.bytes.hex() if hasattr(inst.bytes, "hex") else str(inst.bytes),
                        "mnemonic": inst.mnemonic,
                        "operands": inst.operands,
                        "length": inst.length
                    }
                    for inst in instructions
                ],
                "count": len(instructions)
            }
        finally:
            await _cleanup_direct_disassembly_context(context)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error disassembling binary: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/disassemble/range", dependencies=[Depends(require_entitlement("binary"))])
async def disassemble_range(
    file: Optional[UploadFile] = File(None),
    file_id: Optional[str] = Query(None, description="File ID from /api/v1/files/upload"),
    start_address: int = Body(..., description="Start address"),
    end_address: int = Body(..., description="End address"),
    architecture: str = Body("auto", description="Architecture"),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Disassemble specific address range."""
    try:
        # Get file content
        hint_name: Optional[str] = None
        if file_id:
            content, metadata = await file_service.get_file(file_id, user_id=current_user.get("user_id"))
            hint_name = metadata.get("filename") if isinstance(metadata, dict) else None
        elif file:
            content = await file.read()
            hint_name = file.filename
        else:
            raise HTTPException(status_code=400, detail="Either file or file_id must be provided")
        if end_address <= start_address:
            raise HTTPException(status_code=400, detail="end_address must be greater than start_address")
        if end_address - start_address > MAX_DIRECT_DISASSEMBLY_RANGE_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"Requested range exceeds maximum of {MAX_DIRECT_DISASSEMBLY_RANGE_BYTES} bytes.",
            )

        context = await _prepare_direct_disassembly_context(
            content,
            hint_name=hint_name,
            requested_architecture=architecture,
        )
        try:
            target_section = next(
                (
                    section for section in context["sections"]
                    if (lambda o, s, v: v <= start_address and end_address <= v + s)(*_section_file_span(section))
                ),
                None,
            )
            if not target_section:
                raise HTTPException(
                    status_code=400,
                    detail="Requested disassembly range is not fully contained within a detected executable section.",
                )

            section_offset, _sec_sz, virtual_address = _section_file_span(target_section)
            start_offset = section_offset + (start_address - virtual_address)
            end_offset = section_offset + (end_address - virtual_address)
            if start_offset < 0 or end_offset > len(content):
                raise HTTPException(status_code=400, detail="Requested executable range is out of file bounds")

            range_data = content[start_offset:end_offset]
            try:
                instructions = await asyncio.wait_for(
                    asyncio.to_thread(
                        context["disassembler"].disassemble_range,
                        range_data,
                        start_address=start_address,
                        max_instructions=MAX_DIRECT_DISASSEMBLY_INSTRUCTIONS,
                    ),
                    timeout=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
                )
            except asyncio.TimeoutError:
                raise HTTPException(
                    status_code=504,
                    detail="Disassembly timed out. Narrow the address range and try again.",
                )

            return {
                "status": "success",
                "architecture": context["architecture"],
                "format": context["format_type"],
                "start_address": hex(start_address),
                "end_address": hex(end_address),
                "instructions": [
                    {
                        "address": hex(inst.address),
                        "bytes": inst.bytes.hex() if hasattr(inst.bytes, "hex") else str(inst.bytes),
                        "mnemonic": inst.mnemonic,
                        "operands": inst.operands,
                        "length": inst.length
                    }
                    for inst in instructions
                ],
                "count": len(instructions)
            }
        finally:
            await _cleanup_direct_disassembly_context(context)
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error disassembling range: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Binary Information
# ============================================================================

@router.get("/{analysis_id}/strings")
async def get_strings(
    analysis_id: str,
    min_length: int = Query(4, ge=1, description="Minimum string length"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Extract strings from binary."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        if not isinstance(results, dict):
            results = {}
        strings = _canonical_strings(results)
        
        # Ensure strings is a list
        if not isinstance(strings, list):
            strings = []
        
        # Filter by minimum length, safely handling string entries
        filtered_strings = []
        for s in strings:
            if isinstance(s, dict):
                value = s.get("value", "")
                if isinstance(value, str) and len(value) >= min_length:
                    filtered_strings.append(s)
            elif isinstance(s, str) and len(s) >= min_length:
                # Handle case where strings is a list of strings directly
                filtered_strings.append({"value": s})
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "strings": filtered_strings,
            "count": len(filtered_strings),
            "min_length": min_length
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting strings: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/imports")
async def get_imports(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get imported functions."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        if not isinstance(results, dict):
            results = {}
        binary_info = results.get("binary_info", {})
        if not isinstance(binary_info, dict):
            binary_info = {}
        static_results = _normalized_static_results(results)

        imports_raw = binary_info.get("imports", [])
        if isinstance(imports_raw, dict):
            imports_raw = list(imports_raw.values())
        if not isinstance(imports_raw, list):
            imports_raw = []
        static_imports_extra = static_results.get("imports", [])
        if not isinstance(static_imports_extra, list):
            static_imports_extra = []
        imports_merged = list(imports_raw)
        imports_merged.extend(static_imports_extra)
        meta = binary_info.get("metadata") if isinstance(binary_info.get("metadata"), dict) else {}
        imports = BinaryAnalysisService.normalize_imports_for_api(imports_merged, meta)

        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "imports": imports,
            "count": len(imports)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting imports: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/exports")
async def get_exports(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get exported functions."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        if not isinstance(results, dict):
            results = {}
        exports = _canonical_exports(results)
        
        # Ensure exports is a list
        if not isinstance(exports, list):
            exports = []
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "exports": exports,
            "count": len(exports)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting exports: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/sections")
async def get_sections(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get binary sections."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        if not isinstance(results, dict):
            results = {}
        sections = _canonical_sections(results)
        
        # Ensure sections is a list
        if not isinstance(sections, list):
            sections = []
        
        # Always return a dictionary structure
        return {
            "analysis_id": analysis_id,
            "sections": sections,
            "count": len(sections)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting sections: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Export/Download
# ============================================================================

@router.get("/{analysis_id}/export")
async def export_analysis(
    analysis_id: str,
    format: str = Query("json", description="Export format: json, pdf, html"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Export analysis results."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if format == "json":
            return {
                "status": "success",
                "analysis_id": analysis_id,
                "format": format,
                "data": analysis
            }
        elif format == "pdf":
            # Generate PDF report
            from siorf.reporting.report_generator import ReportGenerator
            report_gen = ReportGenerator()
            
            # Convert analysis to findings format for report generator (same recovery as GET /vulnerabilities)
            results = analysis.get("results", {})
            if not isinstance(results, dict):
                results = {}
            findings = [
                _report_finding_from_vulnerability(v, results, analysis)
                for v in _visible_vulnerabilities(results)
                if isinstance(v, dict)
            ]
            
            scan_info = {
                "targets_scanned": 1,
                "output_path": f"binary_analysis_{analysis_id}.pdf",
                "target": analysis.get("file_name") or analysis.get("filename") or analysis_id,
                "module": "Binary Analysis",
            }
            
            pdf_report = report_gen.generate(findings, scan_info=scan_info, format_type="pdf")
            
            return {
                "status": "success",
                "analysis_id": analysis_id,
                "format": format,
                "content": pdf_report,
                "download_url": f"/api/v1/binary-analysis/{analysis_id}/download?format=pdf"
            }
        elif format == "html":
            # Generate HTML report
            from siorf.reporting.report_generator import ReportGenerator
            report_gen = ReportGenerator()
            
            # Convert analysis to findings format for report generator (same recovery as GET /vulnerabilities)
            results = analysis.get("results", {})
            if not isinstance(results, dict):
                results = {}
            findings = [
                _report_finding_from_vulnerability(v, results, analysis)
                for v in _visible_vulnerabilities(results)
                if isinstance(v, dict)
            ]
            
            scan_info = {
                "targets_scanned": 1,
                "target": analysis.get("file_name") or analysis.get("filename") or analysis_id,
                "module": "Binary Analysis",
            }
            
            html_content = report_gen.generate(findings, scan_info=scan_info, format_type="html")
            
            return {
                "status": "success",
                "analysis_id": analysis_id,
                "format": format,
                "content": html_content,
                "download_url": f"/api/v1/binary-analysis/{analysis_id}/download?format=html"
            }
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting analysis: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/download")
async def download_analysis(
    analysis_id: str,
    format: str = Query("pdf", description="Download format: pdf, html, json"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
):
    """Download analysis report."""
    try:
        from fastapi.responses import Response
        
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        if format == "json":
            import json
            content = json.dumps(analysis, indent=2)
            return Response(
                content=content,
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="analysis_{analysis_id}.json"'}
            )
        elif format == "pdf":
            from siorf.reporting.report_generator import ReportGenerator
            report_gen = ReportGenerator()
            
            # Convert analysis to findings format (same recovery as GET /vulnerabilities)
            results = analysis.get("results", {})
            if not isinstance(results, dict):
                results = {}
            findings = [
                _report_finding_from_vulnerability(v, results, analysis)
                for v in _visible_vulnerabilities(results)
                if isinstance(v, dict)
            ]
            
            pdf_content = report_gen.pdf_exporter.export_to_pdf_bytes(
                {
                    "target": analysis.get("file_name") or analysis_id,
                    "scan_info": {
                        "target": analysis.get("file_name") or analysis_id,
                        "job_id": analysis_id,
                        "module": "Binary Analysis",
                    },
                    "findings": findings,
                    "summary": {
                        "targets_scanned": 1,
                        "total_findings": len(findings),
                        "critical_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical"),
                        "high_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "high"),
                        "medium_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "medium"),
                        "low_severity": sum(1 for f in findings if str(f.get("severity", "")).lower() == "low"),
                    },
                }
            )
            
            return Response(
                content=pdf_content,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="anaveshak-binary-analysis-{analysis_id}.pdf"'}
            )
        elif format == "html":
            from siorf.reporting.report_generator import ReportGenerator
            report_gen = ReportGenerator()
            
            # Convert analysis to findings format (same recovery as GET /vulnerabilities)
            results = analysis.get("results", {})
            if not isinstance(results, dict):
                results = {}
            findings = [
                _report_finding_from_vulnerability(v, results, analysis)
                for v in _visible_vulnerabilities(results)
                if isinstance(v, dict)
            ]
            
            scan_info = {
                "targets_scanned": 1,
                "target": analysis.get("file_name") or analysis.get("filename") or analysis_id,
                "module": "Binary Analysis",
            }
            
            html_content = report_gen.generate(findings, scan_info=scan_info, format_type="html")
            
            return Response(
                content=html_content if isinstance(html_content, bytes) else html_content.encode(),
                media_type="text/html",
                headers={"Content-Disposition": f'attachment; filename="analysis_{analysis_id}.html"'}
            )
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error downloading analysis: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Comparison
# ============================================================================

@router.post("/{analysis_id}/compare")
async def compare_analyses(
    analysis_id: str,
    compare_with_id: str = Body(..., description="Analysis ID to compare with"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Compare two analyses."""
    try:
        analysis1 = await analysis_service.get_analysis(analysis_id)
        if not analysis1:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis1, current_user)

        analysis2 = await analysis_service.get_analysis(compare_with_id)
        if not analysis2:
            raise HTTPException(status_code=404, detail=f"Analysis {compare_with_id} not found")
        _authorize_analysis_owner(analysis2, current_user)

        # Compare results
        results1 = analysis1.get("results", {})
        results2 = analysis2.get("results", {})
        
        vuln_list_1 = _visible_vulnerabilities(results1 if isinstance(results1, dict) else {})
        vuln_list_2 = _visible_vulnerabilities(results2 if isinstance(results2, dict) else {})
        fn_list_1 = _canonical_functions(results1 if isinstance(results1, dict) else {})
        fn_list_2 = _canonical_functions(results2 if isinstance(results2, dict) else {})

        def _vuln_key(v: Dict[str, Any]) -> Any:
            # Identity for matching the same finding across two runs: type + address
            # when the address is known, falling back to type + description so
            # address-less findings (e.g. metadata-derived) still dedupe sanely.
            addr = v.get("address")
            if addr is not None:
                return ("addr", v.get("type"), addr)
            return ("desc", v.get("type"), v.get("description"))

        def _vuln_summary(v: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "type": v.get("type"),
                "address": v.get("address"),
                "severity": v.get("severity"),
                "description": v.get("description"),
            }

        def _fn_key(f: Dict[str, Any]) -> Any:
            addr = f.get("address")
            return ("addr", addr) if addr is not None else ("name", f.get("name"))

        def _fn_summary(f: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "name": f.get("name"),
                "address": f.get("address"),
                "size": f.get("size"),
            }

        vulns1 = {_vuln_key(v): v for v in vuln_list_1 if isinstance(v, dict)}
        vulns2 = {_vuln_key(v): v for v in vuln_list_2 if isinstance(v, dict)}
        fns1 = {_fn_key(f): f for f in fn_list_1 if isinstance(f, dict)}
        fns2 = {_fn_key(f): f for f in fn_list_2 if isinstance(f, dict)}

        new_vuln_keys = set(vulns2.keys()) - set(vulns1.keys())
        removed_vuln_keys = set(vulns1.keys()) - set(vulns2.keys())
        new_fn_keys = set(fns2.keys()) - set(fns1.keys())
        removed_fn_keys = set(fns1.keys()) - set(fns2.keys())

        comparison = {
            "analysis_id_1": analysis_id,
            "analysis_id_2": compare_with_id,
            "differences": {
                "vulnerabilities": {
                    "count_1": len(vulns1),
                    "count_2": len(vulns2),
                    "new": [_vuln_summary(vulns2[k]) for k in new_vuln_keys],
                    "removed": [_vuln_summary(vulns1[k]) for k in removed_vuln_keys],
                },
                "functions": {
                    "count_1": len(fns1),
                    "count_2": len(fns2),
                    "new": [_fn_summary(fns2[k]) for k in new_fn_keys],
                    "removed": [_fn_summary(fns1[k]) for k in removed_fn_keys],
                }
            },
            "similarity_score": 0.0
        }

        # Calculate similarity (same key space as the diff above, so it's consistent with it)
        common_vulns = set(vulns1.keys()) & set(vulns2.keys())
        total_vulns = set(vulns1.keys()) | set(vulns2.keys())

        if total_vulns:
            comparison["similarity_score"] = len(common_vulns) / len(total_vulns)

        return comparison
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error comparing analyses: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Statistics
# ============================================================================

@router.get("/{analysis_id}/statistics")
async def get_analysis_statistics(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get analysis statistics."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results") or {}  # Handle None case
        if not isinstance(results, dict):
            results = {}
        
        statistics_payload = _analysis_statistics_payload(results)

        statistics = {
            "analysis_id": analysis_id,
            "static_analysis": statistics_payload["static_analysis"],
            "dynamic_analysis": statistics_payload["dynamic_analysis"],
            "file_info": {
                "file_path": analysis.get("file_path"),
                "file_hash": analysis.get("file_hash"),
                "analysis_type": analysis.get("analysis_type")
            }
        }
        
        return statistics
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting statistics: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Binary Analysis UI Specific Endpoints
# ============================================================================

@router.get("/{analysis_id}/hex-view")
async def get_hex_view(
    analysis_id: str,
    offset: int = Query(0, ge=0, description="Byte offset"),
    length: int = Query(256, ge=1, le=4096, description="Number of bytes"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get hex viewer data for binary."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        file_path = _stored_artifact_path(analysis, file_service)
        if not file_path:
            raise HTTPException(
                status_code=404,
                detail="The uploaded binary is no longer stored on the server; re-upload it",
            )

        # Extract bytes at specified offset and length
        file_size = os.path.getsize(file_path)
        if offset >= file_size:
            raise HTTPException(
                status_code=400,
                detail=f"Offset {offset} exceeds file size {file_size}"
            )

        # Calculate actual length (don't exceed file size)
        actual_length = min(length, file_size - offset)
        with open(file_path, "rb") as handle:
            handle.seek(offset)
            file_bytes = handle.read(actual_length)

        # Convert to hex representation
        hex_data = file_bytes.hex()
        
        # Generate ASCII representation
        ascii_chars = []
        for byte in file_bytes:
            if 32 <= byte < 127:
                ascii_chars.append(chr(byte))
            else:
                ascii_chars.append(".")
        ascii_data = "".join(ascii_chars)
        
        return {
            "analysis_id": analysis_id,
            "offset": offset,
            "length": actual_length,
            "file_size": file_size,
            "hex": hex_data,
            "ascii": ascii_data
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting hex view: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/graph")
async def get_cfg_graph(
    analysis_id: str,
    function_address: Optional[int] = Query(None, description="Specific function address"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get CFG graph visualization data."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        static_results = results.get("static_analysis", {})
        cfg = static_results.get("cfg", {})
        
        # Convert CFG to graph format
        nodes = []
        edges = []
        
        if function_address:
            # Get specific function CFG
            functions = static_results.get("functions", [])
            target_func = next((f for f in functions if f.get("address") == function_address), None)
            
            if target_func:
                nodes.append({
                    "id": hex(function_address),
                    "label": target_func.get("name", hex(function_address)),
                    "type": "function"
                })
        else:
            # Get all functions as nodes
            functions = static_results.get("functions", [])
            for func in functions[:100]:  # Limit to 100
                nodes.append({
                    "id": hex(func.get("address", 0)),
                    "label": func.get("name", hex(func.get("address", 0))),
                    "type": "function"
                })
        
        return {
            "analysis_id": analysis_id,
            "function_address": hex(function_address) if function_address else None,
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting CFG graph: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/xrefs")
async def get_cross_references(
    analysis_id: str,
    address: int = Query(..., description="Address to get cross-references for"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get cross-references for an address."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])

        # Find references to this address
        references = []
        for inst in instructions:
            if not isinstance(inst, dict):
                continue
            operands = inst.get("operands") or []
            if any(_operand_references(op, inst, address) for op in operands):
                references.append({
                    "address": inst.get("address"),
                    "instruction": inst.get("mnemonic"),
                    "operands": operands
                })
        
        return {
            "analysis_id": analysis_id,
            "target_address": hex(address),
            "references": references,
            "count": len(references)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting cross-references: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Internal Reverse Engineering Endpoints (no new external dependencies)
# ============================================================================

@router.get("/{analysis_id}/re/decompile")
async def internal_pseudo_decompile(
    analysis_id: str,
    address: Optional[int] = Query(None, description="Optional function/start address"),
    limit: int = Query(240, ge=1, le=1000, description="Instruction limit"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Return internal heuristic C-like pseudocode from stored/regenerated disassembly."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)

        results = analysis.get("results") or {}
        if not isinstance(results, dict):
            results = {}
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])
        if not isinstance(instructions, list) or not instructions:
            instructions = await _recover_instructions_from_analysis_source(
                results,
                file_service,
                address=address,
                limit=limit,
            )
        functions = static_results.get("functions", [])
        if not isinstance(functions, list):
            functions = []

        payload = pseudo_decompile(
            [inst for inst in instructions if isinstance(inst, dict)],
            [fn for fn in functions if isinstance(fn, dict)],
            static_results.get("cfg") if isinstance(static_results.get("cfg"), dict) else {},
            address=address,
            limit=limit,
        )
        return {"analysis_id": analysis_id, **payload}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in internal pseudo-decompile: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/dex")
async def internal_dex_summary(
    analysis_id: str,
    max_strings: int = Query(200, ge=1, le=1000),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Summarize DEX files from a DEX artifact or APK without jadx/MobSF."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, hint_name = await _load_analysis_source_content(results, file_service)
        if not content:
            raise HTTPException(status_code=404, detail="Analysis source bytes are not available")

        summaries: List[Dict[str, Any]] = []
        if content.startswith(b"dex\n") or content[:2] == b"PK":
            try:
                summaries = await isolation.run_job(
                    isolation_jobs.dex_summaries,
                    {"name": hint_name or analysis.get("filename") or "classes.dex", "max_strings": max_strings},
                    timeout_seconds=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
                    input_data=content,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "analysis_id": analysis_id,
            "dex_count": len(summaries),
            "dex_files": summaries,
            "note": "Internal DEX parser only. It extracts strings/classes, not Java/Kotlin source.",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in internal DEX summary: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/android-resources")
async def internal_android_resources(
    analysis_id: str,
    max_files: int = Query(500, ge=1, le=5000),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Inventory APK resources/assets/native libraries without apktool/aapt."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, _ = await _load_analysis_source_content(results, file_service)
        if not content:
            raise HTTPException(status_code=404, detail="Analysis source bytes are not available")
        summary = await isolation.run_job(
            isolation_jobs.android_resources,
            {"max_files": max_files},
            timeout_seconds=DIRECT_DISASSEMBLY_TIMEOUT_SECONDS,
            input_data=content,
        )
        return {"analysis_id": analysis_id, **summary}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in internal Android resource summary: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/re/rules", dependencies=[Depends(require_entitlement("binary", charge=False))])
async def internal_rule_scan(
    analysis_id: str,
    request: InternalRuleRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Run dependency-free YARA-like string/hex rules over the original bytes."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        if not request.rules:
            raise HTTPException(status_code=400, detail="At least one rule is required")
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, _ = await _load_analysis_source_content(results, file_service)
        if not content:
            raise HTTPException(status_code=404, detail="Analysis source bytes are not available")
        return {"analysis_id": analysis_id, **scan_rules(content, request.rules)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error in internal rule scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/symbols")
async def internal_symbol_recovery(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Return parser/function/import/export-backed symbol recovery."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        return {"analysis_id": analysis_id, **recover_symbols(results)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error recovering symbols: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/types")
async def internal_type_hints(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Return heuristic API/register type hints without external type engines."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])
        if not isinstance(instructions, list) or not instructions:
            instructions = await _recover_instructions_from_analysis_source(
                results,
                file_service,
                limit=500,
            )
        return {
            "analysis_id": analysis_id,
            **infer_types(results, [inst for inst in instructions if isinstance(inst, dict)]),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error inferring types: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/re/patch-preview")
async def internal_patch_preview(
    analysis_id: str,
    request: PatchPreviewRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Preview byte patches and hashes without modifying the stored original."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        if not request.patches:
            raise HTTPException(status_code=400, detail="At least one patch hunk is required")
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, _ = await _load_analysis_source_content(results, file_service)
        if not content:
            raise HTTPException(status_code=404, detail="Analysis source bytes are not available")
        try:
            preview = patch_preview(content, request.patches)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"analysis_id": analysis_id, **preview}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error previewing patch: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/re/patch-export")
async def internal_patch_export(
    analysis_id: str,
    request: PatchPreviewRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Response:
    """Return a patched binary artifact without overwriting the stored original."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        if not request.patches:
            raise HTTPException(status_code=400, detail="At least one patch hunk is required")
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, hint_name = await _load_analysis_source_content(results, file_service)
        if not content:
            raise HTTPException(status_code=404, detail="Analysis source bytes are not available")
        try:
            patched, _hunks = apply_patches(content, request.patches)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        base_name = Path(hint_name or analysis.get("filename") or analysis_id).name
        return Response(
            content=patched,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="patched_{base_name}"',
                "X-Patched-SHA256": hashlib.sha256(patched).hexdigest(),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting patched artifact: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


class AuthBypassDemoRequest(BaseModel):
    """Reference a confirmed auth-gate finding and (optionally) pick a strategy."""

    type: str = Field(..., description="Finding type/class as produced by this analysis")
    address: int = Field(..., description="Finding address (same space as /vulnerabilities)")
    description: Optional[str] = Field(default=None, description="Finding description, to disambiguate")
    gate_address: Optional[int] = Field(
        default=None,
        description="Optional exact address of the gating conditional jump to patch",
    )
    strategy: Optional[str] = Field(
        default=None,
        description="invert_conditional | force_branch | nop_conditional (defaults to first)",
    )


def _auth_bypass_enabled() -> bool:
    """Hard kill-switch. Defaults ON for this deployment; set to a false value to disable."""
    return os.getenv("BINARY_AUTH_BYPASS_DEMO_ENABLED", "true").strip().lower() not in (
        "0", "false", "no", "off",
    )


def _match_stored_auth_gate_finding(
    body: "AuthBypassDemoRequest", results_blob: Dict[str, Any]
) -> Tuple[Dict[str, Any], str]:
    """Resolve the request to a stored finding and enforce confirmed-tier.

    Never trusts a tier from the request; reads it from the analysis's own findings.
    The auth-gate CLASS check is only enforced when the analyst did NOT supply an
    explicit ``gate_address``: giving one is the analyst asserting "this conditional
    is the gate", so the demonstration may target it on any confirmed finding (a PE
    static analysis rarely emits an "auth gate" finding of its own; the gate is a
    location the analyst identifies, not a finding class).
    """
    vulnerability = {
        "type": body.type,
        "address": body.address,
        "description": body.description or "",
    }
    stored = _recover_vulnerabilities(results_blob)
    tier = _match_stored_finding_tier(vulnerability, stored)
    if tier is None:
        raise HTTPException(
            status_code=422,
            detail=(
                "No stored finding on this analysis matches this (type, address). "
                "The demonstration must target a finding this analysis produced."
            ),
        )
    if tier != "confirmed":
        raise HTTPException(
            status_code=422,
            detail=(
                f"This finding is '{tier}', not 'confirmed'. An auth-gate bypass "
                "demonstration requires a confirmed finding."
            ),
        )
    matched = None
    for finding in stored:
        if not isinstance(finding, dict):
            continue
        try:
            same_addr = int(finding.get("address", 0) or 0) == int(body.address or 0)
        except (TypeError, ValueError):
            same_addr = False
        same_type = str(finding.get("type", "")).strip().lower() == str(body.type).strip().lower()
        if same_addr and same_type:
            matched = finding
            break
    if matched is None:
        matched = {**vulnerability, "confidence_tier": tier}
    if body.gate_address is None and not is_auth_gate_finding(matched):
        raise HTTPException(
            status_code=422,
            detail=(
                "This confirmed finding is not an authentication / access-gate class "
                "finding, so it cannot be auto-located. Provide the exact 'Gate address' "
                "of the conditional check you want demonstrated (e.g. from the "
                "disassembly), and it will patch that gate."
            ),
        )
    return matched, tier


async def _auth_bypass_context(
    analysis_id: str,
    body: "AuthBypassDemoRequest",
    analysis_service: BinaryAnalysisService,
    file_service: FileService,
) -> Dict[str, Any]:
    """Shared setup for the demo + export endpoints: load, authorize, propose."""
    if not _auth_bypass_enabled():
        raise HTTPException(
            status_code=403,
            detail="Auth-gate bypass demonstration is disabled on this instance (BINARY_AUTH_BYPASS_DEMO_ENABLED).",
        )
    analysis = await analysis_service.get_analysis(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
    results_blob = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
    matched, tier = _match_stored_auth_gate_finding(body, results_blob)

    content, hint_name = await _load_analysis_source_content(results_blob, file_service)
    if not content:
        raise HTTPException(status_code=404, detail="Analysis source bytes are not available")

    sections = _canonical_sections(results_blob)
    static_results = _normalized_static_results(results_blob)
    instructions = static_results.get("instructions")
    if not isinstance(instructions, list) or not instructions:
        instructions = await _recover_instructions_from_analysis_source(
            results_blob, file_service, address=body.gate_address or body.address, limit=256
        )
    instructions = [i for i in (instructions or []) if isinstance(i, dict)]

    proposal = propose_auth_bypass(
        content=content,
        sections=sections,
        instructions=instructions,
        finding=matched,
        gate_address=body.gate_address,
    )
    return {
        "analysis": analysis,
        "results_blob": results_blob,
        "finding": matched,
        "tier": tier,
        "content": content,
        "hint_name": hint_name,
        "proposal": proposal,
    }


def _select_candidate(proposal: Dict[str, Any], strategy: Optional[str]) -> Optional[Dict[str, Any]]:
    candidates = proposal.get("candidates") or []
    if strategy:
        for c in candidates:
            if c.get("strategy") == strategy:
                return c
    for c in candidates:
        if c.get("exportable"):
            return c
    return candidates[0] if candidates else None


@router.post("/{analysis_id}/re/auth-bypass-demo")
async def auth_bypass_demo(
    analysis_id: str,
    body: AuthBypassDemoRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_admin_or_ciso()),
) -> Dict[str, Any]:
    """ADMIN/CISO only: demonstrate that a confirmed client-side auth/API-panel gate
    can be bypassed by a byte patch, and return a CISO confirmation brief.

    Produces no modified file; it computes the patch, the before/after disassembly,
    and the original-vs-modified SHA-256 as proof. Use /re/auth-bypass-export to
    download the modified ("modded") build once a strategy is chosen.
    """
    try:
        ctx = await _auth_bypass_context(analysis_id, body, analysis_service, file_service)
        proposal = ctx["proposal"]
        content = ctx["content"]
        original_sha256 = hashlib.sha256(content).hexdigest()

        chosen = _select_candidate(proposal, body.strategy)
        patched_sha256 = None
        if proposal.get("applicable") and chosen and chosen.get("exportable") and chosen.get("patch"):
            try:
                patched, _ = apply_patches(content, [chosen["patch"]])
                patched_sha256 = hashlib.sha256(patched).hexdigest()
            except ValueError:
                patched_sha256 = None

        brief = build_confirmation_brief(
            analysis_id=analysis_id,
            filename=Path(ctx["hint_name"] or ctx["analysis"].get("filename") or analysis_id).name,
            finding=ctx["finding"],
            proposal=proposal,
            original_sha256=original_sha256,
            patched_sha256=patched_sha256,
            selected_strategy=(chosen or {}).get("strategy"),
            requested_by=current_user.get("user_id") or current_user.get("username"),
        )
        return {
            "status": "ok",
            "analysis_id": analysis_id,
            "proposal": proposal,
            "confirmation": brief,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error building auth-bypass demonstration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/re/auth-bypass-export")
async def auth_bypass_export(
    analysis_id: str,
    body: AuthBypassDemoRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_admin_or_ciso()),
) -> Response:
    """ADMIN/CISO only: download the modified ("modded") build that demonstrates the
    auth-gate bypass. Operates on a copy; never overwrites the stored original."""
    try:
        ctx = await _auth_bypass_context(analysis_id, body, analysis_service, file_service)
        proposal = ctx["proposal"]
        if not proposal.get("applicable"):
            raise HTTPException(status_code=422, detail=proposal.get("reason") or "No gate located")
        chosen = _select_candidate(proposal, body.strategy)
        if not chosen or not chosen.get("exportable") or not chosen.get("patch"):
            raise HTTPException(
                status_code=422,
                detail=proposal.get("export_note")
                or "The selected strategy cannot be exported (file offset unverified).",
            )
        content = ctx["content"]
        try:
            patched, _ = apply_patches(content, [chosen["patch"]])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        base_name = Path(ctx["hint_name"] or ctx["analysis"].get("filename") or analysis_id).name
        return Response(
            content=patched,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="authbypass_{base_name}"',
                "X-Original-SHA256": hashlib.sha256(content).hexdigest(),
                "X-Patched-SHA256": hashlib.sha256(patched).hexdigest(),
                "X-Auth-Bypass-Strategy": str(chosen.get("strategy")),
                "X-Auth-Bypass-Offset": str(chosen.get("file_offset")),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting auth-bypass build: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/debug-plan")
async def internal_debug_plan(
    analysis_id: str,
    address: Optional[int] = Query(None, description="Optional start address"),
    steps: int = Query(40, ge=1, le=200),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Return a static step/breakpoint plan from disassembly."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        static_results = _normalized_static_results(results)
        instructions = static_results.get("instructions", [])
        if not isinstance(instructions, list) or not instructions:
            instructions = await _recover_instructions_from_analysis_source(
                results,
                file_service,
                address=address,
                limit=steps,
            )
        return {
            "analysis_id": analysis_id,
            **debugger_plan(
                [inst for inst in instructions if isinstance(inst, dict)],
                address=address,
                steps=steps,
            ),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error building debug plan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/re/instrumentation-plan")
async def internal_instrumentation_plan(
    analysis_id: str,
    request: InstrumentationPlanRequest,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Generate a Frida-compatible runtime hook plan/script without launching Frida."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        binary_info = results.get("binary_info") if isinstance(results.get("binary_info"), dict) else {}
        package_name = request.package_name or binary_info.get("package_name")
        return {
            "analysis_id": analysis_id,
            **instrumentation_plan(
                package_name=str(package_name) if package_name else None,
                hooks=request.hooks if request.hooks else None,
            ),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error building instrumentation plan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/re/fuzz-plan")
async def internal_fuzz_plan(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    file_service: FileService = Depends(get_file_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Return corpus/dictionary/focus recommendations for deeper fuzzing."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        results = analysis.get("results") if isinstance(analysis.get("results"), dict) else {}
        content, _ = await _load_analysis_source_content(results, file_service)
        return {"analysis_id": analysis_id, **fuzz_strategy_plan(results, content)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error building fuzz plan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/comments")
async def add_comment(
    analysis_id: str,
    address: int = Body(..., description="Address to comment on"),
    comment: str = Body(..., description="Comment text"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Add comment to an address."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()
        user_id = current_user.get("user_id", "unknown")
        comment_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO binary_analysis_comments (
                comment_id, analysis_id, address, comment, user_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (comment_id, analysis_id, address, comment, user_id, time.time())
        )
        
        return {
            "status": "success",
            "comment_id": comment_id,
            "address": hex(address),
            "message": "Comment added"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding comment: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/comments")
async def get_comments(
    analysis_id: str,
    address: Optional[int] = Query(None, description="Optional specific address"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get comments for analysis."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()
        
        if address:
            rows = await db.fetchall(
                """
                SELECT * FROM binary_analysis_comments
                WHERE analysis_id = ? AND address = ?
                ORDER BY created_at DESC
                """,
                (analysis_id, address)
            )
        else:
            rows = await db.fetchall(
                """
                SELECT * FROM binary_analysis_comments
                WHERE analysis_id = ?
                ORDER BY created_at DESC
                """,
                (analysis_id,)
            )
        
        comments = []
        for row in rows:
            comments.append({
                "comment_id": row["comment_id"],
                "address": hex(row["address"]),
                "comment": row["comment"],
                "user_id": row["user_id"],
                "created_at": row["created_at"]
            })
        
        return {
            "analysis_id": analysis_id,
            "address": hex(address) if address else None,
            "comments": comments,
            "count": len(comments)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting comments: {e}", exc_info=True)
        return {"analysis_id": analysis_id, "comments": [], "count": 0}


@router.post("/{analysis_id}/bookmarks")
async def add_bookmark(
    analysis_id: str,
    address: int = Body(..., description="Address to bookmark"),
    label: Optional[str] = Body(None, description="Bookmark label"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Bookmark an address."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()
        user_id = current_user.get("user_id", "unknown")
        bookmark_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO binary_analysis_bookmarks (
                bookmark_id, analysis_id, address, label, user_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(analysis_id, address, user_id) DO UPDATE SET
                label = excluded.label,
                created_at = excluded.created_at
            """,
            (bookmark_id, analysis_id, address, label or f"Bookmark_{hex(address)}", user_id, time.time())
        )
        
        return {
            "status": "success",
            "bookmark_id": bookmark_id,
            "address": hex(address),
            "message": "Bookmark added"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding bookmark: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/bookmarks")
async def get_bookmarks(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get bookmarks for analysis."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()
        user_id = current_user.get("user_id", "unknown")
        
        rows = await db.fetchall(
            """
            SELECT * FROM binary_analysis_bookmarks
            WHERE analysis_id = ? AND user_id = ?
            ORDER BY created_at DESC
            """,
            (analysis_id, user_id)
        )
        
        bookmarks = []
        for row in rows:
            bookmarks.append({
                "bookmark_id": row["bookmark_id"],
                "address": hex(row["address"]),
                "label": row["label"],
                "created_at": row["created_at"]
            })
        
        return {
            "analysis_id": analysis_id,
            "bookmarks": bookmarks,
            "count": len(bookmarks)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting bookmarks: {e}", exc_info=True)
        return {"analysis_id": analysis_id, "bookmarks": [], "count": 0}


@router.get("/{analysis_id}/highlights")
async def get_highlights(
    analysis_id: str,
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get highlighted regions (vulnerabilities, functions, etc.)."""
    try:
        analysis = await analysis_service.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found")
        _authorize_analysis_owner(analysis, current_user)
        
        results = analysis.get("results", {})
        static_results = results.get("static_analysis", {})
        
        highlights = []
        
        # Highlight vulnerabilities
        vulnerabilities = static_results.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            highlights.append({
                "type": "vulnerability",
                "address": vuln.get("address"),
                "severity": vuln.get("severity", "medium"),
                "description": vuln.get("description", "")
            })
        
        # Highlight functions
        functions = static_results.get("functions", [])
        for func in functions[:50]:  # Limit to 50
            highlights.append({
                "type": "function",
                "address": func.get("address"),
                "name": func.get("name", ""),
                "description": "Function"
            })
        
        return {
            "analysis_id": analysis_id,
            "highlights": highlights,
            "count": len(highlights)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting highlights: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{analysis_id}/annotate")
async def annotate_instruction(
    analysis_id: str,
    address: int = Body(..., description="Instruction address"),
    annotation: str = Body(..., description="Annotation text"),
    annotation_type: str = Body("note", description="Annotation type: note, warning, info"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Annotate an instruction."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()
        user_id = current_user.get("user_id", "unknown")
        annotation_id = str(uuid.uuid4())
        
        await db.execute(
            """
            INSERT INTO binary_analysis_annotations (
                annotation_id, analysis_id, address, annotation, annotation_type, user_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (annotation_id, analysis_id, address, annotation, annotation_type, user_id, time.time())
        )
        
        return {
            "status": "success",
            "annotation_id": annotation_id,
            "address": hex(address),
            "message": "Annotation added"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding annotation: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{analysis_id}/annotations")
async def get_annotations(
    analysis_id: str,
    address: Optional[int] = Query(None, description="Optional specific address"),
    analysis_service: BinaryAnalysisService = Depends(get_binary_analysis_service),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get annotations saved for an analysis (optionally filtered to one address)."""
    try:
        await _require_owned_analysis(analysis_id, analysis_service, current_user)
        db = await get_database()

        if address:
            rows = await db.fetchall(
                """
                SELECT * FROM binary_analysis_annotations
                WHERE analysis_id = ? AND address = ?
                ORDER BY created_at DESC
                """,
                (analysis_id, address)
            )
        else:
            rows = await db.fetchall(
                """
                SELECT * FROM binary_analysis_annotations
                WHERE analysis_id = ?
                ORDER BY created_at DESC
                """,
                (analysis_id,)
            )

        annotations = []
        for row in rows:
            annotations.append({
                "annotation_id": row["annotation_id"],
                "address": hex(row["address"]),
                "annotation": row["annotation"],
                "annotation_type": row["annotation_type"],
                "user_id": row["user_id"],
                "created_at": row["created_at"]
            })

        return {
            "analysis_id": analysis_id,
            "address": hex(address) if address else None,
            "annotations": annotations,
            "count": len(annotations)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting annotations: {e}", exc_info=True)
        return {"analysis_id": analysis_id, "annotations": [], "count": 0}
