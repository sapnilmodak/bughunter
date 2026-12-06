"""
Exploit-mitigation inventory read directly from ELF / PE headers.

Replaces the earlier dictionary-key guesses (which reported RELRO as
always missing and NX as always enabled because the ELF parser never
populated those keys). Every value here comes from a specific header
field, and `findings_from_mitigations()` only reports a missing
mitigation as `confirmed` when that field proves it.

Values are True / False / None, where None means "could not be
determined from this file" (e.g. stack-canary use in a stripped static
binary) and never produces a finding.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, Iterable, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# ELF constants
_PT_INTERP = "PT_INTERP"
_PF_X = 0x1
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000
_CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local", "__intel_security_cookie"}

# PE constants
_DLL_HIGH_ENTROPY_VA = 0x0020
_DLL_DYNAMIC_BASE = 0x0040
_DLL_NX_COMPAT = 0x0100
_DLL_NO_SEH = 0x0400
_DLL_GUARD_CF = 0x4000
_FILE_RELOCS_STRIPPED = 0x0001
_FILE_DLL = 0x2000


def check_mitigations(path: str) -> Dict[str, Any]:
    """Return the mitigation inventory for an ELF or PE file, or {} for other formats."""
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        logger.warning("mitigation check could not open %s: %s", path, exc)
        return {}
    try:
        if magic == b"\x7fELF":
            return _check_elf(path)
        if magic[:2] == b"MZ":
            return _check_pe(path)
    except Exception as exc:  # noqa: BLE001 - malformed input must not abort analysis
        logger.warning("mitigation check failed for %s: %s", path, exc)
        return {"format": "unknown", "error": str(exc)[:300]}
    return {}


# ─────────────────────────── ELF ───────────────────────────

def _raw_dynamic_entries(data: bytes, elfclass: int, little_endian: bool) -> List[tuple]:
    fmt = ("<" if little_endian else ">") + ("qQ" if elfclass == 64 else "iI")
    size = struct.calcsize(fmt)
    out = []
    for off in range(0, len(data) - size + 1, size):
        d_tag, d_val = struct.unpack_from(fmt, data, off)
        if d_tag == 0:  # DT_NULL
            break
        out.append((d_tag, d_val))
    return out


def canary_from_symbols(symbol_names: Iterable[str], symbols_available: bool) -> Optional[bool]:
    names = set(symbol_names)
    if names & _CANARY_SYMBOLS:
        return True
    return False if symbols_available else None


def _check_elf(path: str) -> Dict[str, Any]:
    from elftools.common.exceptions import ELFError
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        e_type = elf.header["e_type"]
        segments = list(elf.iter_segments())
        seg_types = [seg["p_type"] for seg in segments]
        has_interp = _PT_INTERP in seg_types

        gnu_stack = next((seg for seg in segments if seg["p_type"] == "PT_GNU_STACK"), None)
        if gnu_stack is not None:
            nx = not bool(gnu_stack["p_flags"] & _PF_X)
            nx_reason = "PT_GNU_STACK flags " + ("include PF_X" if not nx else "exclude PF_X")
        else:
            # Without PT_GNU_STACK the Linux kernel maps the stack executable
            # on x86/x86-64 (READ_IMPLIES_EXEC); other arches default to NX.
            arch = elf.header["e_machine"]
            nx = arch not in ("EM_386", "EM_X86_64")
            nx_reason = f"no PT_GNU_STACK segment ({arch})"

        flags = flags_1 = 0
        bind_now = False
        rpaths: List[str] = []
        dynamic_present = False
        for section in elf.iter_sections():
            if not isinstance(section, DynamicSection):
                continue
            try:
                for tag in section.iter_tags():
                    if tag.entry.d_tag == "DT_FLAGS":
                        flags |= int(tag.entry.d_val)
                    elif tag.entry.d_tag == "DT_FLAGS_1":
                        flags_1 |= int(tag.entry.d_val)
                    elif tag.entry.d_tag == "DT_BIND_NOW":
                        bind_now = True
                    elif tag.entry.d_tag in ("DT_RPATH", "DT_RUNPATH"):
                        rpaths.extend(str(getattr(tag, "rpath", "") or getattr(tag, "runpath", "")).split(":"))
                dynamic_present = True
            except ELFError:
                continue  # malformed .dynamic section; fall back to PT_DYNAMIC below
        if not dynamic_present:
            # Section headers may be stripped; read the PT_DYNAMIC segment's
            # raw (d_tag, d_val) pairs directly - pyelftools' DynamicSegment
            # needs a string table that stripped/malformed files may lack.
            for seg in segments:
                if seg["p_type"] != "PT_DYNAMIC":
                    continue
                dynamic_present = True
                for d_tag, d_val in _raw_dynamic_entries(seg.data(), elf.elfclass, elf.little_endian):
                    if d_tag == 30:  # DT_FLAGS
                        flags |= d_val
                    elif d_tag == 0x6FFFFFFB:  # DT_FLAGS_1
                        flags_1 |= d_val
                    elif d_tag == 24:  # DT_BIND_NOW
                        bind_now = True
        bind_now = bind_now or bool(flags & _DF_BIND_NOW) or bool(flags_1 & _DF_1_NOW)

        has_relro = "PT_GNU_RELRO" in seg_types
        relro = "full" if has_relro and bind_now else "partial" if has_relro else "none"

        if e_type == "ET_EXEC":
            kind, pie = "executable", False
        elif e_type == "ET_DYN":
            is_pie_exec = has_interp or bool(flags_1 & _DF_1_PIE)
            kind = "executable" if is_pie_exec else "shared_library"
            pie = True if is_pie_exec else None
        else:
            kind, pie = str(e_type).lower(), None

        symbol_names: List[str] = []
        symbols_available = False
        for section in elf.iter_sections():
            if isinstance(section, SymbolTableSection):
                symbols_available = symbols_available or section.num_symbols() > 1
                symbol_names.extend(sym.name for sym in section.iter_symbols() if sym.name)
        canary = canary_from_symbols(symbol_names, symbols_available)
        fortify = any(name.startswith("__") and name.endswith("_chk") and name not in _CANARY_SYMBOLS for name in symbol_names)

        unsafe_rpaths = [p for p in rpaths if p and not p.startswith(("/", "$ORIGIN", "${ORIGIN}"))]
        if any(p == "" for p in rpaths) and rpaths != [""]:
            unsafe_rpaths.append("<empty entry = current directory>")

        return {
            "format": "elf",
            "kind": kind,
            "machine": elf.header["e_machine"],
            "statically_linked": not has_interp and not dynamic_present,
            "nx": nx,
            "nx_evidence": nx_reason,
            "pie": pie,
            "relro": relro,
            "bind_now": bind_now,
            "stack_canary": canary,
            "fortify_source": fortify if symbols_available else None,
            "unsafe_rpath": unsafe_rpaths,
        }


# ─────────────────────────── PE ───────────────────────────

def _check_pe(path: str) -> Dict[str, Any]:
    import pefile

    pe = pefile.PE(path, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])
        dllc = int(pe.OPTIONAL_HEADER.DllCharacteristics)
        characteristics = int(pe.FILE_HEADER.Characteristics)
        is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        is_dotnet = hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR")
        relocs_stripped = bool(characteristics & _FILE_RELOCS_STRIPPED)
        dynamic_base = bool(dllc & _DLL_DYNAMIC_BASE)

        load_config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
        lc = load_config.struct if load_config is not None else None
        security_cookie = int(getattr(lc, "SecurityCookie", 0) or 0) if lc is not None else 0
        se_handler_table = int(getattr(lc, "SEHandlerTable", 0) or 0) if lc is not None else 0

        native = not is_dotnet
        return {
            "format": "pe",
            "kind": "dll" if characteristics & _FILE_DLL else "executable",
            "bits": 64 if is_64 else 32,
            "dotnet": is_dotnet,
            "nx": bool(dllc & _DLL_NX_COMPAT),
            "aslr": dynamic_base and not relocs_stripped,
            "aslr_evidence": (
                "DYNAMIC_BASE set" if dynamic_base and not relocs_stripped
                else "relocations stripped" if relocs_stripped else "DYNAMIC_BASE not set"
            ),
            "high_entropy_va": bool(dllc & _DLL_HIGH_ENTROPY_VA) if is_64 else None,
            "cfg": bool(dllc & _DLL_GUARD_CF) if native else None,
            # Absence of a load-config cookie is reliable only for native code.
            "gs_cookie": (security_cookie != 0) if native else None,
            "safeseh": (
                None if (is_64 or not native)
                else True if (dllc & _DLL_NO_SEH or se_handler_table) else False
            ),
        }
    finally:
        pe.close()


# ─────────────────────────── findings ───────────────────────────

def findings_from_mitigations(m: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Vulnerability-shaped dicts for missing mitigations; one per proven gap."""
    if not isinstance(m, dict) or m.get("format") not in {"elf", "pe"}:
        return []
    out: List[Dict[str, Any]] = []

    def add(vtype: str, severity: str, tier: str, description: str, field: str, recommendation: str) -> None:
        out.append({
            "type": vtype,
            "address": 0,
            "severity": severity,
            "description": description,
            "confidence_tier": tier,
            "recommendation": recommendation,
            "evidence": {
                "source": "binary_header",
                "mitigation": field,
                "value": m.get(field),
                "detail": m.get(f"{field}_evidence"),
                "format": m.get("format"),
                "kind": m.get("kind"),
            },
            "verification": "binary_header",
        })

    if m["format"] == "elf":
        if m.get("nx") is False:
            add("executable_stack", "high", "confirmed", f"Stack is executable ({m.get('nx_evidence')})", "nx",
                "Link with -z noexecstack and remove any object that requests an executable stack.")
        if m.get("kind") == "executable" and m.get("pie") is False:
            add("pie_disabled", "medium", "confirmed", "Executable is not position-independent (ET_EXEC), so ASLR cannot randomize its code", "pie",
                "Build with -fPIE -pie.")
        if m.get("relro") == "none":
            add("relro_missing", "low", "confirmed", "No PT_GNU_RELRO segment: GOT and other relocation targets stay writable", "relro",
                "Link with -Wl,-z,relro,-z,now.")
        if m.get("stack_canary") is False:
            add("stack_canary_absent", "low", "needs_review",
                "No stack-protector symbol (__stack_chk_fail) is referenced; functions with stack buffers may be unprotected",
                "stack_canary", "Build with -fstack-protector-strong.")
        if m.get("unsafe_rpath"):
            add("relative_rpath", "medium", "needs_review",
                f"RPATH/RUNPATH contains relative entries {m['unsafe_rpath']}; libraries may load from an attacker-writable directory",
                "unsafe_rpath", "Use absolute paths or $ORIGIN-relative entries only.")
    else:
        if m.get("nx") is False:
            add("dep_disabled", "high", "confirmed", "IMAGE_DLLCHARACTERISTICS_NX_COMPAT is not set (DEP not opted in)", "nx",
                "Link with /NXCOMPAT.")
        if m.get("aslr") is False:
            add("aslr_disabled", "medium", "confirmed", f"Image cannot be relocated by ASLR ({m.get('aslr_evidence')})", "aslr",
                "Link with /DYNAMICBASE and keep relocations.")
        if m.get("high_entropy_va") is False:
            add("high_entropy_aslr_disabled", "low", "confirmed", "64-bit image without HIGH_ENTROPY_VA (reduced ASLR entropy)", "high_entropy_va",
                "Link with /HIGHENTROPYVA.")
        if m.get("cfg") is False:
            add("cfg_disabled", "low", "confirmed", "Control Flow Guard is not enabled", "cfg", "Compile and link with /guard:cf.")
        if m.get("safeseh") is False:
            add("safeseh_missing", "low", "confirmed", "32-bit image has no SafeSEH handler table", "safeseh", "Link with /SAFESEH.")
        if m.get("gs_cookie") is False:
            add("gs_cookie_absent", "low", "needs_review",
                "Load config has no security cookie (/GS); stack buffers may be unprotected", "gs_cookie", "Compile with /GS.")
    return out
