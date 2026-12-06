"""
Internal reverse-engineering helpers with no third-party runtime requirements.

These helpers intentionally avoid Ghidra/radare2/jadx/YARA dependencies. They
provide useful RE surfaces from the analysis data SIORF already stores.
"""

from __future__ import annotations

import base64
import hashlib
import re
import zipfile
from collections import Counter
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple


_REGISTER_TYPES = {
    "rax": "uint64_t",
    "rbx": "uint64_t",
    "rcx": "uint64_t",
    "rdx": "uint64_t",
    "rsi": "void *",
    "rdi": "void *",
    "rsp": "uintptr_t",
    "rbp": "uintptr_t",
    "eax": "uint32_t",
    "ebx": "uint32_t",
    "ecx": "uint32_t",
    "edx": "uint32_t",
    "esi": "void *",
    "edi": "void *",
    "esp": "uintptr_t",
    "ebp": "uintptr_t",
}

_KNOWN_API_TYPES = {
    "strcpy": "char *(char *dst, const char *src)",
    "strncpy": "char *(char *dst, const char *src, size_t n)",
    "strcat": "char *(char *dst, const char *src)",
    "sprintf": "int(char *str, const char *format, ...)",
    "snprintf": "int(char *str, size_t size, const char *format, ...)",
    "memcpy": "void *(void *dst, const void *src, size_t n)",
    "memmove": "void *(void *dst, const void *src, size_t n)",
    "malloc": "void *(size_t size)",
    "free": "void(void *ptr)",
    "system": "int(const char *command)",
    "execve": "int(const char *pathname, char *const argv[], char *const envp[])",
    "CreateFileA": "HANDLE(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD create, DWORD flags, HANDLE template)",
    "CreateFileW": "HANDLE(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD create, DWORD flags, HANDLE template)",
    "VirtualAlloc": "LPVOID(LPVOID address, SIZE_T size, DWORD allocation_type, DWORD protect)",
    "LoadLibraryA": "HMODULE(LPCSTR name)",
    "GetProcAddress": "FARPROC(HMODULE module, LPCSTR name)",
}


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, str):
            return int(value, 16) if value.lower().startswith("0x") else int(value)
        return int(value)
    except (TypeError, ValueError):
        return default


def _hex_addr(value: Any) -> str:
    return f"0x{_to_int(value):x}"


def _operands(inst: Dict[str, Any]) -> List[str]:
    ops = inst.get("operands", [])
    if isinstance(ops, list):
        return [str(op) for op in ops]
    if ops:
        return [str(ops)]
    return []


def _instruction_text(inst: Dict[str, Any]) -> str:
    ops = ", ".join(_operands(inst))
    return f"{inst.get('mnemonic', '')} {ops}".strip()


def _collect_instruction_window(
    instructions: List[Dict[str, Any]],
    address: Optional[int],
    limit: int,
) -> List[Dict[str, Any]]:
    if address is None:
        return instructions[:limit]
    start = 0
    for i, inst in enumerate(instructions):
        if _to_int(inst.get("address")) >= address:
            start = i
            break
    return instructions[start : start + limit]


def pseudo_decompile(
    instructions: List[Dict[str, Any]],
    functions: Optional[List[Dict[str, Any]]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    *,
    address: Optional[int] = None,
    limit: int = 240,
) -> Dict[str, Any]:
    """Generate readable C-like pseudocode from disassembly heuristics."""
    window = _collect_instruction_window(instructions, address, max(1, min(limit, 1000)))
    start_address = _to_int(window[0].get("address")) if window else (address or 0)
    function_name = f"sub_{start_address:x}"
    for fn in functions or []:
        fn_addr = _to_int(fn.get("address"))
        fn_size = _to_int(fn.get("size"))
        if fn_addr and (fn_addr == start_address or (fn_addr <= start_address < fn_addr + max(fn_size, 1))):
            function_name = str(fn.get("name") or f"sub_{fn_addr:x}")
            break

    locals_seen = _infer_stack_locals(window)
    params_seen = _infer_parameter_registers(window)
    return_type = "int"
    if any(str(inst.get("mnemonic", "")).lower() == "call" for inst in window):
        return_type = "int"
    args = ", ".join(f"{typ} {name}" for name, typ in params_seen) or "void"
    lines = [f"{return_type} {function_name}({args}) {{"]
    for local_name, local_type in locals_seen:
        lines.append(f"    {local_type} {local_name};")
    warnings: List[str] = []
    labels: set[int] = set()
    for inst in window:
        m = str(inst.get("mnemonic", "")).lower()
        for op in _operands(inst):
            target = _parse_immediate(op)
            if target is not None and m.startswith("j"):
                labels.add(target)

    for inst in window:
        addr = _to_int(inst.get("address"))
        if addr in labels:
            lines.append(f"label_{addr:x}:")
        m = str(inst.get("mnemonic", "")).lower()
        ops = _operands(inst)
        comment = f"/* {_hex_addr(addr)}: {_instruction_text(inst)} */"
        stmt = _pseudo_statement(m, ops)
        if stmt is None:
            stmt = comment
        else:
            stmt = f"{stmt} {comment}"
        lines.append(f"    {stmt}")
        if m in {"strcpy", "strcat", "sprintf"} or any(op.lower() in {"strcpy", "strcat", "sprintf"} for op in ops):
            warnings.append(f"Potential unsafe call near {_hex_addr(addr)}")
    lines.append("}")

    confidence = "medium" if window else "none"
    if len(window) < 4:
        confidence = "low"
    branch_count = sum(1 for inst in window if str(inst.get("mnemonic", "")).lower().startswith("j"))
    call_targets = [
        _sanitize_call_name(_operands(inst)[0])
        for inst in window
        if str(inst.get("mnemonic", "")).lower() == "call" and _operands(inst)
    ]
    cfg_summary = _cfg_summary(cfg or {})
    return {
        "language": "pseudo_c",
        "function": function_name,
        "start_address": _hex_addr(start_address),
        "line_count": len(lines),
        "confidence": confidence,
        "locals": [{"name": name, "type": typ} for name, typ in locals_seen],
        "parameters": [{"name": name, "type": typ} for name, typ in params_seen],
        "calls": call_targets,
        "branch_count": branch_count,
        "cfg_summary": cfg_summary,
        "warnings": warnings,
        "pseudocode": "\n".join(lines),
        "note": "Heuristic CFG/type-aware pseudo-decompilation generated internally; it is not a Ghidra/IDA-grade decompiler.",
    }


def _infer_stack_locals(instructions: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    found: Dict[str, str] = {}
    for inst in instructions:
        text = " ".join(_operands(inst)).lower()
        for match in re.finditer(r"\[(?:r|e)bp\s*([-+])\s*(0x[0-9a-f]+|\d+)\]", text):
            sign, raw = match.groups()
            off = _to_int(raw)
            if sign == "-":
                found[f"local_{off:x}"] = "uint64_t"
            else:
                found[f"arg_{off:x}"] = "uint64_t"
    return sorted(found.items())


def _infer_parameter_registers(instructions: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    order = ["rdi", "rsi", "rdx", "rcx", "r8", "r9", "edi", "esi", "edx", "ecx"]
    seen = []
    text = "\n".join(" ".join(_operands(inst)).lower() for inst in instructions[:40])
    for reg in order:
        if re.search(rf"\b{re.escape(reg)}\b", text):
            typ = _REGISTER_TYPES.get(reg, "uint64_t")
            seen.append((f"param_{reg}", typ))
        if len(seen) >= 6:
            break
    return seen


def _cfg_summary(cfg: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(cfg, dict):
        return {"nodes": 0, "edges": 0, "loops": 0}
    nodes = cfg.get("nodes") or cfg.get("basic_blocks") or []
    edges = cfg.get("edges") or []
    loops = cfg.get("loops") or []
    return {
        "nodes": len(nodes) if isinstance(nodes, list) else _to_int(nodes),
        "edges": len(edges) if isinstance(edges, list) else _to_int(edges),
        "loops": len(loops) if isinstance(loops, list) else _to_int(loops),
    }


def _parse_immediate(text: str) -> Optional[int]:
    token = str(text).strip().strip("[](),")
    try:
        return int(token, 16) if token.lower().startswith("0x") else int(token)
    except ValueError:
        return None


def _pseudo_statement(mnemonic: str, ops: List[str]) -> Optional[str]:
    if mnemonic in {"ret", "retn", "retq"}:
        return "return 0;"
    if mnemonic == "call" and ops:
        name = ops[0].strip()
        return f"{_sanitize_call_name(name)}();"
    if mnemonic == "mov" and len(ops) >= 2:
        return f"{ops[0]} = {ops[1]};"
    if mnemonic in {"lea"} and len(ops) >= 2:
        return f"{ops[0]} = &({ops[1]});"
    if mnemonic in {"add", "sub", "xor", "and", "or"} and len(ops) >= 2:
        op = {"add": "+=", "sub": "-=", "xor": "^=", "and": "&=", "or": "|="}[mnemonic]
        return f"{ops[0]} {op} {ops[1]};"
    if mnemonic == "cmp" and len(ops) >= 2:
        return f"/* compare {ops[0]} with {ops[1]} */"
    if mnemonic.startswith("j") and ops:
        target = _parse_immediate(ops[0])
        label = f"label_{target:x}" if target is not None else ops[0]
        if mnemonic == "jmp":
            return f"goto {label};"
        return f"if ({mnemonic}_condition) goto {label};"
    if mnemonic in {"push", "pop"} and ops:
        return f"/* {mnemonic} {ops[0]} */"
    return None


def _sanitize_call_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name.strip())
    if clean and clean[0].isdigit():
        clean = "sub_" + clean
    return clean or "unknown_call"


def dex_summary(data: bytes, *, max_strings: int = 200) -> Dict[str, Any]:
    """Parse enough of a DEX file for class/string triage without jadx."""
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return {"is_dex": False, "strings": [], "classes": [], "methods": []}

    def u32(off: int) -> int:
        if off < 0 or off + 4 > len(data):
            return 0
        return int.from_bytes(data[off : off + 4], "little", signed=False)

    string_ids_size = u32(56)
    string_ids_off = u32(60)
    type_ids_size = u32(64)
    type_ids_off = u32(68)
    class_defs_size = u32(96)
    class_defs_off = u32(100)
    def string_at(idx: int) -> Optional[str]:
        if not 0 <= idx < string_ids_size:
            return None
        return _read_dex_string(data, u32(string_ids_off + idx * 4))

    def type_at(idx: int) -> Optional[str]:
        if not 0 <= idx < type_ids_size:
            return None
        return string_at(u32(type_ids_off + idx * 4))

    # max_strings limits only the returned string list; names resolve by table index.
    strings = [
        s for s in (string_at(idx) for idx in range(min(string_ids_size, max_strings))) if s is not None
    ]

    class_defs: List[Dict[str, Any]] = []
    for idx in range(min(class_defs_size, 300)):
        off = class_defs_off + idx * 32
        class_idx = u32(off)
        access_flags = u32(off + 4)
        source_idx = u32(off + 16)
        class_defs.append(
            {
                "class": type_at(class_idx) or f"type_{class_idx}",
                "access_flags": access_flags,
                "source_file": string_at(source_idx),
            }
        )

    return {
        "is_dex": True,
        "version": data[4:7].decode("ascii", errors="ignore"),
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "class_count": class_defs_size,
        "strings": strings[:max_strings],
        "classes": class_defs,
        "note": "Internal DEX summary only; Java/Kotlin source decompilation requires a real decompiler.",
    }


def _read_dex_string(data: bytes, off: int) -> Optional[str]:
    if off <= 0 or off >= len(data):
        return None
    pos = off
    while pos < len(data):
        b = data[pos]
        pos += 1
        if b & 0x80 == 0:
            break
    end = data.find(b"\x00", pos)
    if end == -1:
        return None
    return data[pos:end].decode("utf-8", errors="replace")


def scan_rules(data: bytes, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Small YARA-like scanner: string/hex/regex literals with any/all/N condition."""
    matches: List[Dict[str, Any]] = []
    for rule in rules:
        name = str(rule.get("name") or "unnamed")
        condition = str(rule.get("condition") or "any").lower()
        patterns = rule.get("strings") if isinstance(rule.get("strings"), list) else []
        hits = []
        for idx, pat in enumerate(patterns):
            hit = _scan_pattern(data, pat)
            hit["id"] = _pattern_id(pat, idx)
            if hit["matched"]:
                hits.append(hit)
        matched = _evaluate_rule_condition(condition, len(patterns), len(hits))
        if matched:
            matches.append(
                {
                    "rule": name,
                    "condition": condition,
                    "hits": hits,
                    "tag": rule.get("tag"),
                    "severity": rule.get("severity", "info"),
                }
            )
    return {"matched": bool(matches), "match_count": len(matches), "matches": matches}


def _scan_pattern(data: bytes, pattern: Any) -> Dict[str, Any]:
    opts: Dict[str, Any] = pattern if isinstance(pattern, dict) else {"value": pattern}
    text = str(opts.get("value") or opts.get("pattern") or "")
    kind = str(opts.get("type") or "").lower()
    nocase = bool(opts.get("nocase"))
    wide = bool(opts.get("wide"))
    if kind == "regex" or (text.startswith("/") and text.endswith("/")):
        expr = text.strip("/")
        flags = re.IGNORECASE if nocase else 0
        offsets = [m.start() for m in re.finditer(expr.encode("utf-8", errors="ignore"), data, flags=flags)][:50]
        return {"pattern": text, "type": "regex", "matched": bool(offsets), "offsets": offsets}
    if kind == "hex" or (text.startswith("{") and text.endswith("}")):
        raw = re.sub(r"\s+", "", text.strip("{}"))
        try:
            needle = bytes.fromhex(raw)
        except ValueError:
            needle = b""
    else:
        needle = text.encode("utf-8", errors="ignore")
        if wide:
            needle = text.encode("utf-16le", errors="ignore")
    offsets = []
    if needle:
        haystack = data.lower() if nocase else data
        actual = needle.lower() if nocase else needle
        start = 0
        while True:
            pos = haystack.find(actual, start)
            if pos == -1 or len(offsets) >= 50:
                break
            offsets.append(pos)
            start = pos + 1
    return {"pattern": text, "type": kind or "string", "matched": bool(offsets), "offsets": offsets}


def _pattern_id(pattern: Any, index: int) -> str:
    if isinstance(pattern, dict):
        raw = pattern.get("id") or pattern.get("name")
        if raw:
            return str(raw)
    return f"${index + 1}"


def _evaluate_rule_condition(condition: str, total: int, hits: int) -> bool:
    if total <= 0:
        return False
    if condition == "all":
        return hits == total
    if condition == "none":
        return hits == 0
    m = re.match(r"(\d+)\s+of\s+them", condition)
    if m:
        return hits >= int(m.group(1))
    m = re.match(r"(\d+)\s*/\s*(\d+)", condition)
    if m:
        return hits >= int(m.group(1))
    return hits > 0


def recover_symbols(results: Dict[str, Any]) -> Dict[str, Any]:
    binary_info = results.get("binary_info") if isinstance(results.get("binary_info"), dict) else {}
    static_results = results.get("static_analysis") if isinstance(results.get("static_analysis"), dict) else {}
    if not static_results:
        static_results = results.get("static") if isinstance(results.get("static"), dict) else {}

    symbols: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int, str]] = set()

    def add(name: Any, address: Any = 0, kind: str = "unknown", source: str = "analysis") -> None:
        n = str(name or "").strip()
        a = _to_int(address)
        if not n and not a:
            return
        key = (n, a, kind)
        if key in seen:
            return
        seen.add(key)
        symbols.append({"name": n or f"sub_{a:x}", "address": a, "address_hex": _hex_addr(a), "kind": kind, "source": source})

    for sym in binary_info.get("symbols", []) or []:
        if isinstance(sym, dict):
            add(sym.get("name") or sym.get("Name"), sym.get("address") or sym.get("st_value"), "symbol", "parser")
    for exp in binary_info.get("exports", []) or []:
        if isinstance(exp, dict):
            add(exp.get("name") or exp.get("Name"), exp.get("address") or exp.get("RVA"), "export", "parser")
    for imp in binary_info.get("imports", []) or []:
        if isinstance(imp, dict):
            add(imp.get("function") or imp.get("name") or imp.get("Name") or imp.get("DLL"), imp.get("address") or imp.get("RVA"), "import", "parser")
    for fn in static_results.get("functions", []) or []:
        if isinstance(fn, dict):
            addr = _to_int(fn.get("address"))
            add(fn.get("name") or f"sub_{addr:x}", addr, "function", "function_recovery")

    return {"symbol_count": len(symbols), "symbols": sorted(symbols, key=lambda x: (x["address"], x["name"]))}


def infer_types(results: Dict[str, Any], instructions: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    symbols = recover_symbols(results)["symbols"]
    api_hints = []
    for sym in symbols:
        name = sym.get("name")
        if name in _KNOWN_API_TYPES:
            api_hints.append({"name": name, "prototype": _KNOWN_API_TYPES[name], "source": "known_api"})
    register_hints = [{"name": reg, "type": typ, "source": "abi"} for reg, typ in _REGISTER_TYPES.items()]
    local_hints = [{"name": name, "type": typ, "source": "stack_frame"} for name, typ in _infer_stack_locals(instructions or [])]
    parameter_hints = [{"name": name, "type": typ, "source": "register_usage"} for name, typ in _infer_parameter_registers(instructions or [])]
    return {
        "api_prototypes": api_hints,
        "register_types": register_hints,
        "local_types": local_hints,
        "parameter_types": parameter_hints,
        "note": "Heuristic type hints; full type recovery needs a decompiler/type-propagation engine.",
    }


def apply_patches(data: bytes, patches: List[Dict[str, Any]]) -> Tuple[bytes, List[Dict[str, Any]]]:
    patched = bytearray(data)
    hunks = []
    for item in patches:
        offset = _to_int(item.get("offset"), -1)
        hex_bytes = str(item.get("hex") or item.get("bytes") or "").replace(" ", "")
        try:
            new_bytes = bytes.fromhex(hex_bytes)
        except ValueError:
            raise ValueError(f"Invalid patch hex at offset {offset}: {hex_bytes!r}")
        if offset < 0 or offset + len(new_bytes) > len(patched):
            raise ValueError(f"Patch at offset {offset} exceeds file size {len(patched)}")
        old = bytes(patched[offset : offset + len(new_bytes)])
        patched[offset : offset + len(new_bytes)] = new_bytes
        hunks.append({"offset": offset, "offset_hex": _hex_addr(offset), "old_hex": old.hex(), "new_hex": new_bytes.hex(), "length": len(new_bytes)})
    return bytes(patched), hunks


def patch_preview(data: bytes, patches: List[Dict[str, Any]]) -> Dict[str, Any]:
    patched, hunks = apply_patches(data, patches)
    return {
        "file_size": len(data),
        "patch_count": len(hunks),
        "hunks": hunks,
        "original_sha256": hashlib.sha256(data).hexdigest(),
        "patched_sha256": hashlib.sha256(patched).hexdigest(),
        "patched_changed": patched != data,
    }


def debugger_plan(instructions: List[Dict[str, Any]], *, address: Optional[int] = None, steps: int = 40) -> Dict[str, Any]:
    window = _collect_instruction_window(instructions, address, max(1, min(steps, 200)))
    breakpoints = []
    for inst in window:
        m = str(inst.get("mnemonic", "")).lower()
        if m in {"call", "ret", "int", "syscall", "svc"} or m.startswith("j"):
            breakpoints.append({"address": _to_int(inst.get("address")), "address_hex": _hex_addr(inst.get("address")), "reason": m})
    return {
        "mode": "static_step_plan",
        "steps": [{"index": i, "address": _to_int(inst.get("address")), "address_hex": _hex_addr(inst.get("address")), "instruction": _instruction_text(inst)} for i, inst in enumerate(window)],
        "suggested_breakpoints": breakpoints,
        "note": "No live process debugger is launched; this is an internal step plan from stored disassembly.",
    }


def android_resource_summary(apk_bytes: bytes, *, max_files: int = 500) -> Dict[str, Any]:
    """Summarize APK resources/assets/native libs without apktool/aapt/jadx."""
    if apk_bytes[:2] != b"PK":
        return {"is_apk_like": False, "files": [], "resource_counts": {}, "native_libraries": []}
    try:
        zf = zipfile.ZipFile(BytesIO(apk_bytes), "r")
    except zipfile.BadZipFile:
        return {"is_apk_like": False, "files": [], "resource_counts": {}, "native_libraries": []}
    with zf:
        infos = zf.infolist()
        files = []
        counts: Counter[str] = Counter()
        native_libs = []
        dex_files = []
        asset_files = []
        certificates = []
        for info in infos[:max_files]:
            name = info.filename
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            top = name.split("/", 1)[0]
            counts[top] += 1
            row = {"name": name, "size": info.file_size, "compressed_size": info.compress_size, "extension": ext}
            files.append(row)
            if name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                native_libs.append({"abi": parts[1] if len(parts) > 2 else "unknown", "name": parts[-1], "path": name, "size": info.file_size})
            if name.endswith(".dex"):
                dex_files.append(row)
            if name.startswith("assets/"):
                asset_files.append(row)
            if name.startswith("META-INF/") and ext in {"rsa", "dsa", "ec", "sf"}:
                certificates.append(row)
        manifest_present = any(info.filename == "AndroidManifest.xml" for info in infos)
        resources_present = any(info.filename == "resources.arsc" for info in infos)
        return {
            "is_apk_like": True,
            "file_count": len(infos),
            "manifest_present": manifest_present,
            "resources_arsc_present": resources_present,
            "resource_counts": dict(counts),
            "dex_files": dex_files,
            "native_libraries": native_libs,
            "assets": asset_files[:100],
            "certificates": certificates,
            "files": files,
            "note": "Binary XML/resources are inventoried internally; full resource decoding needs apktool/aapt.",
        }


def instrumentation_plan(
    package_name: Optional[str],
    hooks: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Generate Frida-compatible hook script text without requiring Frida at generation time."""
    hook_rows = hooks or [
        {"kind": "java", "class": "android.webkit.WebView", "method": "loadUrl"},
        {"kind": "native", "module": None, "export": "SSL_write"},
        {"kind": "native", "module": None, "export": "connect"},
    ]
    lines = [
        "// Generated by SIORF internal RE planner",
        "setImmediate(function () {",
        "  if (Java.available) {",
        "    Java.perform(function () {",
    ]
    for hook in hook_rows:
        if str(hook.get("kind") or "java") != "java":
            continue
        klass = str(hook.get("class") or "")
        method = str(hook.get("method") or "")
        if not klass or not method:
            continue
        lines.extend(
            [
                f"      try {{",
                f"        var C = Java.use('{klass}');",
                f"        C.{method}.overloads.forEach(function (ov) {{",
                f"          ov.implementation = function () {{",
                f"            console.log('[hook] {klass}.{method}(' + JSON.stringify(arguments) + ')');",
                f"            return ov.apply(this, arguments);",
                f"          }};",
                f"        }});",
                f"      }} catch (e) {{ console.log('[hook-error] {klass}.{method}: ' + e); }}",
            ]
        )
    lines.extend(["    });", "  }"])
    for hook in hook_rows:
        if str(hook.get("kind") or "") != "native":
            continue
        export_name = str(hook.get("export") or "")
        module = hook.get("module")
        if not export_name:
            continue
        module_arg = "null" if not module else repr(str(module))
        lines.extend(
            [
                f"  try {{",
                f"    var p = Module.findExportByName({module_arg}, '{export_name}');",
                f"    if (p) Interceptor.attach(p, {{ onEnter: function (args) {{ console.log('[native] {export_name} ' + p); }} }});",
                f"  }} catch (e) {{ console.log('[native-hook-error] {export_name}: ' + e); }}",
            ]
        )
    lines.append("});")
    script = "\n".join(lines)
    return {
        "package_name": package_name,
        "hook_count": len(hook_rows),
        "hooks": hook_rows,
        "script_language": "frida_js",
        "script": script,
        "script_base64": base64.b64encode(script.encode("utf-8")).decode("ascii"),
        "note": "Plan/script generation is dependency-free. Running it still requires an authorized Frida runtime.",
    }


def fuzz_strategy_plan(results: Dict[str, Any], data: Optional[bytes] = None) -> Dict[str, Any]:
    """Recommend corpus seeds and mutation focus from static metadata."""
    binary_info = results.get("binary_info") if isinstance(results.get("binary_info"), dict) else {}
    sections = binary_info.get("sections") if isinstance(binary_info.get("sections"), list) else []
    strings = binary_info.get("extracted_strings") or []
    seeds = []
    if data:
        for size in (16, 64, 256, 1024):
            if len(data) >= size:
                seeds.append({"name": f"head_{size}", "offset": 0, "length": size, "sha256": hashlib.sha256(data[:size]).hexdigest()})
    focus_sections = []
    for sec in sections:
        if not isinstance(sec, dict):
            continue
        name = str(sec.get("Name") or sec.get("name") or "")
        perms = str(sec.get("Permissions") or sec.get("permissions") or "")
        if "EXEC" in perms.upper() or name.lower() in {".text", "__text"}:
            focus_sections.append({"name": name, "reason": "executable_code"})
    interesting_strings = [s for s in strings if isinstance(s, str) and any(tok in s.lower() for tok in ("http", "cmd", "key", "token", "pass", "/"))][:100]
    return {
        "recommended_strategies": ["coverage", "havoc", "boundary", "dictionary"],
        "seed_count": len(seeds),
        "seeds": seeds,
        "focus_sections": focus_sections,
        "dictionary_terms": interesting_strings,
        "note": "Internal fuzz planning only; deeper AFL++-style instrumentation still requires a dedicated fuzzer runtime.",
    }
