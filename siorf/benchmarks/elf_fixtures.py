"""
Header-only ELF64 builder for mitigation benchmarks and tests.

Produces files with exactly the program headers requested, so each
mitigation outcome (NX, PIE, RELRO, BIND_NOW) can be checked against a
known ground truth without shipping compiled binaries in the repo.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
ET_EXEC, ET_DYN = 2, 3
EM_X86_64, EM_AARCH64 = 62, 183
DT_NULL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 0, 24, 30, 0x6FFFFFFB


def build_elf(
    path,
    *,
    e_type: int = ET_EXEC,
    machine: int = EM_X86_64,
    stack_flags: int = PF_R | PF_W,
    gnu_stack: bool = True,
    relro: bool = False,
    interp: bool = False,
    dyn_tags: Optional[List[Tuple[int, int]]] = None,
) -> str:
    phdrs = []
    blobs = b""
    data_start = 64 + 56 * 8  # room for up to 8 program headers

    def add_blob(content: bytes) -> int:
        nonlocal blobs
        off = data_start + len(blobs)
        blobs += content
        return off

    phdrs.append((PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x1000))
    if interp:
        text = b"/lib64/ld-linux-x86-64.so.2\x00"
        off = add_blob(text)
        phdrs.append((PT_INTERP, PF_R, off, 0x400000 + off, len(text)))
    if dyn_tags is not None:
        content = b"".join(struct.pack("<QQ", t, v) for t, v in list(dyn_tags) + [(DT_NULL, 0)])
        off = add_blob(content)
        phdrs.append((PT_DYNAMIC, PF_R | PF_W, off, 0x400000 + off, len(content)))
    if gnu_stack:
        phdrs.append((PT_GNU_STACK, stack_flags, 0, 0, 0))
    if relro:
        phdrs.append((PT_GNU_RELRO, PF_R, 0, 0x400000, 0x1000))

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, 0x401000, 64, 0, 0, 64, 56, len(phdrs), 64, 0, 0)
    table = b"".join(
        struct.pack("<IIQQQQQQ", p_type, flags, off, vaddr, vaddr, size, size, 8)
        for p_type, flags, off, vaddr, size in phdrs
    ).ljust(56 * 8, b"\x00")
    with open(path, "wb") as fh:
        fh.write(header + table + blobs)
    return str(path)
