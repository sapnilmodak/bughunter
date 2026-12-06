"""
Minimal but structurally valid ELF64 ET_DYN (shared object) for integration tests.

Produces a real x86-64 .text section (NOP sled + RET) so the production disassembler
returns instructions — not a magic-byte stub.
"""

from __future__ import annotations

import struct
from typing import Final

ET_DYN: Final[int] = 3
EM_X86_64: Final[int] = 62
SHT_PROGBITS: Final[int] = 1
SHT_STRTAB: Final[int] = 3
SHF_ALLOC: Final[int] = 0x2
SHF_EXECINSTR: Final[int] = 0x4


def _align8(n: int) -> int:
    return (n + 7) // 8 * 8


def build_elf64_x86_64_minimal_so() -> bytes:
    """
    Return bytes of a tiny x86_64 shared object with one executable .text section.

    Layout matches what ELFParser expects (section table + .shstrtab).
    """
    code = bytes([0x90] * 8) + b"\xc3"  # NOP ×8, RET
    off_text = 0x1000
    text_file_size = 0x100
    text_padded = code.ljust(text_file_size, b"\x90")

    shstrtab = b"\x00.text\x00.shstrtab\x00"
    off_shstr = off_text + text_file_size
    off_shdr = _align8(off_shstr + len(shstrtab))
    total = off_shdr + 64 * 3

    img = bytearray(total)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + 8 * b"\x00"
    hdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_DYN,
        EM_X86_64,
        1,
        off_text,  # e_entry
        0,  # e_phoff — no program headers
        off_shdr,
        0,  # e_flags
        64,
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx -> .shstrtab
    )
    assert len(hdr) == 64
    img[0:64] = hdr
    img[off_text : off_text + text_file_size] = text_padded
    img[off_shstr : off_shstr + len(shstrtab)] = shstrtab

    sh_null = b"\x00" * 64
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        1,  # sh_name
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        off_text,
        off_text,
        text_file_size,
        0,
        0,
        16,
        0,
    )
    sh_str = struct.pack(
        "<IIQQQQIIQQ",
        7,  # sh_name -> ".shstrtab"
        SHT_STRTAB,
        0,
        0,
        off_shstr,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    img[off_shdr : off_shdr + 64] = sh_null
    img[off_shdr + 64 : off_shdr + 128] = sh_text
    img[off_shdr + 128 : off_shdr + 192] = sh_str
    return bytes(img)
