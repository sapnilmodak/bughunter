"""Section span / executable detection used by static disassembly."""

from siorf.binary_analysis.engine import _section_file_span, _section_is_executable


def test_pe_section_span():
    sec = {
        "Name": ".text",
        "PointerToRawData": 1024,
        "SizeOfRawData": 512,
        "VirtualAddress": 4096,
        "Permissions": ["EXECUTE", "READ"],
    }
    assert _section_file_span(sec) == (1024, 512, 4096)
    assert _section_is_executable(sec) is True


def test_elf_section_span_and_execute():
    sec = {
        "Name": ".text",
        "sh_offset": 2048,
        "sh_size": 256,
        "sh_addr": 0x401000,
        "Permissions": ["READ", "ALLOC", "EXECUTE"],
    }
    assert _section_file_span(sec) == (2048, 256, 0x401000)
    assert _section_is_executable(sec) is True


def test_macho_section_by_name():
    sec = {
        "name": "__text",
        "segment": "__TEXT",
        "offset": 16384,
        "size": 8192,
        "addr": 0x100000000,
        "flags": 0x80000400,
    }
    assert _section_file_span(sec) == (16384, 8192, 0x100000000)
    assert _section_is_executable(sec) is True


def test_non_executable_data_section():
    sec = {"Name": ".data", "sh_offset": 100, "sh_size": 50, "sh_addr": 0x5000, "Permissions": ["WRITE", "ALLOC"]}
    assert _section_is_executable(sec) is False
