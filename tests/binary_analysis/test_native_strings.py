"""Strings of a native binary: data sections before code, distinct, bounded, with file offsets."""
from siorf.binary_analysis.engine import _native_printable_strings

DATA = b"\x00" * 16 + b"code-bytes-text\x00" + b"\x01\x02short\x00" + b"https://example.invalid/api\x00https://example.invalid/api\x00" + b"A" * 900 + b"\x00"
CODE = {"Name": ".text", "PointerToRawData": 0, "SizeOfRawData": 40, "VirtualAddress": 4096, "Permissions": ["EXECUTE", "READ"]}
RODATA = {"Name": ".rdata", "PointerToRawData": 40, "SizeOfRawData": len(DATA) - 40, "VirtualAddress": 8192, "Permissions": ["READ"]}


def test_data_sections_come_first_and_values_are_distinct_and_capped():
    got = _native_printable_strings(DATA, [CODE, RODATA])
    values = [row["value"] for row in got]
    assert values[0] == "https://example.invalid/api" and values.count("https://example.invalid/api") == 1
    assert values[-1] == "code-bytes-text" and "short" not in values
    assert max(len(v) for v in values) == 500
    assert all(DATA[row["offset"]:row["offset"] + len(row["value"])].decode() == row["value"] for row in got)
    assert got[0]["section"] == ".rdata"


def test_limit_and_files_without_sections():
    assert len(_native_printable_strings(DATA, [CODE, RODATA], max_strings=1)) == 1
    assert "code-bytes-text" in [row["value"] for row in _native_printable_strings(DATA, [])]
