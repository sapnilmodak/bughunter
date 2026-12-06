"""
Tests for siorf.scanner_modules._smb_signing - pure SMB2 NEGOTIATE
request-building and response-parsing logic. No network I/O involved.
"""
import struct

from siorf.scanner_modules._smb_signing import (
    SMB2_NEGOTIATE_SIGNING_REQUIRED,
    build_negotiate_request,
    parse_negotiate_response_security_mode,
)


def _fake_negotiate_response(security_mode: int) -> bytes:
    header = (
        b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0) + struct.pack("<I", 0)
        + struct.pack("<H", 0) + struct.pack("<H", 1) + struct.pack("<I", 0) + struct.pack("<I", 0)
        + struct.pack("<Q", 0) + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<Q", 0)
        + b"\x00" * 16
    )
    body = struct.pack("<H", 65) + struct.pack("<H", security_mode) + b"\x00" * 60
    message = header + body
    return bytes([0x00]) + len(message).to_bytes(3, "big") + message


def test_build_negotiate_request_has_correct_nbss_length_prefix():
    request = build_negotiate_request()
    declared_len = int.from_bytes(request[1:4], "big")
    assert declared_len == len(request) - 4
    assert request[4:8] == b"\xfeSMB"


def test_parse_negotiate_response_extracts_signing_required():
    response = _fake_negotiate_response(0x0003)  # enabled + required
    assert parse_negotiate_response_security_mode(response) == 0x0003


def test_parse_negotiate_response_extracts_signing_not_required():
    response = _fake_negotiate_response(0x0001)  # enabled only
    security_mode = parse_negotiate_response_security_mode(response)
    assert security_mode == 0x0001
    assert not (security_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED)


def test_parse_negotiate_response_rejects_non_smb2_data():
    assert parse_negotiate_response_security_mode(b"not smb data") is None
    assert parse_negotiate_response_security_mode(b"") is None
    assert parse_negotiate_response_security_mode(b"\x00\x00\x00\x04junk") is None


def test_parse_negotiate_response_rejects_wrong_command():
    header = (
        b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0) + struct.pack("<I", 0)
        + struct.pack("<H", 1) + struct.pack("<H", 1) + struct.pack("<I", 0) + struct.pack("<I", 0)  # Command=1, not NEGOTIATE
        + struct.pack("<Q", 0) + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<Q", 0)
        + b"\x00" * 16
    )
    body = struct.pack("<H", 65) + struct.pack("<H", 0x0003) + b"\x00" * 60
    message = header + body
    response = bytes([0x00]) + len(message).to_bytes(3, "big") + message

    assert parse_negotiate_response_security_mode(response) is None
