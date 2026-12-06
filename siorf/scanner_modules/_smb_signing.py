"""
SMB2 signing check - a minimal, read-only SMB2 NEGOTIATE exchange against
TCP/445 to read the server's SecurityMode flags. Never authenticates, never
opens a session, never touches a share - the NEGOTIATE request/response is
the very first, pre-authentication exchange in the SMB2 protocol.

Byte layout follows MS-SMB2 2.2.1.1 (packet header) and 2.2.3/2.2.4
(NEGOTIATE request/response), framed by the 4-byte NetBIOS Session Service
length prefix that direct-TCP SMB (port 445) still uses. Offers only the
2.0.2 and 2.1 dialects, which keeps the request body layout fixed-size (no
SMB 3.1.1 negotiate-context TLV to build/parse).
"""

import asyncio
import struct
from typing import Optional

_DIALECT_2_0_2 = 0x0202
_DIALECT_2_1 = 0x0210

SMB2_NEGOTIATE_SIGNING_ENABLED = 0x0001
SMB2_NEGOTIATE_SIGNING_REQUIRED = 0x0002


def build_negotiate_request() -> bytes:
    protocol_id = b"\xfeSMB"
    header = (
        protocol_id
        + struct.pack("<H", 64)   # StructureSize
        + struct.pack("<H", 0)    # CreditCharge
        + struct.pack("<I", 0)    # Status
        + struct.pack("<H", 0)    # Command = NEGOTIATE
        + struct.pack("<H", 1)    # CreditRequest
        + struct.pack("<I", 0)    # Flags
        + struct.pack("<I", 0)    # NextCommand
        + struct.pack("<Q", 0)    # MessageId
        + struct.pack("<I", 0)    # Reserved
        + struct.pack("<I", 0)    # TreeId
        + struct.pack("<Q", 0)    # SessionId
        + b"\x00" * 16            # Signature
    )
    dialects = struct.pack("<HH", _DIALECT_2_0_2, _DIALECT_2_1)
    body = (
        struct.pack("<H", 36)     # StructureSize (fixed part)
        + struct.pack("<H", 2)    # DialectCount
        + struct.pack("<H", SMB2_NEGOTIATE_SIGNING_ENABLED)  # SecurityMode (client offers signing)
        + struct.pack("<H", 0)    # Reserved
        + struct.pack("<I", 0)    # Capabilities
        + b"\x00" * 16            # ClientGuid
        + struct.pack("<Q", 0)    # ClientStartTime / Reserved2
        + dialects
    )
    message = header + body
    nbss_prefix = bytes([0x00]) + len(message).to_bytes(3, "big")
    return nbss_prefix + message


def parse_negotiate_response_security_mode(data: bytes) -> Optional[int]:
    """Returns the server's NEGOTIATE-response SecurityMode field, or None
    if `data` isn't a well-formed SMB2 NEGOTIATE response (e.g. an SMB1
    server, or a non-SMB service on the port)."""
    try:
        if len(data) < 4:
            return None
        message_len = int.from_bytes(data[1:4], "big")
        message = data[4:4 + message_len]
        if len(message) < 66:  # 64-byte header + at least 2 bytes into the body
            return None
        if message[0:4] != b"\xfeSMB":
            return None
        command = struct.unpack("<H", message[12:14])[0]
        if command != 0:  # NEGOTIATE
            return None
        security_mode = struct.unpack("<H", message[64 + 2:64 + 4])[0]
        return security_mode
    except Exception:
        return None


async def check_smb_signing(host: str, port: int = 445, timeout_seconds: float = 4.0) -> Optional[bool]:
    """Returns True if the server requires SMB signing, False if it doesn't,
    or None if the check couldn't be completed (port closed, non-SMB
    service, timeout, malformed response)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout_seconds
        )
    except Exception:
        return None

    try:
        writer.write(build_negotiate_request())
        await writer.drain()
        length_prefix = await asyncio.wait_for(reader.readexactly(4), timeout=timeout_seconds)
        message_len = int.from_bytes(length_prefix[1:4], "big")
        message = await asyncio.wait_for(reader.readexactly(message_len), timeout=timeout_seconds)
        security_mode = parse_negotiate_response_security_mode(length_prefix + message)
    except Exception:
        return None
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    if security_mode is None:
        return None
    return bool(security_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED)
