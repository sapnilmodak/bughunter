"""
UDP Protocol Prober - minimal, read-only liveness probes for a small set of
common UDP services (DNS/53, NTP/123, SNMP/161).

UDP scanning is inherently ambiguous without raw-socket visibility into ICMP
port-unreachable replies (which this module deliberately does not use, same
"no raw sockets" stance as siorf/recon/port_scanner.py and
siorf/network_discovery/host_discovery.py): silence just means "no response
within the timeout," not "closed." So this only ever reports a port as
"open" when a real response was received - it never reports "closed" or
"filtered" for UDP.

The SNMP probe queries sysDescr.0 (1.3.6.1.2.1.1.1.0) using the well-known
default "public" community string - a single read-only informational query,
not a brute-force or credential attack.
"""

import asyncio
import struct
from typing import Any, Dict, List, Optional

from siorf.network_discovery.models import NetworkPortResult
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _dns_probe_packet() -> bytes:
    # 12-byte header: id, flags (standard query), qdcount=1, an/ns/ar=0
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    # QNAME "." (root) + QTYPE=NS(2) + QCLASS=IN(1)
    question = b"\x00" + struct.pack(">HH", 2, 1)
    return header + question


def _ntp_probe_packet() -> bytes:
    # LI=0, VN=3, Mode=3 (client); rest of the 48-byte NTPv3 request is zero.
    return bytes([0x1B]) + b"\x00" * 47


def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_small_int(value: int) -> bytes:
    return _ber_tlv(0x02, bytes([value & 0x7F]))


def _ber_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p < 128:
            body += bytes([p])
            continue
        chunks: List[int] = []
        n = p
        while n:
            chunks.insert(0, n & 0x7F)
            n >>= 7
        for i in range(len(chunks) - 1):
            chunks[i] |= 0x80
        body += bytes(chunks)
    return _ber_tlv(0x06, body)


def snmp_get_request_packet(oid: str = "1.3.6.1.2.1.1.1.0", community: str = "public") -> bytes:
    oid_bytes = _ber_oid(oid)
    varbind = _ber_tlv(0x30, oid_bytes + _ber_tlv(0x05, b""))  # OID + NULL
    varbind_list = _ber_tlv(0x30, varbind)
    pdu_body = _ber_small_int(1) + _ber_small_int(0) + _ber_small_int(0) + varbind_list
    pdu = _ber_tlv(0xA0, pdu_body)  # GetRequest-PDU
    message = _ber_tlv(0x30, _ber_small_int(0) + _ber_tlv(0x04, community.encode()) + pdu)
    return message


def _snmp_probe_packet(community: str = "public") -> bytes:
    return snmp_get_request_packet(oid="1.3.6.1.2.1.1.1.0", community=community)


def _ber_read_tlv(data: bytes, offset: int):
    tag = data[offset]
    offset += 1
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80:
        num_bytes = length_byte & 0x7F
        length = int.from_bytes(data[offset:offset + num_bytes], "big")
        offset += num_bytes
    else:
        length = length_byte
    value = data[offset:offset + length]
    offset += length
    return tag, value, offset


def decode_snmp_get_response(data: bytes) -> Optional[str]:
    """
    Decode an SNMPv1 GetResponse for the single varbind this module ever
    requests, returning its value as a string (or None for noSuchObject /
    a malformed response). Only handles the exact structure snmp_get()
    produces a request for - not a general-purpose ASN.1/SNMP decoder.
    """
    try:
        _, message_body, _ = _ber_read_tlv(data, 0)
        _, _version, off = _ber_read_tlv(message_body, 0)
        _, _community, off = _ber_read_tlv(message_body, off)
        _, pdu_body, _ = _ber_read_tlv(message_body, off)
        _, _request_id, off2 = _ber_read_tlv(pdu_body, 0)
        _, _error_status, off2 = _ber_read_tlv(pdu_body, off2)
        _, _error_index, off2 = _ber_read_tlv(pdu_body, off2)
        _, varbind_list, _ = _ber_read_tlv(pdu_body, off2)
        _, varbind, _ = _ber_read_tlv(varbind_list, 0)
        _, _oid_bytes, off3 = _ber_read_tlv(varbind, 0)
        value_tag, value_bytes, _ = _ber_read_tlv(varbind, off3)

        if value_tag == 0x04:  # OCTET STRING
            return value_bytes.decode("utf-8", errors="replace")
        if value_tag in (0x02, 0x41, 0x42, 0x43, 0x44, 0x45):  # INTEGER/Counter/Gauge/TimeTicks/Opaque/Counter64
            return str(int.from_bytes(value_bytes, "big"))
        if value_tag == 0x06:  # OBJECT IDENTIFIER
            return value_bytes.hex()
        return None  # NULL (0x05) covers noSuchObject/noSuchInstance/endOfMibView in SNMPv1 exception encodings
    except Exception:
        return None


_PROBES = {
    53: ("dns", _dns_probe_packet),
    123: ("ntp", _ntp_probe_packet),
    161: ("snmp", _snmp_probe_packet),
}


class _EchoProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.response: Optional[bytes] = None
        self.done = asyncio.Event()

    def datagram_received(self, data: bytes, addr) -> None:
        self.response = data
        self.done.set()

    def error_received(self, exc: Exception) -> None:
        self.done.set()


class UdpProber:
    """Best-effort UDP liveness probe for a small, fixed set of ports."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.enabled = bool(self.config.get("udp_probe_enabled", False))
        self.timeout_seconds = float(self.config.get("udp_probe_timeout", 1.5))

    async def probe_host(self, ip: str) -> List[NetworkPortResult]:
        if not self.enabled:
            return []
        results: List[NetworkPortResult] = []
        for port, (service_name, packet_builder) in _PROBES.items():
            try:
                got_response = await self._probe_one(ip, port, packet_builder())
            except Exception as exc:  # noqa: BLE001
                logger.debug("UDP probe error for %s:%s - %s", ip, port, exc)
                continue
            if got_response:
                results.append(NetworkPortResult(
                    ip=ip, port=port, protocol="udp", state="open", service_guess=service_name,
                ))
        return results

    async def _probe_one(self, ip: str, port: int, packet: bytes) -> bool:
        loop = asyncio.get_event_loop()
        transport = None
        try:
            # create_datagram_endpoint itself has no built-in timeout - on
            # some platform/network combinations, resolving a route to an
            # unreachable destination can stall this call well past
            # timeout_seconds if it isn't bounded explicitly (the same class
            # of hang siorf/network_discovery/host_discovery.py's
            # _tcp_probe_any fix addresses for TCP connects).
            transport, protocol = await asyncio.wait_for(
                loop.create_datagram_endpoint(_EchoProtocol, remote_addr=(ip, port)),
                timeout=self.timeout_seconds,
            )
            transport.sendto(packet)
            try:
                await asyncio.wait_for(protocol.done.wait(), timeout=self.timeout_seconds)
            except asyncio.TimeoutError:
                return False
            return protocol.response is not None
        finally:
            if transport is not None:
                transport.close()
