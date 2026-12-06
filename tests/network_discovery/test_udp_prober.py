"""
Tests for siorf.network_discovery.udp_prober - pure BER encode/decode logic
for the SNMP GetRequest/GetResponse primitives. No network I/O involved.
"""
from siorf.network_discovery.udp_prober import (
    _ber_oid,
    _ber_small_int,
    _ber_tlv,
    decode_snmp_get_response,
    snmp_get_request_packet,
)


def _fake_get_response(oid_dotted: str, value_bytes: bytes, community: str = "public") -> bytes:
    oid = _ber_oid(oid_dotted)
    varbind = _ber_tlv(0x30, oid + value_bytes)
    varbind_list = _ber_tlv(0x30, varbind)
    pdu_body = _ber_small_int(1) + _ber_small_int(0) + _ber_small_int(0) + varbind_list
    pdu = _ber_tlv(0xA2, pdu_body)  # GetResponse-PDU
    return _ber_tlv(0x30, _ber_small_int(0) + _ber_tlv(0x04, community.encode()) + pdu)


def test_snmp_get_request_packet_has_valid_ber_structure():
    packet = snmp_get_request_packet(oid="1.3.6.1.2.1.1.1.0", community="public")
    assert packet[0] == 0x30  # outer SEQUENCE
    assert b"public" in packet


def test_decode_snmp_get_response_extracts_octet_string():
    response = _fake_get_response("1.3.6.1.2.1.1.1.0", _ber_tlv(0x04, b"Cisco IOS Software"))
    assert decode_snmp_get_response(response) == "Cisco IOS Software"


def test_decode_snmp_get_response_extracts_timeticks_as_int_string():
    # TimeTicks (application tag 0x43), value 0x1234
    response = _fake_get_response("1.3.6.1.2.1.1.3.0", bytes([0x43, 0x02, 0x12, 0x34]))
    assert decode_snmp_get_response(response) == str(0x1234)


def test_decode_snmp_get_response_returns_none_for_null_value():
    # NULL (0x05) - the exception-value encoding for noSuchObject in SNMPv1
    response = _fake_get_response("1.3.6.1.2.1.1.99.0", _ber_tlv(0x05, b""))
    assert decode_snmp_get_response(response) is None


def test_decode_snmp_get_response_never_raises_on_garbage():
    assert decode_snmp_get_response(b"") is None
    assert decode_snmp_get_response(b"\x00\x01\x02") is None
    assert decode_snmp_get_response(b"not snmp data at all") is None
