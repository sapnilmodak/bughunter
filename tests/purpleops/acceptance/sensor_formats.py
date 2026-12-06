"""Normalizes the REAL output of Zeek and Suricata. Both tools process one synthetic capture; this script then feeds every line they wrote through the platform's normalizer.

  python sensor_formats.py make <dir>      writes capture.pcap (DNS query + TCP handshake and HTTP request)
  python sensor_formats.py check <dir>     reads <dir>/zeek/*.log and <dir>/suricata/eve.json"""
import glob
import json
import os
import socket
import struct
import sys
import time


def checksum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip_packet(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + payload


def segment(src, dst, sport, dport, seq, ack, flags, data=b""):
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(head) + len(data))
    return head[:16] + struct.pack("!H", checksum(pseudo + head + data)) + head[18:] + data


def udp(src, dst, sport, dport, data):
    head = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    return head + data


def make(d: str) -> None:
    c, s = "10.0.0.1", "10.0.0.2"
    name = b"".join(bytes([len(x)]) + x for x in b"anaveshak-test.example".split(b".")) + b"\0"
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + name + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(s)
    request = b"GET /health HTTP/1.1\r\nHost: anaveshak-test.example\r\nUser-Agent: anaveshak-test\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    packets = [ip_packet(c, s, 17, udp(c, s, 40000, 53, query), 1), ip_packet(s, c, 17, udp(s, c, 53, 40000, answer), 2),
               ip_packet(c, s, 6, segment(c, s, 40100, 80, 100, 0, 0x02), 3), ip_packet(s, c, 6, segment(s, c, 80, 40100, 900, 101, 0x12), 4), ip_packet(c, s, 6, segment(c, s, 40100, 80, 101, 901, 0x10), 5),
               ip_packet(c, s, 6, segment(c, s, 40100, 80, 101, 901, 0x18, request), 6), ip_packet(s, c, 6, segment(s, c, 80, 40100, 901, 101 + len(request), 0x18, response), 7),
               ip_packet(c, s, 6, segment(c, s, 40100, 80, 101 + len(request), 901 + len(response), 0x11), 8), ip_packet(s, c, 6, segment(s, c, 80, 40100, 901 + len(response), 102 + len(request), 0x11), 9),
               ip_packet(c, s, 6, segment(c, s, 40100, 80, 102 + len(request), 902 + len(response), 0x10), 10)]
    now = int(time.time()) - 60
    with open(os.path.join(d, "capture.pcap"), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(packets):
            frame = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + p
            f.write(struct.pack("<IIII", now, i * 1000, len(frame), len(frame)) + frame)
    with open(os.path.join(d, "test.rules"), "w") as f:
        f.write('alert udp any any -> any 53 (msg:"synthetic test lookup"; content:"anaveshak-test"; sid:9000001; rev:1; metadata: mitre_technique_id T1071.004;)\n')


def check(d: str) -> None:
    from siorf.purpleops.telemetry.normalize import Rejected, normalize
    result = {}
    for fmt, files in (("zeek", sorted(glob.glob(os.path.join(d, "zeek", "*.log")))), ("suricata_eve", [os.path.join(d, "suricata", "eve.json")])):
        seen, rejected = {}, {}
        for path in files:
            for line in open(path, encoding="utf-8"):
                if not line.startswith("{"):
                    continue
                rec = json.loads(line)
                if fmt == "zeek":                           # the log's name is its path, as a forwarder adds it
                    rec.setdefault("_path", os.path.basename(path)[:-4])
                try:
                    ev, _ = normalize(fmt, rec, time.time())
                    seen.setdefault(ev["event_type"], []).append({k: ev[k] for k in ("category", "src_ip", "dst_ip", "rule_ref", "severity", "techniques", "correlation_ref")})
                except Rejected as exc:
                    kind = rec.get("event_type") or rec.get("_path")
                    rejected.setdefault(f"{kind}: {exc}", 0)
                    rejected[f"{kind}: {exc}"] += 1
        result[fmt] = {"accepted": {k: len(v) for k, v in seen.items()}, "rejected": rejected, "sample": {k: v[0] for k, v in seen.items()}}
    print(json.dumps(result, indent=1))
    z, s = result["zeek"]["sample"], result["suricata_eve"]["sample"]
    assert z["dns"]["category"] == "dns" and z["conn"]["src_ip"] == "10.0.0.1" and z["http"]["category"] == "application", z
    assert s["alert"]["rule_ref"] == "9000001" and s["alert"]["techniques"] == ["T1071.004"] and s["alert"]["category"] == "ids_alert" and s["dns"]["category"] == "dns", s
    print("SENSOR FORMATS OK")


if __name__ == "__main__":
    {"make": make, "check": check}[sys.argv[1]](sys.argv[2])
