"""
Test Attack Engine - Live OOB HTTP/DNS Listeners

Proves the listeners actually receive live callbacks end to end (real
sockets, real requests) rather than being simulated - creates a canary,
fires a real HTTP request and a real raw DNS query at the listeners, and
confirms AirgappedCollaborator.observations_for() records both.
"""

import asyncio
import socket
import struct
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.attack_engine.oob_listener import (
    OOBHTTPListener, OOBDNSListener, OOBSMTPListener, OOBLDAPListener,
)


def _build_dns_query(qname: str) -> bytes:
    transaction_id = b"\xab\xcd"
    flags = struct.pack("!H", 0x0100)  # standard query, recursion desired
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    question = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in qname.split(".")
    ) + b"\x00"
    qtype_qclass = struct.pack("!HH", 1, 1)  # A, IN
    return transaction_id + flags + counts + question + qtype_qclass


async def test_oob_http_listener():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - OOB HTTP Listener (live)")
    logger.info("=" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        storage_path = str(Path(tmp) / "oob.jsonl")
        collaborator = AirgappedCollaborator(storage_path)
        canary = collaborator.create_canary("scan-1", "ssrf", "http://target.example/fetch")

        listener = OOBHTTPListener(collaborator, "127.0.0.1", 0)
        # Bind an ephemeral port directly since OOBHTTPListener takes a
        # fixed port; construct with port 0 then read back the bound port.
        started = await asyncio.to_thread(listener.start)
        try:
            assert started, "expected the HTTP listener to bind successfully"
            port = listener._server.server_address[1]

            url = f"http://127.0.0.1:{port}{canary['http_path']}"
            response_body = await asyncio.to_thread(
                lambda: urllib.request.urlopen(url, timeout=5).read()
            )
            assert response_body == b"OK"

            observations = collaborator.observations_for(canary["token"])
            assert len(observations) == 1, observations
            assert observations[0]["source"] == "live_http_listener", observations[0]

            logger.info("OK OOB HTTP listener recorded a live callback")
            return True
        finally:
            await asyncio.to_thread(listener.stop)


async def test_oob_dns_listener():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - OOB DNS Listener (live)")
    logger.info("=" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        storage_path = str(Path(tmp) / "oob.jsonl")
        collaborator = AirgappedCollaborator(storage_path)
        canary = collaborator.create_canary("scan-1", "ssrf", "http://target.example/fetch")
        qname = canary["dns_label"]

        listener = OOBDNSListener(collaborator, "oob.local", "127.0.0.1")
        started = await asyncio.to_thread(listener.start, "127.0.0.1", 0)
        try:
            assert started, "expected the DNS listener to bind successfully"
            bound_port = listener.bound_port

            query = _build_dns_query(qname)
            client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client_sock.settimeout(5)
            client_sock.sendto(query, ("127.0.0.1", bound_port))
            response, _ = client_sock.recvfrom(512)
            client_sock.close()

            assert response[:2] == query[:2], "transaction id should be echoed back"

            observations = collaborator.observations_for(canary["token"])
            assert len(observations) == 1, observations
            assert observations[0]["source"] == "live_dns_listener", observations[0]

            logger.info("OK OOB DNS listener recorded a live callback")
            return True
        finally:
            await asyncio.to_thread(listener.stop)


async def test_oob_smtp_listener():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - OOB SMTP Listener (live)")
    logger.info("=" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        storage_path = str(Path(tmp) / "oob.jsonl")
        collaborator = AirgappedCollaborator(storage_path)
        canary = collaborator.create_canary("scan-1", "ssrf", "http://target.example/fetch")
        token = canary["token"]

        listener = OOBSMTPListener(collaborator, "127.0.0.1", 0)
        started = await asyncio.to_thread(listener.start)
        try:
            assert started, "expected the SMTP listener to bind successfully"
            port = listener._server.server_address[1]

            def _dialogue():
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect(("127.0.0.1", port))
                greeting = sock.recv(4096)
                assert greeting.startswith(b"220"), greeting
                sock.sendall(b"HELO test.local\r\n")
                sock.recv(4096)
                # Embed the canary token in the envelope address - a blind
                # SSRF probe that tries to relay mail through an
                # attacker-controlled host would carry it exactly like this.
                sock.sendall(f"MAIL FROM:<{token}@siorf-oob-test.local>\r\n".encode())
                sock.recv(4096)
                sock.sendall(b"QUIT\r\n")
                sock.recv(4096)
                sock.close()

            await asyncio.to_thread(_dialogue)
            # Give the handler thread a moment to finish recording after
            # the client-side QUIT (the server-side handle() thread and
            # this client run concurrently).
            await asyncio.sleep(0.2)

            observations = collaborator.observations_for(token)
            assert len(observations) == 1, observations
            assert observations[0]["source"] == "live_smtp_listener", observations[0]

            logger.info("OK OOB SMTP listener recorded a live callback")
            return True
        finally:
            await asyncio.to_thread(listener.stop)


async def test_oob_ldap_listener():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - OOB LDAP Listener (live)")
    logger.info("=" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        storage_path = str(Path(tmp) / "oob.jsonl")
        collaborator = AirgappedCollaborator(storage_path)
        canary = collaborator.create_canary("scan-1", "rce", "http://target.example/lookup")
        token = canary["token"]

        listener = OOBLDAPListener(collaborator, "127.0.0.1", 0)
        started = await asyncio.to_thread(listener.start)
        try:
            assert started, "expected the LDAP listener to bind successfully"
            port = listener._server.server_address[1]

            def _send_bind_request():
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect(("127.0.0.1", port))
                # Not a real BER-encoded bind request - the listener only
                # scans raw bytes for the token, matching how a real
                # JNDI/LDAP-injection payload's DN/filter stays ASCII-
                # readable within its actual BER encoding.
                sock.sendall(f"cn={token},dc=siorf-oob-test,dc=local".encode())
                sock.close()

            await asyncio.to_thread(_send_bind_request)
            await asyncio.sleep(0.2)

            observations = collaborator.observations_for(token)
            assert len(observations) == 1, observations
            assert observations[0]["source"] == "live_ldap_listener", observations[0]

            logger.info("OK OOB LDAP listener recorded a live callback")
            return True
        finally:
            await asyncio.to_thread(listener.stop)


async def _run_all():
    results = [
        await test_oob_http_listener(),
        await test_oob_dns_listener(),
        await test_oob_smtp_listener(),
        await test_oob_ldap_listener(),
    ]
    return all(results)


if __name__ == "__main__":
    result = asyncio.run(_run_all())
    sys.exit(0 if result else 1)
