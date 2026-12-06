"""HTTP/CONNECT proxy that is the PoC runner's only way out.

It admits a connection only when the destination host and port are the ones in the job
the API currently has published (read from the inbox, which the PoC runner cannot
write). Names are resolved here and the checked address is the one connected to.
Loopback, link-local (cloud metadata), multicast and unspecified addresses are always
refused; private ones need SIORF_POC_EGRESS_ALLOWED_PRIVATE_NETWORKS.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

ALLOW_PRIVATE_ENV = "SIORF_POC_EGRESS_ALLOWED_PRIVATE_NETWORKS"
MAX_HEAD = 32 * 1024


class Refused(Exception):
    pass


def current_grant(inbox: Path) -> Tuple[str, List[int]]:
    jobs = [p for p in inbox.glob("job-*") if p.is_dir()]
    if len(jobs) != 1:
        raise Refused("no PoC job is running")
    try:
        egress = json.loads((jobs[0] / "job.json").read_text(encoding="utf-8"))["egress"]
        return str(egress["host"]).lower().rstrip("."), [int(p) for p in egress["ports"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Refused("the running job grants no egress") from exc


def address_allowed(address: str, allowed_private: str = "") -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if ip.is_global:
        return True
    for entry in filter(None, (e.strip() for e in allowed_private.split(","))):
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except (ValueError, TypeError):
            continue
    return False


async def open_upstream(inbox: Path, host: str, port: int):
    host = host.lower().rstrip(".")
    granted_host, ports = current_grant(inbox)
    if host != granted_host or port not in ports:
        raise Refused(f"{host}:{port} is not the authorised target of the running job")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise Refused(f"cannot resolve {host}") from exc
    allowed_private = os.environ.get(ALLOW_PRIVATE_ENV, "")
    addresses = [info[4][0] for info in infos]
    if not addresses or not all(address_allowed(a, allowed_private) for a in addresses):
        raise Refused(f"{host} resolves to a blocked address (private ranges need {ALLOW_PRIVATE_ENV})")
    error: Exception = OSError("no address")
    for address in dict.fromkeys(addresses):
        try:
            return await asyncio.wait_for(asyncio.open_connection(address, port), timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            error = exc
    raise error


async def _pipe(reader, writer) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    except (OSError, ConnectionError):
        pass
    finally:
        writer.close()


def parse_request(head: bytes) -> Tuple[str, str, int, Optional[bytes]]:
    """(method, host, port, request head to forward upstream or None for CONNECT)."""
    lines = head.decode("latin-1").split("\r\n")
    method, target, version = lines[0].split(" ", 2)
    if method.upper() == "CONNECT":
        url = urlsplit(f"//{target}")
        if url.username is not None or not url.hostname or url.port is None:
            raise Refused("malformed CONNECT target")
        return method, url.hostname, url.port, None
    url = urlsplit(target)
    if url.scheme != "http" or url.username is not None or not url.hostname:
        raise Refused("only absolute http:// requests and CONNECT are proxied")
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    headers = [line for line in lines[1:] if line and line.split(":", 1)[0].strip().lower()
               not in ("host", "connection", "proxy-connection", "proxy-authorization")]
    port = url.port or 80
    host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
    host_header = host if port == 80 else f"{host}:{port}"
    forward = [f"{method} {path} {version}", f"Host: {host_header}", *headers, "Connection: close", "", ""]
    return method, url.hostname, port, "\r\n".join(forward).encode("latin-1")


async def serve_client(inbox: Path, reader, writer) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
        method, host, port, forward = parse_request(head)
        upstream_reader, upstream_writer = await open_upstream(inbox, host, port)
    except (Refused, ValueError) as exc:
        print(f"DENY {exc}", flush=True)
        reason = str(exc).encode("ascii", errors="replace")
        writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n" + reason)
        writer.close()
        return
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
        writer.close()
        return
    print(f"ALLOW {method} {host}:{port}", flush=True)
    if forward is None:
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    else:
        upstream_writer.write(forward)
    await asyncio.gather(_pipe(reader, upstream_writer), _pipe(upstream_reader, writer))


async def serve(inbox: Path, host: str, port: int):
    return await asyncio.start_server(lambda r, w: serve_client(inbox, r, w), host, port, limit=MAX_HEAD)


async def main() -> None:
    inbox = Path(os.environ.get("SIORF_SANDBOX_EXCHANGE", "/exchange")) / "inbox"
    server = await serve(inbox, "0.0.0.0", int(os.environ.get("SIORF_POC_PROXY_PORT", "3128")))
    print("PoC egress proxy listening", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
