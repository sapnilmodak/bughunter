"""Authenticated transport to the control plane.

* HTTPS only; TLS >= 1.2 (1.3 negotiated when both sides support it); the server certificate is verified against an explicitly configured CA bundle (hostname verification ON).
* mTLS: the agent presents its client certificate; a gateway served with CERT_REQUIRED refuses a client without one before any HTTP is spoken.
* Every request is additionally signed with the certificate's private key (method, path, body digest, timestamp), which is what binds it to ONE agent identity at the application layer.
* Bounded: connect/read timeouts, a maximum number of attempts with exponential backoff and jitter, a response-size cap, a request-size cap, a correlation id on every call, and an explicit
  protocol version header. No proxying tricks, no disguised traffic, no fallback to plain HTTP.
"""
from __future__ import annotations

import http.client
import json
import random
import ssl
import time
import uuid
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from anaveshak_agent import PROTOCOL_VERSION, VERSION
from anaveshak_agent.identity import IdentityManager
from anaveshak_agent.protocol import MAX_ARTIFACT, canonical, heartbeat_message, request_message

MAX_RESPONSE = 8 * 1024 * 1024          # JSON API responses
MAX_DOWNLOAD = MAX_ARTIFACT             # raw responses (release artifacts); the update manager then requires the exact signed size and SHA-256
MAX_REQUEST = 1_400_000


class TransportError(Exception):
    def __init__(self, kind: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.kind, self.status = kind, status          # kind: network | tls | http | auth | protocol | size


class Transport:
    def __init__(self, base_url: str, identity: IdentityManager, server_ca_file: str, *, connect_timeout: float = 5.0, read_timeout: float = 30.0, max_attempts: int = 4,
                 backoff_base: float = 0.5, backoff_cap: float = 30.0, clock=time.time, sleep=time.sleep, use_client_cert: bool = True):
        u = urlparse(base_url)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("the control plane URL must be https://host[:port]")
        self.host, self.port = u.hostname, u.port or 443
        self.identity, self.server_ca_file = identity, server_ca_file
        self.connect_timeout, self.read_timeout, self.max_attempts = connect_timeout, read_timeout, max_attempts
        self.backoff_base, self.backoff_cap, self.clock, self.sleep = backoff_base, backoff_cap, clock, sleep
        self.use_client_cert = use_client_cert
        self.last_ok: Optional[float] = None
        self.consecutive_failures = 0

    def _context(self, with_cert: bool) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=self.server_ca_file)
        if with_cert and self.use_client_cert and self.identity.has_identity():
            self.identity.check_key_permissions()
            ctx.load_cert_chain(self.identity.cert_path, self.identity.key_path)
        return ctx

    def _once(self, method: str, path: str, body: bytes, headers: Dict[str, str], with_cert: bool, max_response: int = MAX_RESPONSE) -> Tuple[int, bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.connect_timeout, context=self._context(with_cert))
        try:
            conn.connect()
            conn.sock.settimeout(self.read_timeout)
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            data = r.read(max_response + 1)
            if len(data) > max_response:
                raise TransportError("size", "response exceeds the maximum size")
            return r.status, data
        finally:
            conn.close()

    def request(self, method: str, path: str, payload: Any = None, *, signed: bool = True, agent_id: Optional[str] = None, raw: bool = False, with_cert: bool = True) -> Any:
        body = canonical(payload) if payload is not None else b""
        if len(body) > MAX_REQUEST:
            raise TransportError("size", "request exceeds the maximum size")
        corr = str(uuid.uuid4())
        last: Optional[Exception] = None
        for attempt in range(self.max_attempts):
            headers = {"Content-Type": "application/json", "User-Agent": f"anaveshak-agent/{VERSION}", "X-Anaveshak-Protocol": str(PROTOCOL_VERSION), "X-Correlation-Id": corr, "Accept": "application/json"}
            if signed:
                ts = float(self.clock())                         # fresh timestamp per attempt: a replayed attempt is rejected by the server's monotonic check
                headers.update({"X-Agent-Id": agent_id or "", "X-Agent-Ts": repr(ts), "X-Agent-Sig": self.identity.sign(request_message(agent_id or "", ts, method, path, body))})
            try:
                status, data = self._once(method, path, body, headers, with_cert, MAX_DOWNLOAD if raw else MAX_RESPONSE)
            except ssl.SSLError as exc:
                last = TransportError("tls", f"TLS failure: {type(exc).__name__}")
            except (OSError, http.client.HTTPException) as exc:
                last = TransportError("network", f"{type(exc).__name__}")
            except TransportError as exc:
                last = exc
            else:
                if status in (401, 403):
                    self.consecutive_failures += 1
                    raise TransportError("auth", "the control plane rejected this agent's credentials", status)
                if status == 429 or status >= 500:
                    last = TransportError("http", f"server returned {status}", status)
                elif status >= 400:
                    self.consecutive_failures += 1
                    raise TransportError("http", f"server returned {status}: {data[:200].decode(errors='replace')}", status)
                else:
                    self.last_ok, self.consecutive_failures = self.clock(), 0
                    if raw:
                        return data
                    try:
                        return json.loads(data) if data else {}
                    except ValueError:
                        raise TransportError("protocol", "response is not JSON")
            if isinstance(last, TransportError) and last.kind in ("tls", "size"):
                self.consecutive_failures += 1
                raise last                                            # retrying cannot fix a certificate problem
            if attempt + 1 < self.max_attempts:
                self.sleep(min(self.backoff_cap, self.backoff_base * (2 ** attempt)) * random.uniform(0.5, 1.0))
        self.consecutive_failures += 1
        raise last if last else TransportError("network", "request failed")

    def heartbeat(self, agent_id: str, report: Dict[str, Any]) -> Dict[str, Any]:
        ts = float(self.clock())
        body = {"agent_id": agent_id, "ts": ts, "report": report, "signature": self.identity.sign(heartbeat_message(agent_id, ts, report))}
        return self.request("POST", "/api/v1/redteam/gateway/heartbeat", body, signed=False)
