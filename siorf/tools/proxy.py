"""
Proxy - MITM passive-traffic-capture tool for SIORF.

Runs an embedded mitmproxy instance (mitmproxy.tools.dump.DumpMaster) as a
background asyncio task on the existing event loop - not a standalone
`mitmdump` subprocess. A browser (or any HTTP client) configured to use
this proxy has its traffic transparently captured (method/url/headers/body
for both request and response) without SIORF generating any requests of
its own, unlike every attack_engine module which actively sends payloads.

TLS interception requires the client to trust mitmproxy's self-signed CA
certificate (written to confdir/mitmproxy-ca-cert.pem on first run) -
capturing HTTPS traffic without that trust step will fail per-request
(the client sees a cert validation error), which is expected browser/MITM
behavior, not a bug in this tool.

One Proxy instance = one running mitm listener; start()/stop() are
idempotent so repeated calls (e.g. from multiple API requests) are safe.
"""

import asyncio
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

try:
    from mitmproxy import http as mitm_http
    from mitmproxy import options as mitm_options
    from mitmproxy.tools.dump import DumpMaster
    MITMPROXY_AVAILABLE = True
except ImportError:
    MITMPROXY_AVAILABLE = False
    mitm_http = None
    mitm_options = None
    DumpMaster = None


class _TrafficRecorder:
    """mitmproxy addon: captures every completed request/response pair."""

    def __init__(self, max_captured: int, on_capture=None):
        self.max_captured = max_captured
        self.on_capture = on_capture
        self.captured: List[Dict[str, Any]] = []

    def response(self, flow) -> None:  # noqa: ANN001 - mitmproxy.http.HTTPFlow
        if flow.response is None:
            return
        if len(self.captured) >= self.max_captured:
            return
        entry = {
            "id": str(uuid.uuid4()),
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "request_headers": dict(flow.request.headers),
            "request_body": self._safe_text(flow.request.content),
            "status_code": flow.response.status_code,
            "response_headers": dict(flow.response.headers),
            "response_body": self._safe_text(flow.response.content),
            "timestamp": flow.request.timestamp_start or time.time(),
        }
        self.captured.append(entry)
        if self.on_capture:
            try:
                self.on_capture(entry)
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _safe_text(content: Optional[bytes]) -> Optional[str]:
        if content is None:
            return None
        # Bodies are capped at 200KB to keep in-memory capture bounded -
        # this is a passive observation tool, not a full traffic archive.
        return content[:200_000].decode("utf-8", errors="replace")


class Proxy:
    """MITM proxy tool for SIORF - passive traffic capture, no active attacks."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.listen_host = self.config.get("listen_host", "0.0.0.0")
        self.listen_port = int(self.config.get("listen_port", 8081))
        self.confdir = str(Path(self.config.get("confdir", "data/mitmproxy_ca")).expanduser())
        self.max_captured = int(self.config.get("max_captured_flows", 5000))

        self._master = None
        self._recorder: Optional[_TrafficRecorder] = None
        self._task: Optional[asyncio.Task] = None
        self._on_capture = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def set_capture_callback(self, callback) -> None:
        """Called synchronously with each captured flow dict as it arrives -
        used by the discovery pipeline to feed passive traffic into
        endpoint_data in near-real-time rather than only at stop()."""
        self._on_capture = callback
        if self._recorder:
            self._recorder.on_capture = callback

    async def start(self) -> Dict[str, Any]:
        if not MITMPROXY_AVAILABLE:
            raise RuntimeError("mitmproxy is not installed - add mitmproxy to requirements.txt")
        if self.is_running:
            return self.status()

        Path(self.confdir).mkdir(parents=True, exist_ok=True)
        opts = mitm_options.Options(
            listen_host=self.listen_host,
            listen_port=self.listen_port,
            confdir=self.confdir,
        )
        self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self._recorder = _TrafficRecorder(max_captured=self.max_captured, on_capture=self._on_capture)
        self._master.addons.add(self._recorder)

        self._task = asyncio.create_task(self._master.run())
        # master.run() binds the listener as its first step before awaiting
        # forever - yielding briefly here lets a fast failure (port already
        # in use, permission denied on the configured port) surface via
        # the task's exception before start() reports success, instead of
        # returning {"running": true} for a proxy that is already dead.
        # A slow/hanging bind still reports success optimistically (no
        # false negative), only a fast-failing bind is caught here.
        await asyncio.sleep(0.2)
        if self._task.done():
            exc = self._task.exception()
            self._task = None
            self._master = None
            self._recorder = None
            if exc:
                self.logger.error(f"Proxy failed to start on {self.listen_host}:{self.listen_port}: {exc}")
                raise RuntimeError(f"Proxy failed to start: {exc}") from exc

        self.logger.info(f"Proxy started on {self.listen_host}:{self.listen_port} (confdir={self.confdir})")
        return self.status()

    async def stop(self) -> None:
        if not self.is_running or self._master is None:
            self._recorder = None
            return
        self._master.shutdown()
        try:
            await self._task
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"Proxy shutdown task raised (non-fatal): {exc}")
        finally:
            self._task = None
            self._master = None
            # Cleared so get_captured()/clear_captured() called while
            # stopped don't silently return the previous run's stale
            # traffic - status()/get_captured() should read as empty
            # once the proxy is actually stopped, not carry over data
            # from a session that's already ended.
            self._recorder = None
            self.logger.info("Proxy stopped")

    def status(self) -> Dict[str, Any]:
        ca_cert_path = Path(self.confdir) / "mitmproxy-ca-cert.pem"
        return {
            "running": self.is_running,
            "listen_host": self.listen_host,
            "listen_port": self.listen_port,
            "captured_count": len(self._recorder.captured) if self._recorder else 0,
            "ca_cert_path": str(ca_cert_path) if ca_cert_path.exists() else None,
        }

    def get_captured(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        if not self._recorder:
            return []
        return self._recorder.captured[offset:offset + limit]

    def clear_captured(self) -> None:
        if self._recorder:
            self._recorder.captured.clear()
