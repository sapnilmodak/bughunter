"""Real reachability probes for controllers and endpoints. Explicit timeouts everywhere; TLS is verified (certificate chain + hostname) with TLS 1.2 as the floor (TLS 1.3
is negotiated whenever both sides support it, which is what current Python/OpenSSL do). Tests inject a fake with the same two methods."""
from __future__ import annotations

import asyncio
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


def _ctx(cadata: Optional[str] = None) -> ssl.SSLContext:
    c = ssl.create_default_context()
    if cadata:
        c.load_verify_locations(cadata=cadata)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


class Prober:
    async def http_get(self, url: str, timeout: float = 5.0, cadata: Optional[str] = None) -> Dict[str, Any]:
        """GET `url` (https only) and report status/latency. Any status < 500 means the service answered; a transport/TLS failure is reported, never swallowed."""
        if not url.lower().startswith("https://"):
            return {"ok": False, "status": None, "ms": 0.0, "error": "only https:// endpoints are probed"}
        t0 = time.perf_counter()

        def run() -> Dict[str, Any]:
            req = urllib.request.Request(url, method="GET", headers={"User-Agent": "anaveshak-health-probe/1"})
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=_ctx(cadata)) as r:        # noqa: S310 (https only, checked above)
                    return {"ok": r.status < 500, "status": r.status, "error": None}
            except urllib.error.HTTPError as exc:
                return {"ok": exc.code < 500, "status": exc.code, "error": None if exc.code < 500 else f"HTTP {exc.code}"}
            except Exception as exc:
                return {"ok": False, "status": None, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}

        try:
            res = await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, run), timeout + 1)
        except asyncio.TimeoutError:
            res = {"ok": False, "status": None, "error": "timeout"}
        res["ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return res

    async def tls_probe(self, host: str, port: int, timeout: float = 5.0, cadata: Optional[str] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=_ctx(cadata), server_hostname=host), timeout)
            ssl_obj = w.get_extra_info("ssl_object")
            ver = ssl_obj.version() if ssl_obj else None
            cert = ssl_obj.getpeercert() if ssl_obj else None
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            return {"ok": True, "ms": round((time.perf_counter() - t0) * 1000, 1), "tls_version": ver, "peer_not_after": (cert or {}).get("notAfter"), "error": None}
        except asyncio.TimeoutError:
            return {"ok": False, "ms": round((time.perf_counter() - t0) * 1000, 1), "tls_version": None, "peer_not_after": None, "error": "timeout"}
        except Exception as exc:
            return {"ok": False, "ms": round((time.perf_counter() - t0) * 1000, 1), "tls_version": None, "peer_not_after": None, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
