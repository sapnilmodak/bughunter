"""
Metasploit orchestration adapter - drives the OPERATOR'S OWN Metasploit via its
RPC service (msfrpcd). The platform bundles nothing and installs no exploits; it
connects to a Metasploit instance the operator runs and points it at a target,
then captures the console output as evidence.

Safety model (enforced by the API layer that calls this, not here):
  * the target MUST be an active authorized_targets row (is_authorized) before
    any module is run - this adapter never checks scope itself, so callers must;
  * every run is audited by the caller;
  * this is operator-driven: a module + options are supplied per call, no
    automatic exploitation chaining, post-exploitation or persistence.

Degrades gracefully: if msfrpcd is unreachable or msgpack is missing, every
function returns {"available": False, "reason": ...} instead of raising.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_CONTENT_TYPE = "binary/message-pack"


@dataclass
class MsfConn:
    """Connection to the operator's msfrpcd. Credentials are supplied per call
    (from the request / operator config); nothing is persisted here."""
    host: str
    port: int = 55553
    username: str = "msf"
    password: str = ""
    ssl: bool = True
    timeout: float = 30.0

    @property
    def base_url(self) -> str:
        scheme = "https" if self.ssl else "http"
        return f"{scheme}://{self.host}:{int(self.port)}/api/"


def _unavailable(reason: str) -> Dict[str, Any]:
    return {"available": False, "reason": reason}


async def _rpc(conn: MsfConn, method: str, *args: Any) -> Any:
    """One msgpack-RPC call to msfrpcd. Raises on transport error."""
    import httpx
    import msgpack

    body = msgpack.packb([method, *args], use_bin_type=True)
    async with httpx.AsyncClient(timeout=conn.timeout, verify=False) as client:
        resp = await client.post(conn.base_url, content=body,
                                 headers={"Content-Type": _CONTENT_TYPE})
        resp.raise_for_status()
        return msgpack.unpackb(resp.content, raw=False)


async def _login(conn: MsfConn) -> str:
    """Return an auth token or raise RuntimeError on bad credentials."""
    result = await _rpc(conn, "auth.login", conn.username, conn.password)
    if isinstance(result, dict) and result.get("result") == "success" and result.get("token"):
        return str(result["token"])
    raise RuntimeError("metasploit authentication failed")


async def msf_status(conn: MsfConn) -> Dict[str, Any]:
    """Probe the operator's msfrpcd: reachable? authenticated? version + counts."""
    try:
        import msgpack  # noqa: F401
    except Exception:  # noqa: BLE001
        return _unavailable("python msgpack is not installed")
    try:
        token = await _login(conn)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"could not reach/authenticate msfrpcd: {exc}")
    try:
        version = await _rpc(conn, "core.version", token)
        try:
            await _rpc(conn, "auth.logout", token, token)
        except Exception:  # noqa: BLE001
            pass
        return {
            "available": True,
            "version": (version or {}).get("version"),
            "ruby": (version or {}).get("ruby"),
            "api": (version or {}).get("api"),
        }
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"authenticated but version probe failed: {exc}")


def _quote(value: Any) -> str:
    return str(value).replace("\n", " ").replace("\r", " ")


async def msf_run_module(
    conn: MsfConn,
    module_type: str,
    module_name: str,
    options: Dict[str, Any],
    rhosts: str,
    *,
    read_timeout: float = 120.0,
) -> Dict[str, Any]:
    """Run ONE module against rhosts via a fresh msf console and return the
    captured output. The caller MUST already have authorized `rhosts`.

    module_type: 'auxiliary' | 'exploit' | 'post' (operator-chosen).
    """
    try:
        import msgpack  # noqa: F401
    except Exception:  # noqa: BLE001
        return _unavailable("python msgpack is not installed")

    module_type = str(module_type or "").strip().lower()
    if module_type not in ("auxiliary", "exploit", "post", "scanner"):
        return {"available": True, "ran": False, "error": f"unsupported module_type {module_type!r}"}
    module_name = str(module_name or "").strip().strip("/")
    if not module_name:
        return {"available": True, "ran": False, "error": "module_name required"}

    try:
        token = await _login(conn)
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"could not reach/authenticate msfrpcd: {exc}")

    cid: Optional[str] = None
    try:
        created = await _rpc(conn, "console.create", token)
        cid = str((created or {}).get("id"))
        if not cid or cid == "None":
            return {"available": True, "ran": False, "error": "could not create msf console"}

        lines: List[str] = [f"use {module_type}/{module_name}"]
        lines.append(f"set RHOSTS {_quote(rhosts)}")
        for key, val in (options or {}).items():
            k = str(key).strip().upper()
            if k in ("RHOSTS",) or not k.isidentifier():
                continue
            lines.append(f"set {k} {_quote(val)}")
        lines.append("run")
        await _rpc(conn, "console.write", token, cid, "\n".join(lines) + "\n")

        output = []
        deadline = time.time() + read_timeout
        prompt = None
        while time.time() < deadline:
            chunk = await _rpc(conn, "console.read", token, cid)
            if isinstance(chunk, dict):
                data = chunk.get("data")
                if data:
                    output.append(data if isinstance(data, str) else str(data))
                prompt = chunk.get("prompt")
                if not chunk.get("busy"):
                    # one more read can arrive right as it goes idle
                    await _rpc(conn, "console.write", token, cid, "\n")
                    tail = await _rpc(conn, "console.read", token, cid)
                    if isinstance(tail, dict) and tail.get("data"):
                        output.append(str(tail["data"]))
                    break
            await _async_sleep(0.8)

        sessions = await _rpc(conn, "session.list", token)
        session_ids = list(sessions.keys()) if isinstance(sessions, dict) else []
        return {
            "available": True,
            "ran": True,
            "module": f"{module_type}/{module_name}",
            "rhosts": rhosts,
            "output": "".join(output)[:20000],
            "prompt": prompt,
            "sessions_opened": session_ids,
            "session_count": len(session_ids),
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug("msf run failed: %s", exc)
        return {"available": True, "ran": False, "error": f"module run failed: {exc}"}
    finally:
        if cid:
            try:
                await _rpc(conn, "console.destroy", token, cid)
            except Exception:  # noqa: BLE001
                pass
        try:
            await _rpc(conn, "auth.logout", token, token)
        except Exception:  # noqa: BLE001
            pass


async def _async_sleep(seconds: float) -> None:
    import asyncio
    await asyncio.sleep(seconds)
