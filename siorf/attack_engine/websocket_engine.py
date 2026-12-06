"""
WebSocket Engine - WebSocket-specific attack testing.

Endpoint-level: for a detected ws:// or wss:// endpoint, checks origin
validation (does the server accept a handshake from an untrusted Origin?),
authentication-on-upgrade (does the server accept a connection with no
auth cookie/token at all?), and fuzzes a few message frames post-connect
to look for anomalous server responses (errors, stack traces, or a
connection that silently accepts malformed input the way it would
malformed-input handling gaps in HTTP request bodies).

Every check opens its own short-lived connection and closes it immediately
after - this engine never holds a connection open or sends a sustained
volume of messages (no WebSocket flood/DoS testing, consistent with this
codebase's app-layer-only DoS testing policy).
"""

import asyncio
import json
from typing import Any, Dict, List, Optional

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient

_FUZZ_FRAMES = [
    "",
    "{",
    '{"type": "' + "A" * 5000 + '"}',
    json.dumps({"type": "__proto__", "value": {"polluted": True}}),
    "\x00\x01\x02",
]


class WebSocketEngine:
    """WebSocket attack engine for SIORF."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))

        from siorf.core.attack_engine_base import AttackEngineBase
        self.base = AttackEngineBase(config=config)

        self.connect_timeout_seconds = float(self.config.get("websocket_connect_timeout", 8.0))
        self.receive_timeout_seconds = float(self.config.get("websocket_receive_timeout", 3.0))
        self.hostile_origin = self.config.get(
            "websocket_hostile_origin", "https://attacker-controlled.example"
        )

    def is_websocket_endpoint(self, endpoint: str) -> bool:
        return endpoint.lower().startswith(("ws://", "wss://"))

    async def test(
        self, endpoint: str, session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Run all WebSocket checks against one endpoint. Returns [] if not a ws(s):// endpoint."""
        if not self.is_websocket_endpoint(endpoint):
            return []

        is_valid, reason = await self.base.validate_scope(endpoint)
        if not is_valid:
            self.logger.warning(f"Out of scope: {reason}")
            return []

        self.logger.info(f"Testing WebSocket endpoint {endpoint}")
        findings: List[Dict[str, Any]] = []

        origin_finding = await self._check_origin_validation(endpoint)
        if origin_finding:
            findings.append(origin_finding)

        unauth_finding = await self._check_unauthenticated_connect(endpoint)
        if unauth_finding:
            findings.append(unauth_finding)

        fuzz_finding = await self._fuzz_message_frames(endpoint)
        if fuzz_finding:
            findings.append(fuzz_finding)

        return findings

    async def _check_origin_validation(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """A WebSocket server that accepts any Origin header is vulnerable to
        cross-site WebSocket hijacking (CSWSH) - a malicious page can open a
        connection using the victim's browser-held session cookies."""
        try:
            async with self.http_client.ws_connect(
                endpoint, headers={"Origin": self.hostile_origin}
            ) as ws:
                accepted = True
                await ws.close()
        except asyncio.TimeoutError:
            self.logger.debug(f"WebSocket connect timed out for {endpoint}")
            accepted = None
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"WebSocket connect rejected/failed for {endpoint}: {exc}")
            accepted = False

        if accepted is not True:
            return None  # rejected or errored - can't conclude anything either way

        return {
            "vulnerability": "websocket_missing_origin_validation",
            "endpoint": endpoint,
            "severity": "high",
            "confidence": 0.6,
            "evidence": {"hostile_origin_sent": self.hostile_origin, "handshake_accepted": True},
            "description": (
                f"The WebSocket handshake was accepted despite an untrusted Origin header "
                f"('{self.hostile_origin}') - if this connection relies on browser-held "
                "session cookies for authentication, this is a cross-site WebSocket "
                "hijacking (CSWSH) vulnerability: a malicious page can open a connection "
                "as the victim without their explicit consent."
            ),
        }

    async def _check_unauthenticated_connect(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """A WebSocket endpoint that accepts a connection with zero auth
        headers/cookies and then allows message exchange is missing
        authentication entirely, or defers it to an in-band message the
        client can simply choose not to send."""
        received_data = False
        try:
            async with self.http_client.ws_connect(endpoint) as ws:
                try:
                    await ws.send_str(json.dumps({"type": "ping"}))
                    msg = await asyncio.wait_for(ws.receive(), timeout=self.receive_timeout_seconds)
                    if msg.type is not None and str(msg.type).endswith(("TEXT", "BINARY")):
                        received_data = True
                except asyncio.TimeoutError:
                    pass
                finally:
                    try:
                        await ws.close()
                    except Exception:  # noqa: BLE001
                        pass
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"WebSocket unauthenticated-connect check failed for {endpoint}: {exc}")
            return None

        if not received_data:
            return None

        return {
            "vulnerability": "websocket_no_authentication_required",
            "endpoint": endpoint,
            "severity": "medium",
            "confidence": 0.4,
            "evidence": {"connected_without_credentials": True, "server_responded": True},
            "description": (
                "The WebSocket handshake succeeded and the server responded to a message "
                "with zero authentication cookies/headers/tokens sent. This is a low-"
                "confidence signal (some WebSocket APIs are legitimately public, or "
                "authenticate via an in-band first message this probe didn't send) - "
                "manual verification is required to confirm this is a real gap."
            ),
        }

    async def _fuzz_message_frames(self, endpoint: str) -> Optional[Dict[str, Any]]:
        """Send a handful of malformed/oversized/injection-shaped frames and
        look for a server-side error leaking implementation details back
        over the socket (the WS analog of verbose HTTP error disclosure)."""
        leaked_frames: List[str] = []
        try:
            async with self.http_client.ws_connect(endpoint) as ws:
                try:
                    for frame in _FUZZ_FRAMES:
                        try:
                            await ws.send_str(frame)
                            msg = await asyncio.wait_for(
                                ws.receive(), timeout=self.receive_timeout_seconds
                            )
                            body = str(getattr(msg, "data", "") or "")
                            if any(
                                marker in body
                                for marker in ("Traceback", "stack trace", "Exception", "at line", "SQLSTATE")
                            ):
                                leaked_frames.append(frame[:80])
                        except asyncio.TimeoutError:
                            continue
                        except Exception:  # noqa: BLE001
                            continue
                finally:
                    try:
                        await ws.close()
                    except Exception:  # noqa: BLE001
                        pass
        except Exception as exc:  # noqa: BLE001
            self.logger.debug(f"WebSocket frame-fuzz check failed for {endpoint}: {exc}")
            return None

        if not leaked_frames:
            return None

        return {
            "vulnerability": "websocket_verbose_error_disclosure",
            "endpoint": endpoint,
            "severity": "low",
            "confidence": 0.6,
            "evidence": {"frames_triggering_leak_count": len(leaked_frames)},
            "description": (
                f"{len(leaked_frames)} malformed/fuzzed WebSocket message frame(s) triggered "
                "a server response containing what looks like a stack trace or internal "
                "error detail - this can leak implementation details (framework, file "
                "paths, query structure) useful for further attacks."
            ),
        }

    async def cleanup(self) -> None:
        await self.http_client.close()
