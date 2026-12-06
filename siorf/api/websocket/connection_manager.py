"""
WebSocket Connection Manager - Manages WebSocket connections for real-time updates.

Handles connection lifecycle, broadcasting, and subscription management.
"""

import asyncio
import time
from typing import Any, Dict, List, Set, Optional
from fastapi import WebSocket, WebSocketDisconnect
from collections import defaultdict

from siorf.api.websocket import auth as ws_auth
from siorf.utils.logger import Logger


def _without_sensitive_stats(message: dict) -> dict:
    """Scan ``stats`` hold crawled URLs, recon data, auth-session and finding details.
    Live updates carry only the numeric counters; clients read the rest over REST."""
    data = message.get("data")
    if not isinstance(data, dict) or "stats" not in data:
        return message
    stats = data["stats"] if isinstance(data["stats"], dict) else {}
    counters = {k: v for k, v in stats.items() if isinstance(v, (bool, int, float))}
    return {**message, "data": {**data, "stats": counters}}


class ConnectionManager:
    """
    Manages WebSocket connections for real-time scan updates.
    
    Thread-safe connection storage and broadcasting.
    """
    
    def __init__(self):
        """Initialize connection manager."""
        self.logger = Logger.get_logger(__name__)
        # Map of scan_id/channel -> Set of WebSocket connections
        self.active_connections: Dict[str, Set[WebSocket]] = defaultdict(set)
        # Map of WebSocket -> List of scan_ids/channels (for multi-scan subscriptions)
        self.connection_channels_map: Dict[WebSocket, List[str]] = defaultdict(list)
        # Authenticated principal per socket; broadcasts go only to these.
        self.principals: Dict[WebSocket, Any] = {}
        # Lock for thread safety
        self._lock = asyncio.Lock()
        # Set by siorf.durable_queue.live.LiveRelay to reach sockets held by other processes.
        self.relay: Optional[Any] = None

    async def connect(self, websocket: WebSocket, channel: str, principal: Any = None) -> None:
        """
        Register a WebSocket connection for a channel (scan_id or channel name).
        
        Args:
            websocket: WebSocket connection
            channel: Channel identifier (scan_id, "findings", "logs_{scan_id}", etc.)
        """
        async with self._lock:
            if websocket not in self.connection_channels_map:
                await websocket.accept()
            if principal is not None:
                self.principals[websocket] = principal
            self.active_connections[channel].add(websocket)
            if channel not in self.connection_channels_map[websocket]:
                self.connection_channels_map[websocket].append(channel)
            self.logger.info(f"WebSocket connected to channel {channel}")
    
    async def disconnect(self, websocket: WebSocket) -> None:
        """
        Unregister a WebSocket connection from all channels.
        
        Args:
            websocket: WebSocket connection
        """
        async with self._lock:
            channels = self._forget(websocket)
            if channels:
                self.logger.info(f"WebSocket disconnected from {len(channels)} channels")

    def _forget(self, websocket: WebSocket) -> List[str]:
        """Remove a socket from every channel. Caller holds the lock."""
        self.principals.pop(websocket, None)
        channels = self.connection_channels_map.pop(websocket, [])
        for channel in channels:
            self._discard(websocket, channel)
        return channels

    def _discard(self, websocket: WebSocket, channel: str) -> None:
        subscribers = self.active_connections.get(channel)
        if subscribers is None:
            return
        subscribers.discard(websocket)
        # Clean up empty sets
        if not subscribers:
            del self.active_connections[channel]

    async def unsubscribe(self, websocket: WebSocket, channel: str) -> None:
        """Leave one channel; the socket stays registered for the others."""
        async with self._lock:
            channels = self.connection_channels_map.get(websocket)
            if channels and channel in channels:
                channels.remove(channel)
                self._discard(websocket, channel)

    async def send_to_scan(self, scan_id: str, message: dict) -> None:
        """
        Send message to all connections subscribed to a scan.
        
        Args:
            scan_id: Scan identifier
            message: Message to send (will be JSON serialized)
        """
        if self.relay is not None:
            self.relay.publish("channel", scan_id, _without_sensitive_stats(message))
        await self.deliver_to_channel(scan_id, message)

    async def deliver_to_channel(self, scan_id: str, message: dict) -> None:
        """Send to this process' subscribers of a channel."""
        async with self._lock:
            connections = self.active_connections.get(scan_id, set()).copy()

        if not connections:
            return

        # Send to all connections (non-blocking)
        await self._send_all(connections, _without_sensitive_stats(message))

    async def _send_all(self, connections, message: dict) -> None:
        disconnected = []
        for connection in connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                self.logger.warning(f"Failed to send message to WebSocket: {e}")
                disconnected.append(connection)

        # Clean up disconnected connections
        if disconnected:
            async with self._lock:
                for conn in disconnected:
                    self._forget(conn)

    async def broadcast(self, message: dict) -> None:
        """
        Send a message to every connection whose user may see it.

        A message naming a scan (``scan_id``) goes only to users who may view that
        scan; anything else goes to administrators only. Sockets registered without
        a principal receive nothing.

        Args:
            message: Message to broadcast
        """
        if self.relay is not None:
            self.relay.publish("broadcast", None, _without_sensitive_stats(message))
        await self.deliver_broadcast(message)

    async def deliver_broadcast(self, message: dict) -> None:
        """``broadcast`` to this process' sockets, filtered by what each user may view."""
        async with self._lock:
            candidates = {
                conn: principal for conn, principal in self.principals.items()
                if principal.expires_at > time.time()
            }
        if not candidates:
            return

        scan_id = message.get("scan_id")
        if scan_id:
            job = await ws_auth.lookup_scan(str(scan_id))
            recipients = [c for c, p in candidates.items() if ws_auth.can_view_scan_job(job, p)]
        else:
            recipients = [c for c, p in candidates.items() if p.role == "admin"]

        await self._send_all(recipients, _without_sensitive_stats(message))

    async def send_to_channel(self, channel: str, message: dict) -> None:
        """
        Send message to all connections subscribed to a channel.
        
        Args:
            channel: Channel identifier
            message: Message to send
        """
        await self.send_to_scan(channel, message)
    
    def get_connection_count(self, channel: Optional[str] = None) -> int:
        """
        Get number of active connections.
        
        Args:
            channel: Optional channel ID to filter by
            
        Returns:
            Number of connections
        """
        if channel:
            return len(self.active_connections.get(channel, set()))
        return sum(len(conns) for conns in self.active_connections.values())


# Global connection manager instance
_connection_manager: Optional[ConnectionManager] = None


def get_connection_manager() -> ConnectionManager:
    """
    Get global connection manager instance (singleton).
    
    Returns:
        ConnectionManager instance
    """
    global _connection_manager
    if _connection_manager is None:
        _connection_manager = ConnectionManager()
    return _connection_manager

