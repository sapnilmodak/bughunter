import { useEffect, useRef, useState } from 'react';
import { useWebSocketStore } from '@/lib/store/wsStore';
import { WebSocketClient } from '@/lib/api/websocket';
import { getWebSocketUrl } from '@/lib/api/websocket';

interface UseWebSocketOptions {
  channel: string;
  endpoint: string;
  token: string;
  events?: Record<string, (data: any) => void>;
  autoConnect?: boolean;
}

export function useWebSocket({
  channel,
  endpoint,
  token,
  events = {},
  autoConnect = true,
}: UseWebSocketOptions) {
  const [isConnected, setIsConnected] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const { connect, disconnect, subscribe, unsubscribe, getConnection, getStatus } =
    useWebSocketStore();
  const eventHandlersRef = useRef(events);

  // Update event handlers ref when events change
  useEffect(() => {
    eventHandlersRef.current = events;
  }, [events]);

  useEffect(() => {
    if (!autoConnect || !token) return;

    // Connect
    connect(channel, endpoint, token);

    // Wait a bit for connection to establish, then subscribe
    const timeout = setTimeout(() => {
      const client = getConnection(channel);
      if (client) {
        // Subscribe to connection events
        const onConnected = () => {
          setIsConnected(true);
          setError(null);
        };
        const onError = (err: any) => {
          setError(err.error || new Error('WebSocket error'));
          setIsConnected(false);
        };
        const onReconnectFailed = () => {
          setError(new Error('WebSocket reconnection failed'));
          setIsConnected(false);
        };

        client.on('connected', onConnected);
        client.on('error', onError);
        client.on('reconnect_failed', onReconnectFailed);

        // Subscribe to custom events
        Object.entries(eventHandlersRef.current).forEach(([event, handler]) => {
          client.on(event, handler);
        });

        // Check initial status
        const status = getStatus(channel);
        setIsConnected(status === 'connected');
      }
    }, 100);

    // Cleanup
    return () => {
      clearTimeout(timeout);
      const client = getConnection(channel);
      if (client) {
        Object.keys(eventHandlersRef.current).forEach((event) => {
          client.off(event, eventHandlersRef.current[event]);
        });
      }
      disconnect(channel);
    };
  }, [channel, endpoint, token, autoConnect, connect, disconnect, getConnection, getStatus]);

  const send = (message: any) => {
    const client = getConnection(channel);
    if (client) {
      client.send(message);
    }
  };

  return {
    isConnected,
    error,
    send,
    disconnect: () => disconnect(channel),
  };
}

