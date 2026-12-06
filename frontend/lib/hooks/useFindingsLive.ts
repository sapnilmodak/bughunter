'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { authApi } from '@/lib/api/auth';
import { getWebSocketUrl } from '@/lib/api/websocket';
import { useAuthStore } from '@/lib/store/authStore';
import { MAX_LIVE_RETRIES, reconnectDelay } from '@/lib/findings/workflow';

export type LiveState = 'connecting' | 'live' | 'reconnecting' | 'offline';

/**
 * Subscribes to /ws/findings. The channel only says "something changed"; the caller
 * re-reads through the REST API. Reports every connection state and can be restarted.
 */
export function useFindingsLive(onChange: () => void) {
  const [state, setState] = useState<LiveState>('connecting');
  const [detail, setDetail] = useState('');
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [generation, setGeneration] = useState(0);
  const token = useAuthStore((s) => s.accessToken);
  const handler = useRef(onChange);

  useEffect(() => {
    handler.current = onChange;
  }, [onChange]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    let ping: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;
    let disposed = false;

    const stopPing = () => {
      if (ping) clearInterval(ping);
      ping = null;
    };

    // The access token lives only in memory, so after a reload fetch a new one from the refresh cookie.
    if (!token) {
      setState('connecting');
      authApi
        .refreshToken()
        .then((response) => {
          if (!disposed) useAuthStore.setState({ accessToken: response.access_token });
        })
        .catch(() => {
          if (disposed) return;
          setState('offline');
          setDetail('No session token for the live connection. Sign in again or retry.');
        });
      return () => {
        disposed = true;
      };
    }

    const open = () => {
      setState(attempt === 0 ? 'connecting' : 'reconnecting');
      try {
        socket = new WebSocket(getWebSocketUrl('/ws/findings', encodeURIComponent(token)));
      } catch {
        setState('offline');
        setDetail('The browser could not open a WebSocket to the API.');
        return;
      }
      socket.onopen = () => {
        stopPing();
        ping = setInterval(() => {
          if (socket?.readyState === WebSocket.OPEN) socket.send('ping');
        }, 30000);
      };
      socket.onmessage = (event) => {
        let type = '';
        try {
          type = String(JSON.parse(event.data)?.type || '');
        } catch {
          return;
        }
        if (type === 'connected') {
          // Changes may have happened while disconnected: refresh once after a reconnect.
          if (attempt > 0) handler.current();
          attempt = 0;
          setState('live');
          setDetail('');
        } else if (type === 'finding_updated' || type === 'finding_created') {
          setLastEventAt(Date.now());
          handler.current();
        }
      };
      socket.onclose = (event) => {
        stopPing();
        if (disposed) return;
        if (event.code === 1008) {
          setState('offline');
          setDetail('The server refused the connection (expired token or missing findings:read).');
          return;
        }
        if (attempt >= MAX_LIVE_RETRIES) {
          setState('offline');
          setDetail(`Gave up after ${MAX_LIVE_RETRIES} reconnect attempts.`);
          return;
        }
        setState('reconnecting');
        setDetail(`Connection closed (code ${event.code}). Retrying.`);
        retry = setTimeout(open, reconnectDelay(attempt));
        attempt += 1;
      };
    };

    open();

    return () => {
      disposed = true;
      stopPing();
      if (retry) clearTimeout(retry);
      socket?.close();
    };
  }, [token, generation]);

  const reconnect = useCallback(() => {
    // Drop the token so a fresh one is fetched; an expired one is the usual cause of refusal.
    useAuthStore.setState({ accessToken: null });
    setDetail('');
    setGeneration((g) => g + 1);
  }, []);

  return { state, detail, lastEventAt, reconnect };
}
