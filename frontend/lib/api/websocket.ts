/**
 * WebSocket client with auto-reconnect and message queuing
 */

import { getWebSocketBaseUrl } from './runtime';
import { workspaceQuery } from '../workspace';

export class WebSocketClient {
  private ws: WebSocket | null = null;
  private url: string = '';
  private token: string = '';
  private reconnectAttempts: number = 0;
  private maxReconnectAttempts: number = 10;
  private reconnectDelay: number = 1000;
  private maxReconnectDelay: number = 30000;
  private messageQueue: any[] = [];
  private eventHandlers: Map<string, Function[]> = new Map();
  private heartbeatInterval: NodeJS.Timeout | null = null;
  private isManualClose: boolean = false;
  private connectionStatus: 'disconnected' | 'connecting' | 'connected' = 'disconnected';

  connect(url: string, token: string) {
    this.url = url;
    this.token = token;
    this.isManualClose = false;
    this._connect();
  }

  private _connect() {
    try {
      this.connectionStatus = 'connecting';
      const wsUrl = this.url.includes('?token=')
        ? this.url
        : `${this.url}${this.url.includes('?') ? '&' : '?'}token=${this.token}`;
      this.ws = new WebSocket(wsUrl);

      this.ws.onopen = () => {
        this.connectionStatus = 'connected';
        this.reconnectAttempts = 0;
        this._startHeartbeat();
        this._flushMessageQueue();
        this._emit('connected', {});
      };

      this.ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.type === 'pong') return;
          this._emit(data.type || 'message', data);
        } catch (e) {
          console.error('Failed to parse WebSocket message:', e);
        }
      };

      this.ws.onerror = (error) => {
        console.warn('WebSocket connection issue:', error);
        this._emit('error', { error });
      };

      this.ws.onclose = (event) => {
        this.connectionStatus = 'disconnected';
        this._stopHeartbeat();
        if (!this.isManualClose && event.code !== 1000 && event.code !== 1001) {
          this._emit('closed', { code: event.code, reason: event.reason });
        }
        if (!this.isManualClose) {
          this._scheduleReconnect();
        }
      };
    } catch (error) {
      console.error('Failed to create WebSocket:', error);
      this._scheduleReconnect();
    }
  }

  private _scheduleReconnect() {
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      this._emit('reconnect_failed', {});
      return;
    }

    const delay = Math.min(
      this.reconnectDelay * Math.pow(2, this.reconnectAttempts),
      this.maxReconnectDelay
    );

    setTimeout(() => {
      this.reconnectAttempts++;
      this._connect();
    }, delay);
  }

  private _startHeartbeat() {
    this.heartbeatInterval = setInterval(() => {
      if (this.ws?.readyState === WebSocket.OPEN) {
        this.send('ping');
      }
    }, 30000); // 30 seconds
  }

  private _stopHeartbeat() {
    if (this.heartbeatInterval) {
      clearInterval(this.heartbeatInterval);
      this.heartbeatInterval = null;
    }
  }

  send(message: any) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      const data = typeof message === 'string' ? message : JSON.stringify(message);
      this.ws.send(data);
    } else {
      this.messageQueue.push(message);
    }
  }

  private _flushMessageQueue() {
    while (this.messageQueue.length > 0 && this.ws?.readyState === WebSocket.OPEN) {
      const message = this.messageQueue.shift();
      this.send(message);
    }
  }

  on(event: string, callback: Function) {
    if (!this.eventHandlers.has(event)) {
      this.eventHandlers.set(event, []);
    }
    this.eventHandlers.get(event)!.push(callback);
  }

  off(event: string, callback: Function) {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      const index = handlers.indexOf(callback);
      if (index > -1) handlers.splice(index, 1);
    }
  }

  private _emit(event: string, data: any) {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      handlers.forEach((handler) => handler(data));
    }
  }

  disconnect() {
    this.isManualClose = true;
    this._stopHeartbeat();
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.messageQueue = [];
  }

  getStatus() {
    return this.connectionStatus;
  }
}

/**
 * Helper function to create WebSocket URL
 */
export function getWebSocketUrl(endpoint: string, token: string): string {
  // The runtime socket starts work, so it names the workspace charged for it.
  const workspace = endpoint === '/ws/workbench/runtime' ? workspaceQuery() : '';
  return `${getWebSocketBaseUrl()}${endpoint}?token=${token}${workspace}`;
}

