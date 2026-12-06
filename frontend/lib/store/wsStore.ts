import { create } from 'zustand';
import { WebSocketClient, getWebSocketUrl } from '@/lib/api/websocket';
import { getWebSocketBaseUrl } from '@/lib/api/runtime';

interface WebSocketStore {
  connections: Map<string, WebSocketClient>;
  connect: (channel: string, endpoint: string, token: string) => void;
  disconnect: (channel: string) => void;
  send: (channel: string, message: any) => void;
  subscribe: (channel: string, event: string, handler: Function) => void;
  unsubscribe: (channel: string, event: string, handler: Function) => void;
  getConnection: (channel: string) => WebSocketClient | undefined;
  getStatus: (channel: string) => 'disconnected' | 'connecting' | 'connected' | undefined;
}

export const useWebSocketStore = create<WebSocketStore>((set, get) => ({
  connections: new Map(),

  connect: (channel, endpoint, token) => {
    const connections = get().connections;
    if (connections.has(channel)) {
      // Already connected
      return;
    }

    const url = `${getWebSocketBaseUrl()}${endpoint}`;
    
    const client = new WebSocketClient();
    client.connect(url, token);

    connections.set(channel, client);
    set({ connections: new Map(connections) });
  },

  disconnect: (channel) => {
    const connections = get().connections;
    const client = connections.get(channel);
    if (client) {
      client.disconnect();
      connections.delete(channel);
      set({ connections: new Map(connections) });
    }
  },

  send: (channel, message) => {
    const client = get().connections.get(channel);
    if (client) {
      client.send(message);
    }
  },

  subscribe: (channel, event, handler) => {
    const client = get().connections.get(channel);
    if (client) {
      client.on(event, handler);
    }
  },

  unsubscribe: (channel, event, handler) => {
    const client = get().connections.get(channel);
    if (client) {
      client.off(event, handler);
    }
  },

  getConnection: (channel) => {
    return get().connections.get(channel);
  },

  getStatus: (channel) => {
    const client = get().connections.get(channel);
    return client?.getStatus();
  },
}));

