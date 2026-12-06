import { apiClient } from './client';

export interface Subscription {
  subscription_id: string;
  channel: string;
  filters: Record<string, any>;
  created_at: number;
}

export interface RealtimeChannel {
  channel: string;
  description: string;
  events: string[];
}

export interface SubscriptionCreate {
  channel: string;
  filters?: Record<string, any>;
}

export const realtimeApi = {
  /**
   * List subscriptions
   */
  async list(): Promise<{ subscriptions: Subscription[]; count: number }> {
    return apiClient.get<{ subscriptions: Subscription[]; count: number }>('/realtime/subscriptions');
  },

  /**
   * Create subscription
   */
  async subscribe(data: SubscriptionCreate): Promise<Subscription> {
    return apiClient.post<Subscription>('/realtime/subscribe', data);
  },
  /** Subscription detail (includes the active flag). */
  async get(subscriptionId: string): Promise<Subscription & { active: boolean }> {
    return apiClient.get(`/realtime/subscriptions/${encodeURIComponent(subscriptionId)}`);
  },

  /** Unsubscribe (the server deactivates the row). */
  async unsubscribe(subscriptionId: string): Promise<unknown> {
    return apiClient.delete(`/realtime/subscriptions/${encodeURIComponent(subscriptionId)}`);
  },

  /** Channels the server publishes, with the events each one carries. */
  async channels(): Promise<{ channels: RealtimeChannel[]; count: number }> {
    return apiClient.get('/realtime/channels');
  },
};

