import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Webhook {
  webhook_id: string;
  url: string;
  events: string[];
  active: boolean;
  secret?: string;
  created_at: number;
  updated_at: number;
  last_triggered?: number;
  failure_count: number;
}

export interface WebhookCreate {
  url: string;
  events: string[];
  secret?: string;
  active?: boolean;
}

export interface WebhookUpdate {
  url?: string;
  events?: string[];
  secret?: string;
  active?: boolean;
}

export const AVAILABLE_EVENTS = [
  'scan.complete',
  'scan.failed',
  'scan.paused',
  'scan.resumed',
  'finding.created',
  'finding.updated',
  'report.generated',
  'user.created',
  'user.updated',
];

export const webhooksApi = {
  /**
   * List webhooks
   */
  async list(): Promise<Webhook[]> {
    return apiClient.get<Webhook[]>('/webhooks').then((res) => asArray<Webhook>(res));
  },

  /**
   * Get webhook by ID
   */
  async get(webhookId: string): Promise<Webhook> {
    return apiClient.get<Webhook>(`/webhooks/${webhookId}`);
  },

  /**
   * Create webhook
   */
  async create(data: WebhookCreate): Promise<Webhook> {
    return apiClient.post<Webhook>('/webhooks', data);
  },

  /**
   * Update webhook
   */
  async update(webhookId: string, data: WebhookUpdate): Promise<Webhook> {
    return apiClient.put<Webhook>(`/webhooks/${webhookId}`, data);
  },

  /**
   * Delete webhook
   */
  async delete(webhookId: string): Promise<void> {
    return apiClient.delete(`/webhooks/${webhookId}`);
  },

  /**
   * Test webhook
   */
  async test(webhookId: string): Promise<{ success: boolean; message: string }> {
    return apiClient.post(`/webhooks/${webhookId}/test`, {});
  },
};

