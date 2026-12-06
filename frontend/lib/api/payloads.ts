import { apiClient } from './client';
import { tenantConfig } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export interface Payload {
  payload_id: string;
  user_id: string;
  workspace_id: string;
  category: string;
  payload: string;
  description?: string;
  created_at: number;
  updated_at: number;
}

export interface PayloadCreate {
  category: string;
  payload: string;
  description?: string;
}

export interface PayloadUpdate {
  category?: string;
  payload?: string;
  description?: string;
}

// Migration 072 scoped custom_payloads to a workspace; every call below now needs workspace_id,
// the same way scan-pipelines.ts and the other tenant-scoped APIs send it.
export const payloadsApi = {
  /**
   * List payloads
   */
  async list(category?: string): Promise<Payload[]> {
    const params = category ? { category } : {};
    return apiClient.get<Payload[]>('/payloads', tenantConfig({ params })).then((res) => asArray<Payload>(res));
  },

  /**
   * Get payload by ID
   */
  async get(payloadId: string): Promise<Payload> {
    return apiClient.get<Payload>(`/payloads/${payloadId}`, tenantConfig());
  },

  /**
   * Create payload
   */
  async create(data: PayloadCreate): Promise<Payload> {
    return apiClient.post<Payload>('/payloads', data, tenantConfig());
  },

  /**
   * Update payload
   */
  async update(payloadId: string, data: PayloadUpdate): Promise<Payload> {
    return apiClient.put<Payload>(`/payloads/${payloadId}`, data, tenantConfig());
  },

  /**
   * Delete payload
   */
  async delete(payloadId: string): Promise<void> {
    return apiClient.delete(`/payloads/${payloadId}`, tenantConfig());
  },
};

