import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface APIKey {
  key_id: string;
  name: string;
  key_prefix: string;
  permissions?: string[];
  created_at: number;
  expires_at?: number;
  last_used?: number;
  usage_count: number;
}

export interface APIKeyCreate {
  name: string;
  permissions?: string[];
  expires_at?: number;
}

export const apiKeysApi = {
  /**
   * List API keys
   */
  async list(): Promise<APIKey[]> {
    return apiClient.get<APIKey[]>('/api-keys').then((res) => asArray<APIKey>(res));
  },

  /**
   * Create API key
   */
  async create(data: APIKeyCreate): Promise<APIKey & { key: string }> {
    return apiClient.post<APIKey & { key: string }>('/api-keys', data);
  },

  /**
   * Delete API key
   */
  async delete(keyId: string): Promise<void> {
    return apiClient.delete(`/api-keys/${keyId}`);
  },
};

