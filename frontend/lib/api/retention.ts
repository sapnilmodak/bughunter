import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface RetentionPolicy {
  policy_id: string;
  name: string;
  retention_days: number;
  scan_type?: string;
  archive_before_delete: boolean;
  created_at: number;
}

export interface RetentionPolicyCreate {
  name: string;
  retention_days: number;
  scan_type?: string;
  archive_before_delete?: boolean;
}

export const retentionApi = {
  /**
   * List retention policies
   */
  async list(): Promise<RetentionPolicy[]> {
    return apiClient.get<RetentionPolicy[]>('/retention/policies').then((res) => asArray<RetentionPolicy>(res));
  },

  /**
   * Create retention policy
   */
  async create(data: RetentionPolicyCreate): Promise<RetentionPolicy> {
    return apiClient.post<RetentionPolicy>('/retention/policies', data);
  },

  /**
   * Execute retention policies
   */
  async execute(): Promise<any> {
    return apiClient.post('/retention/execute');
  },
};

