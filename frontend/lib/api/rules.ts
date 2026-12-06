import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Rule {
  rule_id: string;
  user_id: string;
  name: string;
  pattern: string;
  priority: number;
  active: boolean;
  created_at: number;
  updated_at: number;
}

export interface RuleCreate {
  name: string;
  pattern: string;
  priority?: number;
  active?: boolean;
}

export interface RuleUpdate {
  name?: string;
  pattern?: string;
  priority?: number;
  active?: boolean;
}

export const rulesApi = {
  /**
   * List rules
   */
  async list(activeOnly?: boolean): Promise<Rule[]> {
    const params = activeOnly ? { active_only: activeOnly } : {};
    return apiClient.get<Rule[]>('/rules', { params }).then((res) => asArray<Rule>(res));
  },

  /**
   * Get rule by ID
   */
  async get(ruleId: string): Promise<Rule> {
    return apiClient.get<Rule>(`/rules/${ruleId}`);
  },

  /**
   * Create rule
   */
  async create(data: RuleCreate): Promise<Rule> {
    return apiClient.post<Rule>('/rules', data);
  },

  /**
   * Update rule
   */
  async update(ruleId: string, data: RuleUpdate): Promise<Rule> {
    return apiClient.put<Rule>(`/rules/${ruleId}`, data);
  },

  /**
   * Delete rule
   */
  async delete(ruleId: string): Promise<void> {
    return apiClient.delete(`/rules/${ruleId}`);
  },
};

