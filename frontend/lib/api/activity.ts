import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Activity {
  activity_id: string;
  user_id?: string;
  username?: string;
  type: string;
  action: string;
  entity_type: string;
  entity_id: string;
  metadata: Record<string, any>;
  created_at: number;
}

export const activityApi = {
  /**
   * Get activity feed
   */
  async list(params?: {
    user_id?: string;
    type?: string;
    entity_type?: string;
    limit?: number;
    offset?: number;
  }): Promise<Activity[]> {
    return apiClient.get<Activity[]>('/activity', { params }).then((res) => asArray<Activity>(res));
  },

  /** One user's feed. The server limits this to the user themself or an administrator. */
  async forUser(userId: string, limit: number, offset: number): Promise<Activity[]> {
    return apiClient
      .get<Activity[]>(`/activity/user/${encodeURIComponent(userId)}`, { params: { limit, offset } })
      .then((res) => asArray<Activity>(res));
  },
};

