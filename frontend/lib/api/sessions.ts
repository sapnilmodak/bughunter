import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Session {
  session_id: string;
  user_id: string;
  ip_address?: string;
  user_agent?: string;
  created_at: number;
  last_activity: number;
  expires_at: number;
}

export const sessionsApi = {
  /**
   * List active sessions
   */
  async list(): Promise<Session[]> {
    return apiClient.get<Session[]>('/sessions').then((res) => asArray<Session>(res));
  },

  async get(sessionId: string): Promise<Session> {
    return apiClient.get<Session>(`/sessions/${encodeURIComponent(sessionId)}`);
  },

  /**
   * Revoke session
   */
  async revoke(sessionId: string): Promise<void> {
    return apiClient.delete(`/sessions/${sessionId}`);
  },

  /**
   * Revoke all sessions
   */
  async revokeAll(): Promise<void> {
    return apiClient.post('/sessions/revoke-all');
  },
};

