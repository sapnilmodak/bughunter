import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Notification {
  notification_id: string;
  user_id: string;
  type: string;
  title: string;
  message: string;
  read: boolean;
  created_at: number;
  metadata?: Record<string, any>;
}

export interface NotificationPreferences {
  scan_complete: boolean;
  high_severity: boolean;
  scan_failed: boolean;
  email_enabled: boolean;
}

export interface Alert {
  alert_id: string;
  type: string;
  severity: string;
  message: string;
  read: boolean;
  created_at: number;
}

export interface AlertRule {
  rule_id: string;
  name: string;
  condition: Record<string, unknown>;
  action: Record<string, unknown>;
  enabled: boolean;
  created_at: number;
}

export const notificationsApi = {
  /**
   * List notifications
   */
  async list(params?: { limit?: number; offset?: number; unread_only?: boolean }): Promise<Notification[]> {
    return apiClient.get<Notification[]>('/notifications', { params }).then((res) => asArray<Notification>(res));
  },

  /**
   * Get unread count
   */
  async getUnreadCount(): Promise<{ count: number }> {
    const res = await apiClient.get<{ unread_count: number }>('/notifications/unread-count');
    return { count: res?.unread_count ?? 0 };
  },

  async markManyRead(notificationIds: string[]): Promise<{ marked_count: number; failed_count: number }> {
    return apiClient.post('/notifications/mark-read', notificationIds);
  },

  async listAlerts(params?: { limit?: number; offset?: number; severity?: string }): Promise<Alert[]> {
    return apiClient.get<unknown>('/alerts', { params }).then((res) => asArray<Alert>(res, 'alerts'));
  },

  async listAlertRules(): Promise<AlertRule[]> {
    return apiClient.get<unknown>('/alerts/rules').then((res) => asArray<AlertRule>(res, 'rules'));
  },

  async createAlertRule(rule: Pick<AlertRule, 'name' | 'condition' | 'action' | 'enabled'>): Promise<{ rule_id: string; message: string }> {
    return apiClient.post('/alerts/rules', rule);
  },

  /**
   * Get preferences
   */
  async getPreferences(): Promise<NotificationPreferences> {
    return apiClient.get<NotificationPreferences>('/notifications/preferences');
  },

  /**
   * Update preferences
   */
  async updatePreferences(preferences: NotificationPreferences): Promise<NotificationPreferences> {
    return apiClient.post<NotificationPreferences>('/notifications/preferences', preferences);
  },

  /**
   * Mark notification as read
   */
  async markRead(notificationId: string): Promise<void> {
    return apiClient.put(`/notifications/${notificationId}/read`, {});
  },

  /**
   * Mark all as read
   */
  async markAllRead(): Promise<void> {
    return apiClient.post('/notifications/mark-all-read', {});
  },

  /**
   * Send test notification
   */
  async sendTest(email?: string): Promise<{ message: string; email: string }> {
    return apiClient.post('/notifications/test', { email: email || undefined });
  },
};
