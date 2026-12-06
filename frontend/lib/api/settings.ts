import { apiClient } from './client';

export interface Settings {
  settings: Record<string, any>;
  updated_at?: number;
}

export interface SettingsUpdate {
  settings: Record<string, any>;
}

export const settingsApi = {
  /**
   * Get current settings
   */
  async get(): Promise<Settings> {
    return apiClient.get<Settings>('/settings');
  },

  /**
   * Update settings
   */
  async update(settings: Record<string, any>): Promise<Settings> {
    return apiClient.put<Settings>('/settings', { settings });
  },
};

