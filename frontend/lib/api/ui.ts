import { apiClient } from './client';

export interface UIPreferences {
  theme: string;
  language: string;
  timezone: string;
  date_format: string;
  items_per_page: number;
  compact_mode: boolean;
  sidebar_collapsed: boolean;
}

export interface UIPreferencesResponse {
  user_id: string;
  preferences: Partial<UIPreferences>;
  updated_at: number;
  /** False when nothing is stored and the preferences are server defaults. */
  saved?: boolean;
}

export interface UITheme {
  id: string;
  name: string;
  description: string;
  colors: Record<string, string>;
}

export const uiApi = {
  async getPreferences(): Promise<UIPreferencesResponse> {
    return apiClient.get('/ui/preferences');
  },

  /** PUT replaces the whole record: omitted fields fall back to server defaults. */
  async savePreferences(preferences: UIPreferences): Promise<{ status: string }> {
    return apiClient.put('/ui/preferences', preferences);
  },

  async getThemes(): Promise<{ themes: UITheme[]; count: number }> {
    return apiClient.get('/ui/themes');
  },

  /** The route takes a bare JSON string as its body (not an object). */
  async setTheme(theme: string): Promise<{ status: string; theme: string }> {
    return apiClient.put('/ui/theme', JSON.stringify(theme));
  },
};
