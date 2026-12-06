import { apiClient } from './client';
import { normalizeExtension } from '@/lib/admin/areaLogic';

export interface Extension {
  extension_id: string;
  name: string;
  version: string;
  description?: string;
  enabled: boolean;
  config?: Record<string, any>;
}

export interface ExtensionInstall {
  /** A .py file name inside the server's plugin directory. Requires system:admin. */
  plugin_path: string;
}

export const extensionsApi = {
  /**
   * List extensions
   */
  async list(): Promise<{ extensions: Extension[]; count: number }> {
    const res = await apiClient.get<{ extensions: Extension[]; count: number }>('/extensions');
    return { ...res, extensions: (res?.extensions ?? []).map(normalizeExtension) };
  },

  /**
   * Install extension
   */
  async install(data: ExtensionInstall): Promise<{ extension_id: string; version: string; message: string }> {
    return apiClient.post('/extensions/install', data);
  },

  /**
   * Uninstall extension
   */
  async uninstall(extensionId: string): Promise<void> {
    return apiClient.delete(`/extensions/${extensionId}`);
  },

  /**
   * Enable extension
   */
  async enable(extensionId: string): Promise<void> {
    return apiClient.post(`/extensions/${extensionId}/enable`);
  },

  /**
   * Disable extension
   */
  async disable(extensionId: string): Promise<void> {
    return apiClient.post(`/extensions/${extensionId}/disable`);
  },

  /**
   * Get extension config
   */
  async getConfig(extensionId: string): Promise<{ extension_id: string; config: Record<string, unknown> }> {
    return apiClient.get(`/extensions/${encodeURIComponent(extensionId)}/config`);
  },

  /**
   * Update extension config
   */
  async updateConfig(extensionId: string, config: Record<string, unknown>): Promise<{ message: string }> {
    return apiClient.put(`/extensions/${encodeURIComponent(extensionId)}/config`, { config });
  },
};

