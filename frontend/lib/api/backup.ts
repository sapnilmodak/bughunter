import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Backup {
  backup_id: string;
  filename: string;
  size: number;
  created_at: number;
}

export const backupApi = {
  /**
   * Create backup
   */
  async create(): Promise<Backup> {
    return apiClient.post<Backup>('/backup/create');
  },

  /**
   * List backups
   */
  async list(): Promise<Backup[]> {
    return apiClient.get<Backup[]>('/backup/list').then((res) => asArray<Backup>(res));
  },

  /**
   * Restore backup
   */
  async restore(backupId: string): Promise<{ message: string }> {
    return apiClient.post(`/backup/restore`, { backup_id: backupId });
  },

  /**
   * Download backup
   */
  async download(backupId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/backup/${backupId}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },
};

