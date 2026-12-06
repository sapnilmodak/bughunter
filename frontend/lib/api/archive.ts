import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Archive {
  archive_id: string;
  scan_id: string;
  archived_at: number;
  size: number;
}

export const archiveApi = {
  /**
   * Archive scan
   */
  async archive(scanId: string): Promise<Archive> {
    return apiClient.post<Archive>(`/archive/${scanId}`);
  },

  /**
   * List archives
   */
  async list(): Promise<Archive[]> {
    return apiClient.get<Archive[]>('/archive').then((res) => asArray<Archive>(res));
  },

  /**
   * Restore archive
   */
  async restore(archiveId: string): Promise<any> {
    return apiClient.post(`/archive/${archiveId}/restore`);
  },
};

