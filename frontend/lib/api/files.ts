import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface FileMetadata {
  file_id: string;
  original_filename: string;
  content_type: string;
  size: number;
  uploaded_by: string;
  created_at: number;
}

export interface FileVersion {
  file_id: string;
  version: number;
  content_hash: string;
  created_at: number;
}

export interface FilePreview {
  file_id: string;
  content_type: string;
  preview_type: 'image' | 'text' | 'pdf' | 'unsupported' | null;
  preview_data: string | null;
}

export interface FileShare {
  file_id: string;
  shared_with_user_id?: string | null;
  original_filename?: string | null;
  permission: string;
  expires_at?: number | null;
  created_at?: number;
}

export interface FileShareRequest {
  shared_with_user_id: string;
  permission: 'read';
  expires_in_days?: number;
}

export const filesApi = {
  /**
   * Upload file
   */
  async upload(file: File, onProgress?: (progress: number) => void): Promise<FileMetadata> {
    return apiClient.upload<FileMetadata>('/files/upload', file, onProgress);
  },

  async preview(fileId: string): Promise<FilePreview> {
    return apiClient.get<FilePreview>(`/files/${fileId}/preview`);
  },

  /**
   * Download file
   */
  async download(fileId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/files/${fileId}`, {
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * List files
   */
  async list(params?: { limit?: number; offset?: number }): Promise<FileMetadata[]> {
    return apiClient.get<FileMetadata[]>('/files', { params }).then((res) => asArray<FileMetadata>(res));
  },

  /**
   * Delete file
   */
  async delete(fileId: string): Promise<void> {
    return apiClient.delete(`/files/${fileId}`);
  },

  /**
   * Get file versions
   */
  async getVersions(fileId: string): Promise<FileVersion[]> {
    return apiClient.get<FileVersion[]>(`/files/${fileId}/versions`).then((res) => asArray<FileVersion>(res));
  },

  /**
   * Restore file version
   */
  async restoreVersion(fileId: string, version: number): Promise<{ message: string }> {
    return apiClient.post(`/files/${fileId}/versions/restore`, undefined, { params: { version } });
  },

  /**
   * Share file
   */
  async share(fileId: string, request: FileShareRequest): Promise<FileShare> {
    return apiClient.post<FileShare>(`/files/${fileId}/share`, request);
  },

  /**
   * Get shared files
   */
  async getShared(): Promise<FileShare[]> {
    return apiClient.get<FileShare[]>('/files/shared').then((res) => asArray<FileShare>(res));
  },

  /** Everyone a file is shared with (uploader only). */
  async listShares(fileId: string): Promise<FileShare[]> {
    return apiClient.get<FileShare[]>(`/files/${fileId}/shares`).then((res) => asArray<FileShare>(res));
  },

  /**
   * Unshare file. The uploader names a recipient to revoke; a recipient removes their own share.
   */
  async unshare(fileId: string, userId?: string): Promise<void> {
    return apiClient.delete(`/files/${fileId}/share`, userId ? { params: { shared_with_user_id: userId } } : undefined);
  },
};
