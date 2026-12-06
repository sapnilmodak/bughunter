import { apiClient } from './client';
export interface ExportHistory {
  export_id: string;
  entity_type: string;
  format: string;
  status: string;
  created_at: number;
  completed_at?: number | null;
}

export interface ExportJobStatus {
  export_id: string;
  status: string;
  progress?: number | null;
  created_at: number;
  completed_at?: number | null;
  download_url?: string | null;
}

export interface ExportRequest {
  entity_type: string;
  entity_ids: string[];
  format: string;
  options?: Record<string, any>;
}

export interface CustomExportRequest {
  entity_type: string;
  format: string;
  filters?: Record<string, any>;
  fields?: string[];
  include_metadata?: boolean;
}

export const exportApi = {
  /**
   * Create custom export
   */
  async create(data: ExportRequest): Promise<{ export_id: string; status: string }> {
    return apiClient.post<{ export_id: string; status: string }>('/export/custom', data);
  },

  /**
   * Create custom export with filters
   */
  async customExport(
    data: CustomExportRequest
  ): Promise<{ export_id: string; status: string; download_url?: string }> {
    return apiClient.post<{ export_id: string; status: string; download_url?: string }>(
      '/export/custom',
      data
    );
  },

  /**
   * Get available export formats, keyed by entity type
   */
  async getFormats(): Promise<Record<string, string[]>> {
    const response = await apiClient.get<{ formats?: Record<string, string[]> }>('/export/formats');
    if (!response?.formats) throw new Error('Unexpected response from /export/formats');
    return response.formats;
  },

  /**
   * Get export history
   */
  async getHistory(): Promise<ExportHistory[]> {
    const response = await apiClient.get<{ exports?: ExportHistory[] }>('/export/history', { params: { limit: 200 } });
    if (!Array.isArray(response?.exports)) throw new Error('Unexpected response from /export/history');
    return response.exports;
  },

  /** The finished file; only the user who created the job may fetch it. */
  async download(exportId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/export/${encodeURIComponent(exportId)}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Get export status
   */
  async getStatus(exportId: string): Promise<ExportJobStatus> {
    return apiClient.get<ExportJobStatus>(`/export/${encodeURIComponent(exportId)}/status`);
  },
};
