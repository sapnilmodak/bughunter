import { apiClient } from './client';
import { Scan, CreateScanRequest, PaginationParams, PaginatedResponse, ScanResponse, ScanDetail, mapScanResponse } from '@/types';
import { Finding } from '@/types';
import { asArray } from '@/lib/utils/asArray';

export type ScanListParams = PaginationParams & {
  status?: string;
  /** Target URL or scan id substring (server-side) */
  q?: string;
  created_after?: number;
  created_before?: number;
};

export interface ScanProfile {
  name: string;
  description: string;
  active_testing: boolean;
  authenticated: boolean;
  deep: boolean;
}

export const scansApi = {
  /** Scan profiles the server accepts in `config.profile`. */
  async profiles(): Promise<ScanProfile[]> {
    return asArray<ScanProfile>(await apiClient.get('/scans/profiles'));
  },

  /**
   * List scans with server-side filters and accurate total count.
   */
  async list(params?: ScanListParams): Promise<PaginatedResponse<Scan>> {
    const response = await apiClient.get<PaginatedResponse<ScanResponse>>('/scans', { params });
    return {
      items: response.items.map(mapScanResponse),
      total: response.total,
      limit: response.limit,
      offset: response.offset,
      has_more: response.has_more,
    };
  },

  /**
   * Get scan by ID
   */
  async get(id: string): Promise<Scan> {
    const response = await apiClient.get<ScanResponse>(`/scans/${id}`);
    return mapScanResponse(response);
  },

  /**
   * Get rich scan detail payload
   */
  async getDetail(id: string): Promise<ScanDetail> {
    return apiClient.get<ScanDetail>(`/scans/${id}/detail`);
  },

  async downloadPocx(id: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/scans/${id}/pocx`, {
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Get scan progress (detailed)
   */
  async getProgress(id: string): Promise<{
    job_id: string;
    status: string;
    percentage: number;
    phase: string;
    phase_message: string;
    progress_details: any;
    statistics: any;
  }> {
    return apiClient.get(`/scans/${id}/progress`);
  },

  /**
   * Get scan progress summary (simplified)
   */
  async getProgressSummary(id: string): Promise<{
    job_id: string;
    percentage: number;
    message: string;
    status: string;
    phase: string;
  }> {
    return apiClient.get(`/scans/${id}/progress/summary`);
  },

  /**
   * Get findings for a scan
   */
  async getFindings(id: string, limit: number = 20): Promise<Finding[]> {
    return apiClient.get<Finding[]>(`/scans/${id}/findings`, {
      params: { limit, offset: 0 },
    }).then((res) => asArray<Finding>(res));
  },

  /**
   * Create new scan
   */
  async create(data: CreateScanRequest, workspaceId?: string): Promise<Scan> {
    const response = await apiClient.post<ScanResponse>(
      '/scans',
      data,
      workspaceId ? { headers: { 'X-Workspace-Id': workspaceId } } : undefined
    );
    return mapScanResponse(response);
  },

  /**
   * Delete/Cancel scan
   */
  async delete(id: string): Promise<{ message: string }> {
    return apiClient.delete(`/scans/${id}`);
  },

  /**
   * Pause scan
   */
  async pause(id: string): Promise<{ message: string }> {
    return apiClient.post(`/scans/${id}/pause`, {});
  },

  /**
   * Resume scan
   */
  async resume(id: string): Promise<{ message: string }> {
    return apiClient.post(`/scans/${id}/resume`, {});
  },

  /**
   * Cancel scan
   */
  async cancel(id: string): Promise<{ message: string }> {
    return apiClient.delete(`/scans/${id}`);
  },

  /**
   * Clone scan
   */
  async clone(id: string): Promise<Scan> {
    const response = await apiClient.post<ScanResponse>(`/scans/${id}/clone`, {});
    return mapScanResponse(response);
  },

  /**
   * Bulk delete scans
   */
  async bulkDelete(scanIds: string[]): Promise<{ deleted_count: number; total_requested: number; errors: string[] }> {
    return apiClient.post('/scans/bulk/delete', { scan_ids: scanIds });
  },

  /**
   * Bulk export scans
   */
  async bulkExport(scanIds: string[], format: 'csv' | 'json' | 'xlsx' = 'csv', includeFindings: boolean = true): Promise<{
    export_id: string;
    status: string;
    message: string;
    status_url: string;
    download_url: string;
  }> {
    return apiClient.post('/scans/export', {
      scan_ids: scanIds,
      format,
      include_findings: includeFindings,
    });
  },

  /**
   * Get export status
   */
  async getExportStatus(exportId: string): Promise<{
    export_id: string;
    status: string;
    progress: number;
    total: number;
    download_url?: string;
    error?: string;
  }> {
    return apiClient.get(`/scans/exports/${exportId}/status`);
  },

  /**
   * Download export
   */
  async downloadExport(exportId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/scans/exports/${exportId}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Test scan (dry-run validation)
   */
  async test(data: CreateScanRequest): Promise<{
    valid: boolean;
    errors: string[];
    warnings: string[];
    target: string;
    config: any;
  }> {
    return apiClient.post('/scans/test', data);
  },
};
