import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export interface SCAReachability {
  supported: boolean;
  status?: 'reachable' | 'unknown' | 'not_imported';
  matched_imports?: string[];
  hint?: string;
}

export interface SCAFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  package: string;
  ecosystem: string;
  installed_version: string | null;
  vulnerability_id: string;
  aliases: string[];
  summary: string;
  details: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  cvss_score: number | null;
  cvss_vector: string | null;
  fixed_version: string | null;
  manifest_file: string;
  direct: boolean;
  references: string[];
  published: string | null;
  modified: string | null;
  reachability?: SCAReachability;
}

export type RiskBand = 'clean' | 'minor concerns' | 'notable concerns' | 'significant concerns';

export interface SCAResults {
  manifests_parsed: string[];
  manifests_skipped: string[];
  dependencies_scanned: number;
  dependencies_vulnerable: number;
  dependencies_unchecked: number;
  ecosystem_breakdown: Record<string, number>;
  counts_by_severity: Record<string, number>;
  truncated: boolean;
  summary: string;
  risk_score: number;
  risk_band: RiskBand;
  findings: SCAFinding[];
}

export interface SCAStatistics {
  dependencies_scanned?: number;
  dependencies_vulnerable?: number;
  finding_count?: number;
  counts_by_severity?: Record<string, number>;
  ecosystem_breakdown?: Record<string, number>;
  risk_score?: number;
  risk_band?: RiskBand;
}

export interface SCAScan {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: SCAResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface SCAProgress {
  scan_id: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: SCAStatistics;
  created_at: number;
  updated_at: number;
}

export interface SCAListItem {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: SCAStatistics;
  created_at: number;
  updated_at: number;
}

export const scaApi = {
  /**
   * Upload a dependency manifest (or a .zip of manifests) and start an SCA scan.
   */
  async analyze(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ scan_id: string; status: string; message: string }> {
    return apiClient.upload(tenantUrl('/sca/analyze'), file, onProgress, 10 * 60 * 1000);
  },

  /**
   * Get full scan results.
   */
  async get(scanId: string): Promise<SCAScan> {
    return apiClient.get<SCAScan>(`/sca/${scanId}`, tenantConfig());
  },

  /**
   * Lightweight polling endpoint - status/progress/statistics only.
   */
  async getProgress(scanId: string): Promise<SCAProgress> {
    return apiClient.get<SCAProgress>(`/sca/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/sca/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/sca/${scanId}/export.pdf`, {
      responseType: 'blob',
      params: tenantConfig().params,
    });
    return response.data;
  },

  /**
   * List past scans (lightweight - no full findings payload).
   */
  async list(params?: {
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<SCAListItem[]> {
    return apiClient.get<SCAListItem[]>('/sca', tenantConfig({ params })).then((res) => asArray<SCAListItem>(res));
  },
};
