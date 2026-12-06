import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export type CSPMScanMode = 'terraform' | 'cloudformation' | 'helm';

export interface CSPMFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  category: 'public_exposure' | 'iam_overpermission' | 'encryption' | 'logging';
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  file: string;
  resource_type: string;
  resource_name: string;
  path: string;
  snippet: string;
}

export type RiskBand = 'clean' | 'minor concerns' | 'notable concerns' | 'significant concerns';

export interface AIReview {
  available: boolean;
  provider: string;
  model: string | null;
  professional_summary: string;
  workflow_assessment: string;
  top_actions: string[];
  evidence_notes: string[];
  noise_notes: string[];
  message: string;
}

export interface CSPMResults {
  filename: string;
  scan_mode: CSPMScanMode;
  resources_scanned: number;
  files_parsed: string[];
  files_skipped: string[];
  templates_best_effort: number;
  truncated: boolean;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  summary: string;
  risk_score: number;
  risk_band: RiskBand;
  findings: CSPMFinding[];
  ai_review?: AIReview;
}

export interface CSPMStatistics {
  scan_mode?: CSPMScanMode;
  finding_count?: number;
  resources_scanned?: number;
  counts_by_category?: Record<string, number>;
  counts_by_severity?: Record<string, number>;
  risk_score?: number;
  risk_band?: RiskBand;
  ai_review_available?: boolean;
  ai_review_provider?: string;
}

export interface CSPMScan {
  scan_id: string;
  scan_mode: CSPMScanMode;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: CSPMResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface CSPMProgress {
  scan_id: string;
  scan_mode: CSPMScanMode;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: CSPMStatistics;
  created_at: number;
  updated_at: number;
}

export interface CSPMListItem {
  scan_id: string;
  scan_mode: CSPMScanMode;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: CSPMStatistics;
  created_at: number;
  updated_at: number;
}

async function analyzeMode(
  mode: CSPMScanMode,
  file: File,
  onProgress?: (progress: number) => void
): Promise<{ scan_id: string; status: string; message: string }> {
  const path = `/cspm/analyze/${mode}`;
  return apiClient.upload(tenantUrl(path), file, onProgress, 15 * 60 * 1000);
}

export const cspmApi = {
  async analyzeTerraform(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('terraform', file, onProgress);
  },

  async analyzeCloudFormation(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('cloudformation', file, onProgress);
  },

  async analyzeHelm(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('helm', file, onProgress);
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
    modes?: CSPMScanMode[];
  }): Promise<{
    status: string;
    source: string;
    resolved_ref: string;
    scan_ids: string[];
    scans: Array<{ scan_id: string; status: string; scan_mode: CSPMScanMode; message: string }>;
    message: string;
  }> {
    return apiClient.post('/cspm/analyze-git', payload, tenantConfig());
  },

  async get(scanId: string): Promise<CSPMScan> {
    return apiClient.get<CSPMScan>(`/cspm/${scanId}`, tenantConfig());
  },

  async getProgress(scanId: string): Promise<CSPMProgress> {
    return apiClient.get<CSPMProgress>(`/cspm/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/cspm/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/cspm/${scanId}/export.pdf`, {
      responseType: 'blob',
      params: tenantConfig().params,
    });
    return response.data;
  },

  async list(params?: {
    scan_mode?: CSPMScanMode;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<CSPMListItem[]> {
    return apiClient.get<CSPMListItem[]>('/cspm', tenantConfig({ params })).then((res) => asArray<CSPMListItem>(res));
  },
};
