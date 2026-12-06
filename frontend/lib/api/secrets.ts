import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export interface SecretProviderValidation {
  provider?: string;
  offline_shape_validated?: boolean;
  live_validation_supported?: boolean;
  live_status?: string;
  revocation_required?: boolean;
  status?: string;
  detail?: string;
}

export interface SecretFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  category: string;
  file: string;
  line: number;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  redacted_snippet: string;
  confidence: 'low' | 'medium' | 'high';
  source: 'working_tree' | 'git_history';
  commit_sha: string | null;
  commit_date: string | null;
  author: string | null;
  provider_validation?: SecretProviderValidation;
  revocation_checklist?: string[];
}

export interface SecretsFileStat {
  path: string;
  size_bytes: number;
  finding_count: number;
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

export interface SecretsScanResults {
  filename: string;
  files_scanned: number;
  files_skipped: number;
  git_history_scanned: boolean;
  commits_scanned: number;
  blobs_scanned: number;
  packfiles_parsed: number;
  loose_objects_parsed: number;
  truncated: boolean;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  counts_by_source: Record<string, number>;
  summary: string;
  risk_score: number;
  risk_band: RiskBand;
  findings: SecretFinding[];
  file_stats: SecretsFileStat[];
  ai_review?: AIReview;
}

export interface SecretsStatistics {
  files_scanned?: number;
  finding_count?: number;
  counts_by_category?: Record<string, number>;
  counts_by_severity?: Record<string, number>;
  counts_by_source?: Record<string, number>;
  git_history_scanned?: boolean;
  commits_scanned?: number;
  risk_score?: number;
  risk_band?: RiskBand;
  ai_review_available?: boolean;
  ai_review_provider?: string;
}

export interface SecretsScan {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: SecretsScanResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface SecretsProgress {
  scan_id: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: SecretsStatistics;
  created_at: number;
  updated_at: number;
}

export interface SecretsListItem {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: SecretsStatistics;
  created_at: number;
  updated_at: number;
}

export const secretsApi = {
  /**
   * Upload a repository zip (working tree, optionally including .git) and start a secrets scan.
   */
  async analyze(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ scan_id: string; status: string; message: string }> {
    return apiClient.upload(tenantUrl('/secrets/analyze'), file, onProgress, 15 * 60 * 1000);
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
  }): Promise<{ scan_id: string; status: string; source: string; resolved_ref: string; message: string }> {
    return apiClient.post('/secrets/analyze-git', payload, tenantConfig());
  },

  /**
   * Get full scan results.
   */
  async get(scanId: string): Promise<SecretsScan> {
    return apiClient.get<SecretsScan>(`/secrets/${scanId}`, tenantConfig());
  },

  /**
   * Lightweight polling endpoint - status/progress/statistics only.
   */
  async getProgress(scanId: string): Promise<SecretsProgress> {
    return apiClient.get<SecretsProgress>(`/secrets/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/secrets/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/secrets/${scanId}/export.pdf`, {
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
  }): Promise<SecretsListItem[]> {
    return apiClient.get<SecretsListItem[]>('/secrets', tenantConfig({ params })).then((res) => asArray<SecretsListItem>(res));
  },
};
