import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export interface SASTFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  cwe: string;
  category: string;
  file: string;
  line: number;
  language: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  snippet: string;
  confidence: 'low' | 'medium' | 'high';
  // How strong the engine's own evidence is: confirmed (dataflow-proven or
  // very-high-precision), needs_review (match without a proven path),
  // suppressed (keyword-only / duplicate; hidden by default), or advisory
  // (audit rule; only in SASTResults.advisory_findings, never counted).
  confidence_tier?: 'confirmed' | 'needs_review' | 'suppressed' | 'advisory';
  // A confirmed finding lowered to needs_review because nothing imports its file.
  reachability_demoted?: boolean;
  confidence_reason?: string;
  engine?: 'pattern' | 'semgrep' | 'codeql' | 'taint';
  has_dataflow_path?: boolean;
  has_dataflow_trace?: boolean;
  dataflow_steps?: Array<{ file?: string; line: number; message?: string; content?: string; role?: string }>;
  corroborated_by?: string[];
  duplicate_of?: string;
  reachability?: {
    supported: boolean;
    status: 'entrypoint' | 'reachable' | 'not_imported' | 'unknown';
    reason: string;
  };
  llm_available: boolean | null;
  llm_explanation: string | null;
  llm_exploitability: 'low' | 'medium' | 'high' | null;
}

export interface SASTFileStat {
  path: string;
  language: string;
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

export interface SASTResults {
  filename: string;
  files_scanned: number;
  files_skipped: number;
  truncated: boolean;
  language_breakdown: Record<string, number>;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  summary: string;
  findings: SASTFinding[];
  // Absent on scans stored before advisory findings were kept.
  advisory_findings?: SASTFinding[];
  advisory_truncated?: boolean;
  file_stats: SASTFileStat[];
  risk_score: number;
  risk_band: RiskBand;
  reachability_summary?: Record<string, number> | null;
  tier_counts?: { confirmed: number; needs_review: number; suppressed: number; advisory?: number };
  semgrep?: { available?: boolean; reason?: string; error?: string } | null;
  codeql?: { available?: boolean; reason?: string; error?: string } | null;
  dataflow?: { available?: boolean; reason?: string; incomplete?: string[]; parse_errors?: string[] } | null;
  ai_review?: AIReview;
}

export interface SASTStatistics {
  files_scanned?: number;
  finding_count?: number;
  confirmed_count?: number;
  needs_review_count?: number;
  advisory_count?: number;
  counts_by_category?: Record<string, number>;
  counts_by_severity?: Record<string, number>;
  risk_score?: number;
  risk_band?: RiskBand;
  ai_review_available?: boolean;
  ai_review_provider?: string;
}

export interface SASTScan {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: SASTResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface SASTProgress {
  scan_id: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: SASTStatistics;
  created_at: number;
  updated_at: number;
}

export interface SASTListItem {
  scan_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: SASTStatistics;
  created_at: number;
  updated_at: number;
}

export const sastApi = {
  /**
   * Upload a codebase zip and start a static vulnerability-pattern scan.
   */
  async analyze(
    file: File,
    onProgress?: (progress: number) => void,
    deepScan = false
  ): Promise<{ scan_id: string; status: string; deep_scan?: boolean; message: string }> {
    return apiClient.upload(tenantUrl('/sast/analyze'), file, onProgress, 10 * 60 * 1000, {
      deep_scan: deepScan,
    });
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
    deep_scan?: boolean;
  }): Promise<{ scan_id: string; status: string; source: string; resolved_ref: string; deep_scan?: boolean; message: string }> {
    return apiClient.post('/sast/analyze-git', payload, tenantConfig());
  },

  /**
   * Get full scan results.
   */
  async get(scanId: string): Promise<SASTScan> {
    return apiClient.get<SASTScan>(`/sast/${scanId}`, tenantConfig());
  },

  /**
   * Lightweight polling endpoint - status/progress/statistics only.
   */
  async getProgress(scanId: string): Promise<SASTProgress> {
    return apiClient.get<SASTProgress>(`/sast/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/sast/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/sast/${scanId}/export.pdf`, {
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
  }): Promise<SASTListItem[]> {
    return apiClient.get<SASTListItem[]>('/sast', tenantConfig({ params })).then((res) => asArray<SASTListItem>(res));
  },
};
