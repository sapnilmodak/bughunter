import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export type ContainerScanMode = 'dockerfile' | 'image' | 'k8s_manifest' | 'compose' | 'sshd_config' | 'nginx';

export interface DockerfileFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  line: number;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  snippet: string;
}

export interface K8sFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  resource_kind: string;
  resource_name: string;
  document_index: number;
  path: string;
  snippet: string;
}

export interface ImageFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  package: string;
  ecosystem: string;
  installed_version: string;
  vulnerability_id: string;
  aliases: string[];
  summary: string;
  details: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  cvss_score: number | null;
  cvss_vector: string | null;
  fixed_version: string | null;
  source_layer: string;
  references: string[];
}

export interface ComposePoc {
  summary?: string;
  confirm?: string[];
  expected?: string;
  exploit?: string[];
  destructive?: boolean;
  manual_steps?: string[];
}

export interface ComposeFinding {
  assessment?: import('@/types').ScannerEvidenceAssessment;
  rule_id: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  service: string;
  path: string;
  snippet: string;
  impact: string;
  remediation: string;
  references: string[];
  poc: ComposePoc;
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

export interface ContainerScanResults {
  scan_mode: ContainerScanMode;
  summary: string;
  counts_by_severity: Record<string, number>;
  truncated: boolean;
  risk_score: number;
  risk_band: RiskBand;
  dockerfile_findings: DockerfileFinding[];
  k8s_findings: K8sFinding[];
  compose_findings: ComposeFinding[];
  documents_parsed: number;
  packages_scanned: number;
  packages_vulnerable: number;
  layers_parsed: number;
  dependencies_unchecked: number;
  image_findings: ImageFinding[];
  ai_review?: AIReview;
}

export interface ContainerScanStatistics {
  scan_mode?: ContainerScanMode;
  finding_count?: number;
  counts_by_severity?: Record<string, number>;
  packages_scanned?: number;
  packages_vulnerable?: number;
  documents_parsed?: number;
  risk_score?: number;
  risk_band?: RiskBand;
  ai_review_available?: boolean;
  ai_review_provider?: string;
}

export interface ContainerScan {
  scan_id: string;
  scan_mode: ContainerScanMode;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: ContainerScanResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface ContainerScanProgress {
  scan_id: string;
  scan_mode: ContainerScanMode;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: ContainerScanStatistics;
  created_at: number;
  updated_at: number;
}

export interface ContainerScanListItem {
  scan_id: string;
  scan_mode: ContainerScanMode;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: ContainerScanStatistics;
  created_at: number;
  updated_at: number;
}

async function analyzeMode(
  mode: ContainerScanMode,
  file: File,
  onProgress?: (progress: number) => void
): Promise<{ scan_id: string; status: string; message: string }> {
  const path =
    mode === 'dockerfile'
      ? '/container/analyze/dockerfile'
      : mode === 'k8s_manifest'
        ? '/container/analyze/k8s'
        : mode === 'compose'
          ? '/container/analyze/compose'
          : mode === 'sshd_config'
            ? '/container/analyze/sshd'
            : mode === 'nginx'
              ? '/container/analyze/nginx'
              : '/container/analyze/image';
  return apiClient.upload(tenantUrl(path), file, onProgress, 20 * 60 * 1000);
}

export const containerApi = {
  async analyzeDockerfile(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('dockerfile', file, onProgress);
  },

  async analyzeK8sManifest(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('k8s_manifest', file, onProgress);
  },

  async analyzeImage(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('image', file, onProgress);
  },

  async analyzeCompose(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('compose', file, onProgress);
  },

  async analyzeSshd(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('sshd_config', file, onProgress);
  },

  async analyzeNginx(file: File, onProgress?: (progress: number) => void) {
    return analyzeMode('nginx', file, onProgress);
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
  }): Promise<{
    status: string;
    source: string;
    resolved_ref: string;
    scan_ids: string[];
    scans: Array<{ scan_id: string; status: string; scan_mode: ContainerScanMode; file_path: string; message: string }>;
    message: string;
  }> {
    return apiClient.post('/container/analyze-git', payload, tenantConfig());
  },

  async get(scanId: string): Promise<ContainerScan> {
    return apiClient.get<ContainerScan>(`/container/${scanId}`, tenantConfig());
  },

  async getProgress(scanId: string): Promise<ContainerScanProgress> {
    return apiClient.get<ContainerScanProgress>(`/container/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/container/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/container/${scanId}/export.pdf`, {
      responseType: 'blob',
      params: tenantConfig().params,
    });
    return response.data;
  },

  async list(params?: {
    scan_mode?: ContainerScanMode;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<ContainerScanListItem[]> {
    return apiClient.get<ContainerScanListItem[]>('/container', tenantConfig({ params })).then((res) => asArray<ContainerScanListItem>(res));
  },
};
