import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface ScannerModuleField {
  name: string;
  type: string;
  required?: boolean;
  default?: string | number | boolean;
}

export interface ScannerModule {
  module_id: string;
  name: string;
  priority: 'P0' | 'P1' | 'P2';
  category: string;
  maturity: string;
  risk_level: string;
  description: string;
  capabilities: string[];
  workflow: string[];
  input_schema: {
    type: string;
    fields: ScannerModuleField[];
  };
  connectors: string[];
}

export interface ScannerModuleRun {
  run_id: string;
  module_id: string;
  target: string;
  status: string;
  config: Record<string, unknown>;
  progress: {
    stage?: string;
    progress?: number;
    percentage?: number;
    error?: string;
  };
  statistics: {
    finding_count?: number;
    counts_by_severity?: Record<string, number>;
    risk_score?: number;
  };
  results?: ScannerModuleRunResults;
  created_at: number;
  updated_at: number;
}

export interface BrowserDastCoverageRow {
  key: string;
  url: string;
  method: string;
  source: 'rendered_page' | 'form_action' | 'browser_api_call' | string;
  discovered_from?: string | null;
  parameters: string[];
  status: 'tested' | 'skipped_no_parameters' | 'skipped_max_endpoints' | 'error' | 'pending' | string;
  skip_reason?: string | null;
  requests_sent: number;
  parameters_tested: string[];
  payloads_per_parameter: number;
  findings_count: number;
  last_response_status?: number | null;
  error?: string | null;
}

export interface BrowserDastAttackCoverage {
  total_discovered: number;
  tested: number;
  skipped: number;
  errored: number;
  coverage_percent: number;
  by_status: Record<string, number>;
  by_source: Record<string, number>;
}

export interface BrowserDastCrawlCoverage {
  pages_attempted?: number;
  pages_crawled?: number;
  unique_urls_seen?: number;
  links_discovered?: number;
  forms_discovered?: number;
  browser_api_call_count?: number;
  skipped_logout_links?: number;
  skipped_destructive_forms?: number;
  auth_loss_detected?: boolean;
  auth_loss_urls?: string[];
}

export interface BrowserDastLoginEvidence {
  attempted?: boolean;
  method?: string | null;
  success?: boolean;
  metadata?: {
    final_url?: string | null;
    cookie_count?: number;
    success_indicator?: string | null;
    success_indicator_found?: boolean;
    storage_origins?: number;
    [key: string]: unknown;
  };
}

export interface BrowserDastExecutionSummary {
  pages_crawled?: number;
  endpoints_discovered?: number;
  endpoints_tested?: number;
  requests_sent?: number;
  authenticated?: boolean;
  login_evidence?: BrowserDastLoginEvidence;
  crawl_coverage?: BrowserDastCrawlCoverage;
  attack_coverage?: BrowserDastAttackCoverage;
  attack_coverage_matrix?: BrowserDastCoverageRow[];
  role_diff_enabled?: boolean;
  role_diff_status?: string;
  authz_role_matrix?: Array<{
    endpoint: string;
    method: string;
    roles: Array<{
      role: string;
      status_code?: number | null;
      auth_loss?: boolean;
      body_sample?: string;
    }>;
    generated_at?: number;
  }>;
  role_diff_evidence?: Array<Record<string, unknown>>;
  authz_diff_statistics?: Record<string, unknown>;
}

export interface ScannerModuleRunResults {
  execution_summary?: BrowserDastExecutionSummary | Record<string, unknown>;
  [key: string]: unknown;
}

export interface ScannerModuleRunCreate {
  module_id: string;
  target: string;
  config?: Record<string, unknown>;
}

export const scannerModulesApi = {
  async list(priority?: string): Promise<ScannerModule[]> {
    return apiClient.get<ScannerModule[]>('/scanner-modules', {
      params: priority ? { priority } : {},
    }).then((res) => asArray<ScannerModule>(res));
  },

  async listRuns(params?: {
    module_id?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<ScannerModuleRun[]> {
    return apiClient.get<ScannerModuleRun[]>('/scanner-modules/runs', { params }).then((res) => asArray<ScannerModuleRun>(res));
  },

  async startRun(data: ScannerModuleRunCreate): Promise<{ run_id: string; status: string; module: ScannerModule }> {
    return apiClient.post('/scanner-modules/runs', data);
  },

  async getRun(runId: string): Promise<ScannerModuleRun> {
    return apiClient.get<ScannerModuleRun>(`/scanner-modules/runs/${runId}`);
  },

  async deleteRun(runId: string): Promise<{ status: string; run_id: string }> {
    return apiClient.delete(`/scanner-modules/runs/${runId}`);
  },

  /**
   * Download a CI-oriented export of a finished run. Goes through the authenticated client
   * (cookie auth) and returns a Blob; the server names the file via Content-Disposition.
   */
  async exportRun(runId: string, format: 'junit' | 'gitlab-sast'): Promise<{ blob: Blob; filename: string }> {
    const path = format === 'junit' ? 'export.junit.xml' : 'export.gitlab-sast.json';
    const response = await apiClient.getInstance().get(`/scanner-modules/runs/${encodeURIComponent(runId)}/${path}`, {
      responseType: 'blob',
    });
    const filename = format === 'junit' ? `anaveshak-scanner-module-${runId}.junit.xml` : `gl-sast-report-${runId}.json`;
    return { blob: response.data as Blob, filename };
  },
  /** Store an external SARIF report as a completed module run. */
  async importSarif(document: Record<string, unknown>): Promise<{ run_id: string; status: string; imported_results: number }> {
    return apiClient.post('/scanner-modules/sarif/import', document);
  },

  sarifExportUrl(runId: string): string {
    return `/api/v1/scanner-modules/runs/${runId}/export.sarif`;
  },
};
