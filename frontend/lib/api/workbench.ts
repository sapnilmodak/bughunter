import { apiClient } from './client';

export interface ExploitEntry {
  finding_ref: string;
  template_key?: string;
  poc_type?: string;
  title?: string;
  description?: string;
  payload?: string;
  notes?: string;
  http_poc?: { curl?: string; python?: string; javascript?: string };
  http_poc_error?: string;
}

export interface ExploitsBundle {
  version: number;
  scan_id: string;
  count: number;
  exploits: ExploitEntry[];
}

export interface AttackGraphNode {
  id: string;
  finding_index: number;
  label: string;
  severity: string;
}

export interface AttackGraphEdge {
  from: string;
  to: string;
  kind: string;
}

export interface AttackGraph {
  scan_id: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  suggested_chains: { id?: string; label?: string; severity?: string; description?: string }[];
}

export interface ValidationResult {
  finding_index?: number;
  status: string;
  reasons?: string[];
  replay?: Record<string, unknown>;
  exploitable_hint?: string;
}

export interface SecretProbeResult {
  valid: boolean;
  status_code?: number;
  credential_hint?: string;
  body_snippet?: string;
  error?: string;
}

export interface SecretProbeFromFindingResult {
  finding_hints: {
    detected_kind?: string | null;
    authorization_suggested?: boolean;
    redacted_tail?: string | null;
  };
  probe: SecretProbeResult;
}

export interface WorkbenchRunDetail {
  run_id: string;
  scan_id: string;
  user_id?: string;
  created_at: number;
  stages: Array<{ name: string; status: string; detail?: Record<string, unknown> }>;
  summary: Record<string, unknown>;
  bundle: Record<string, unknown> | null;
  report_available: boolean;
  report_format?: string | null;
  report_error?: string | null;
  elapsed_seconds?: number | null;
}

/** The server allows 15 s per attempt and retries once. */
const PROBE_TIMEOUT_MS = 60_000;

export const workbenchApi = {
  async getExploit(scanId: string, findingIndex: number): Promise<ExploitEntry> {
    return apiClient.get<ExploitEntry>(
      `/workbench/scans/${scanId}/findings/${findingIndex}/exploit`
    );
  },

  async getExploitsBundle(scanId: string): Promise<ExploitsBundle> {
    return apiClient.get<ExploitsBundle>(`/workbench/scans/${scanId}/exploits`);
  },

  async getAttackGraph(scanId: string): Promise<AttackGraph> {
    return apiClient.get<AttackGraph>(`/workbench/scans/${scanId}/attack-graph`);
  },

  async getValidation(scanId: string, findingIndex: number): Promise<ValidationResult> {
    return apiClient.get<ValidationResult>(
      `/workbench/scans/${scanId}/findings/${findingIndex}/validation`
    );
  },

  async exportBundle(scanId: string): Promise<{
    success: boolean;
    data: unknown;
    markdown: string;
    json: string;
  }> {
    return apiClient.post(`/workbench/scans/${scanId}/export-bundle`, {});
  },

  async runPipeline(
    scanId: string,
    opts?: { include_report?: boolean; report_format?: string; require_scan_evidence?: boolean }
  ): Promise<{
    success: boolean;
    run_id?: string | null;
    scan_id: string;
    stages: Array<{ name: string; status: string; detail?: Record<string, unknown> }>;
    bundle: unknown;
    markdown: string;
    report: string | null;
    report_error: string | null;
    elapsed_seconds: number;
  }> {
    return apiClient.post(`/workbench/scans/${scanId}/pipeline/run`, {
      include_report: opts?.include_report ?? true,
      report_format: opts?.report_format ?? 'html',
      require_scan_evidence: opts?.require_scan_evidence ?? true,
    });
  },

  async getValidationAll(scanId: string): Promise<{
    scan_id: string;
    results: ValidationResult[];
  }> {
    return apiClient.get(`/workbench/scans/${scanId}/validation`);
  },

  async fuzz(body: {
    url?: string;
    method?: string;
    kinds?: string[];
    endpoints_json?: string;
    max_requests?: number;
    headers?: Record<string, string>;
    json_body?: Record<string, unknown>;
  }): Promise<unknown> {
    return apiClient.post('/workbench/fuzz', body);
  },

  async listWorkbenchRuns(
    scanId: string,
    limit?: number
  ): Promise<{
    success: boolean;
    scan_id: string;
    runs: Array<{
      run_id: string;
      scan_id: string;
      user_id?: string;
      created_at: number;
      summary: Record<string, unknown>;
      report_available: boolean;
      report_format?: string;
      elapsed_seconds?: number;
    }>;
  }> {
    const q = limit != null ? `?limit=${limit}` : '';
    return apiClient.get(`/workbench/scans/${scanId}/runs${q}`);
  },

  async getWorkbenchRun(runId: string): Promise<{
    success: boolean;
    run: WorkbenchRunDetail;
  }> {
    return apiClient.get(`/workbench/runs/${runId}`);
  },

  /** Markdown report draft for the whole scan, or one finding. Nothing is submitted anywhere. */
  async exportHackerOneMarkdown(scanId: string, findingIndex?: number): Promise<{
    success: boolean;
    markdown: string;
    finding_count: number;
    included_count: number;
    truncated: boolean;
    findings: Array<{ finding_index: number; title: string; severity: string; has_poc: boolean }>;
  }> {
    const q = findingIndex != null ? `?finding_index=${findingIndex}` : '';
    return apiClient.get(`/workbench/scans/${scanId}/export/hackerone${q}`);
  },

  async secretProbeFromFinding(
    scanId: string,
    findingIndex: number,
    body: { probe_url: string; secret_value: string; credential_kind?: string }
  ): Promise<SecretProbeFromFindingResult> {
    return apiClient.post(
      `/workbench/scans/${scanId}/findings/${findingIndex}/secret-probe`,
      body,
      { timeout: PROBE_TIMEOUT_MS }
    );
  },

  /** Send one GET with the given Authorization header to a host the server allow-lists. */
  async secretProbe(body: { probe_url: string; authorization_header: string }): Promise<SecretProbeResult> {
    return apiClient.post('/workbench/secret-probe', body, { timeout: PROBE_TIMEOUT_MS });
  },

  /** Render a workbench bundle to Markdown and JSON. Nothing is stored. */
  async previewReport(bundle: Record<string, unknown>): Promise<{ markdown: string; json: string }> {
    return apiClient.post('/workbench/reports/preview', bundle);
  },

  /** adb deep-link launch on the authorized device (server needs SIORF_ADB_ENABLED=1; otherwise ok=false + error). */
  async androidDeepLink(uri: string): Promise<AdbResult> {
    return apiClient.post('/workbench/android/deeplink', { uri });
  },

  /** adb start of an exported activity; `extras` are raw `am start` arguments such as --es key value. */
  async androidIntent(body: { package: string; activity: string; extras?: string[] }): Promise<AdbResult> {
    return apiClient.post('/workbench/android/intent', body);
  },
};

export interface AdbResult {
  ok: boolean;
  returncode?: number;
  output?: string;
  error?: string;
  command?: string[];
}
