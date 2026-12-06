import { apiClient } from './client';

export interface ReconSubdomain {
  name: string;
  ips: string[];
  discovered_via: 'wordlist' | 'crt.sh' | 'recursive';
  depth: number;
  parent: string | null;
}

export interface ReconPort {
  ip: string;
  port: number;
  state: string;
  service_guess: string;
  host: string;
}

export interface ReconEndpoint {
  url: string;
  method: string;
  status_code: number;
  content_length: number;
  source: 'wordlist' | 'crawl';
}

export interface ReconDirectory {
  url: string;
  status_code: number;
  source: string;
}

export interface ReconSecret {
  kind: string;
  redacted: string;
  source: string;
  confidence: 'high' | 'medium' | 'low';
  context: string;
}

export interface ReconVhost {
  ip: string;
  hostname: string;
  status_code: number;
  content_length: number;
  reason: string;
}

export interface ReconNucleiFinding {
  rule_id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string;
  cve?: string;
  cwe?: string;
  category?: string;
  matched_at: string;
  description?: string;
  template_url?: string;
  target?: string;
}

export interface ReconAsnRange {
  query: string;
  asn: string | null;
  holder: string | null;
  prefixes: string[];
  error?: string | null;
}

export interface ReconWhoisInfo {
  domain: string;
  registrar: string | null;
  created: string | null;
  updated: string | null;
  expires: string | null;
  nameservers: string[];
  statuses: string[];
  error?: string | null;
}

export interface ReconDnsHistory {
  domain: string;
  records: Array<Record<string, any>>;
  error?: string | null;
}

export interface ReconResults {
  target: string;
  root_ips: string[];
  subdomains: ReconSubdomain[];
  ports: ReconPort[];
  endpoints: ReconEndpoint[];
  directories: ReconDirectory[];
  secrets?: ReconSecret[];
  parameters?: string[];
  vhosts?: ReconVhost[];
  nuclei_findings?: ReconNucleiFinding[];
  asn_ranges?: ReconAsnRange[];
  whois_info?: ReconWhoisInfo | null;
  dns_history?: ReconDnsHistory | null;
  deep_scan?: {
    enabled: boolean;
    candidate_targets: number;
    launched_count: number;
    skipped_count: number;
    max_web_scans: number;
    scans: Array<{ scan_id: string; target: string; reused_existing: boolean }>;
    skipped: Array<{ target: string; reason: string }>;
  };
  counts: {
    subdomains?: number;
    open_ports?: number;
    endpoints?: number;
    directories?: number;
    secrets?: number;
    parameters?: number;
    vhosts?: number;
    nuclei_findings?: number;
  };
  summary: string;
}

export interface ReconScan {
  scan_id: string;
  target: string;
  status: 'running' | 'completed' | 'failed';
  results: ReconResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_by?: string;
  created_at: number;
  updated_at: number;
}

export interface ReconProgress {
  scan_id: string;
  target: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: {
    subdomains?: number;
    open_ports?: number;
    endpoints?: number;
    directories?: number;
  };
  created_at: number;
  updated_at: number;
}

export interface ReconReport {
  report_id: string;
  generated_at: number;
  scan_id: string;
  target: string;
  status: string;
  executive_summary: string;
  totals: {
    subdomains: number;
    open_ports: number;
    endpoints: number;
    directories: number;
    chained_web_scans: number;
    fanout_skipped: number;
  };
  key_findings: string[];
  attack_surface: {
    root_ips: string[];
    subdomains: ReconSubdomain[];
    open_services: ReconPort[];
    web_services: ReconPort[];
    api_endpoints: ReconEndpoint[];
    all_endpoints: ReconEndpoint[];
    directories: ReconDirectory[];
    sensitive_directories: ReconDirectory[];
    virtual_hosts?: ReconVhost[];
    parameters?: string[];
    leaked_secrets?: ReconSecret[];
    nuclei_findings?: ReconNucleiFinding[];
  };
  deep_scan?: ReconResults['deep_scan'];
  recommendations: string[];
}

export interface ReconListItem {
  scan_id: string;
  target: string;
  status: 'running' | 'completed' | 'failed' | string;
  statistics: {
    subdomains?: number;
    open_ports?: number;
    endpoints?: number;
    directories?: number;
  };
  created_by?: string;
  created_at: number;
  updated_at: number;
}

export const reconApi = {
  async list(limit = 50, offset = 0): Promise<{ scans: ReconListItem[]; count: number }> {
    return apiClient.get(`/recon?limit=${limit}&offset=${offset}`);
  },

  /**
   * Start a recon scan against a target already present in authorized_targets.
   */
  async start(
    target: string,
    options?: { deep_scan?: boolean; max_web_scans?: number }
  ): Promise<{ scan_id: string; status: string; message: string; deep_scan?: boolean }> {
    return apiClient.post('/recon/start', { target, ...(options || {}) });
  },

  async get(scanId: string): Promise<ReconScan> {
    return apiClient.get<ReconScan>(`/recon/${scanId}`);
  },

  async getProgress(scanId: string): Promise<ReconProgress> {
    return apiClient.get<ReconProgress>(`/recon/${scanId}/progress`);
  },

  async getReport(scanId: string): Promise<ReconReport> {
    return apiClient.get<ReconReport>(`/recon/${scanId}/report`);
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/recon/${scanId}/export.pdf`, {
      responseType: 'blob',
    });
    return response.data;
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/recon/${scanId}`);
  },
};
