import { apiClient } from './client';

export const analyticsApi = {
  async getDashboard(): Promise<any> {
    return apiClient.get('/analytics/dashboard');
  },

  async getTrends(period: AnalyticsPeriod): Promise<TrendsResponse> {
    return apiClient.get<TrendsResponse>('/analytics/trends', { params: { period } });
  },

  async getRiskScore(scanId?: string): Promise<any> {
    return apiClient.get('/analytics/risk-score', { params: { scan_id: scanId } });
  },

  async getVulnerabilityTrends(period: string, vulnType?: string): Promise<any> {
    return apiClient.get('/analytics/vulnerability-trends', {
      params: { period, vuln_type: vulnType },
    });
  },

  async getSeverityDistribution(scanId?: string): Promise<any> {
    return apiClient.get('/analytics/severity-distribution', { params: { scan_id: scanId } });
  },

  async getOWASPTop10(): Promise<any> {
    return apiClient.get('/analytics/owasp-top10');
  },

  /** GET /analytics/false-positives (siorf/api/routers/analytics.py). Rate is a percentage (0-100). */
  async getFalsePositives(): Promise<FalsePositiveAnalysis> {
    return apiClient.get<FalsePositiveAnalysis>('/analytics/false-positives');
  },

  async getCVSS(scanId?: string): Promise<CvssSummary> {
    return apiClient.get<CvssSummary>('/analytics/cvss', { params: { scan_id: scanId } });
  },

  /** POST /analytics/compare - scan ids travel as query parameters, not a body. */
  async compare(scan1Id: string, scan2Id: string): Promise<ScanComparison> {
    return apiClient.post<ScanComparison>('/analytics/compare', undefined, {
      params: { scan1_id: scan1Id, scan2_id: scan2Id },
    });
  },

  async getAttackSurface(scanId?: string): Promise<AttackSurface> {
    return apiClient.get<AttackSurface>('/analytics/attack-surface', { params: { scan_id: scanId } });
  },

  async getCompliance(): Promise<ComplianceScore> {
    return apiClient.get<ComplianceScore>('/analytics/compliance');
  },

  async getRemediation(): Promise<RemediationTracking> {
    return apiClient.get<RemediationTracking>('/analytics/remediation');
  },

  async getPerformance(): Promise<ScanPerformance> {
    return apiClient.get<ScanPerformance>('/analytics/performance');
  },

  async getCoverage(scanId?: string): Promise<TestCoverage> {
    return apiClient.get<TestCoverage>('/analytics/coverage', { params: { scan_id: scanId } });
  },

  async getExploitability(scanId?: string): Promise<Exploitability> {
    return apiClient.get<Exploitability>('/analytics/exploitability', { params: { scan_id: scanId } });
  },

  async getCWE(): Promise<CweClassification> {
    return apiClient.get<CweClassification>('/analytics/cwe');
  },

  /** GET /analytics/export - returned as a Blob so JSON and CSV download the same way. */
  async exportData(format: 'json' | 'csv', period: AnalyticsPeriod): Promise<Blob> {
    const response = await apiClient.getInstance().get('/analytics/export', {
      params: { format, period },
      responseType: 'blob',
    });
    return response.data;
  },
};

export interface FalsePositiveAnalysis {
  total_findings: number;
  false_positives: number;
  false_positive_rate: number;
  false_positives_by_type: Record<string, number>;
}

export type AnalyticsPeriod = '7d' | '30d' | '90d' | '1y';

export interface TrendDay {
  date: string;
  scans: number;
  findings: number;
  critical_severity?: number;
  high_severity: number;
  medium_severity: number;
  low_severity: number;
  info_severity?: number;
}

export interface TrendsResponse {
  period: string;
  trends: TrendDay[];
  summary: { total_days: number; total_scans: number; total_findings: number; avg_findings_per_day: number };
}

export interface ComparedScan {
  scan_id: string;
  target: string;
  created_at: number;
  findings_count: number;
}

export interface ScanComparison {
  scan1: ComparedScan;
  scan2: ComparedScan;
  comparison: {
    new_findings: Array<Record<string, unknown>>;
    fixed_findings: Array<Record<string, unknown>>;
    changed_findings: Array<{
      finding: Record<string, unknown>;
      previous: { severity?: unknown; confidence?: unknown };
      current: { severity?: unknown; confidence?: unknown };
    }>;
    new_count: number;
    fixed_count: number;
    changed_count: number;
  };
}

export interface AttackSurface {
  scan_id: string | null;
  unique_endpoints: number;
  unique_parameters: number;
  unique_vulnerability_types: number;
  endpoints: string[];
  parameters: string[];
  vulnerability_types: string[];
}

export interface ComplianceScore {
  compliance_score: number;
  critical_findings: number;
  high_findings: number;
  total_findings: number;
  status: string;
}

export interface RemediationTracking {
  status_breakdown: Record<string, number>;
  total_findings: number;
  remediation_rate: number;
}

export interface ScanPerformance {
  total_scans: number;
  completed_scans: number;
  failed_scans: number;
  average_duration: number;
  max_duration: number;
  min_duration: number;
  scans_per_day: number;
  scans_per_day_window_days: number;
  scans_in_window: number;
}

export interface TestCoverage {
  scan_id: string | null;
  /** "unknown" when no scan in scope recorded an endpoint inventory. */
  tested_endpoints: number | 'unknown';
  total_endpoints: number | 'unknown';
  endpoints_with_findings: number;
  coverage_percentage: number | null;
  test_types: Record<string, number>;
}

export interface Exploitability {
  scan_id: string | null;
  average_exploitability: number;
  max_exploitability: number;
  total_findings: number;
  highly_exploitable: number;
}

export interface CvssSummary {
  scan_id: string | null;
  average_cvss: number;
  max_cvss: number;
  min_cvss: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
}

export interface CweClassification {
  cwe_classification: Record<string, number>;
  total_cwe_types: number;
  total_findings: number;
}
