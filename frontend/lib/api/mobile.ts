import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';
import { tenantConfig, tenantUrl } from './tenant';

export type MobilePlatform = 'android' | 'ios';

export interface MobileFinding {
  rule_id: string;
  category: 'permissions' | 'exposure' | 'transport_security' | 'hardcoded_secret' | 'binary_hardening';
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  platform: MobilePlatform;
  location: string;
  evidence: string;
  title?: string;
  confidence?: 'low' | 'medium' | 'high';
  validation_status?: 'detected' | 'needs_review' | 'static_verified' | 'protected' | 'inconclusive';
  exploitability?: string;
  remediation?: string;
  evidence_items?: { type: string; file?: string; line?: number; class?: string; method?: string; offset_units?: number; detail: string }[];
  evidence_sha256?: string;
}

export interface MobileGuard {
  permission: string | null;
  source: string;
  strength: 'none' | 'weak' | 'strong' | 'unverified';
  detail: string;
}

export interface MobileComponent {
  type: 'activity' | 'activity-alias' | 'service' | 'receiver' | 'provider';
  name: string;
  line: number;
  declared_exported: boolean | null;
  exported: boolean | null;
  export_reason: string;
  exposure: 'exposed' | 'protected' | 'undetermined' | 'not_exported' | 'disabled';
  protection: { strength: string; detail: string };
  guard: MobileGuard;
  read_guard: MobileGuard | null;
  write_guard: MobileGuard | null;
  grant_uri_permissions: boolean;
  authorities: string[];
  target_activity: string | null;
  intent_filters: { line: number; actions: string[]; categories: string[]; data: Record<string, string>[] }[];
  issues: string[];
}

export interface MobilePermission {
  name: string;
  protection_level: string;
  special_access: boolean;
  grant: string;
  notes: string[];
}

export type RiskBand = 'clean' | 'minor concerns' | 'notable concerns' | 'significant concerns';

export interface MobileResults {
  filename: string;
  platform: MobilePlatform;
  package_identifier: string;
  version: string;
  permissions: string[];
  capabilities: string[];
  indicators: string[];
  truncated: boolean;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  summary: string;
  risk_score: number;
  risk_band: RiskBand;
  metadata: Record<string, any>;
  findings: MobileFinding[];
  // Android scans from the shared analysis engine; absent on older scans and iOS.
  scan_status?: 'completed' | 'partial';
  artifact?: { sha256: string; size: number };
  stages?: { name: string; status: 'passed' | 'partial' | 'failed' | 'skipped' | 'unsupported' | 'timeout'; detail: string; error: string; duration_ms: number }[];
  rules?: { check: string; title: string; status: 'passed' | 'findings' | 'skipped' | 'inconclusive' | 'error'; evaluated: number; matched: number; reason: string }[];
  risk?: { score: number; total_penalty: number; provisional: boolean; incomplete_stages: string[]; formula: string; breakdown: { rule_id: string; findings: number; penalty: number }[] };
  components?: MobileComponent[];
  permission_details?: MobilePermission[];
  permission_summary?: Record<string, number>;
  signing?: { signed: boolean; schemes: string[]; certificates: { scheme: string; sha256: string; subject?: string }[]; signature_verification: string };
  limitations?: string[];
  duration_ms?: number;
}

export interface MobileStatistics {
  platform?: MobilePlatform;
  package_identifier?: string;
  finding_count?: number | null;
  counts_by_category?: Record<string, number>;
  counts_by_severity?: Record<string, number>;
  risk_score?: number;
  risk_band?: RiskBand;
}

export interface MobileScan {
  scan_id: string;
  platform: MobilePlatform;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: MobileResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string; stages?: MobileResults['stages'] };
  created_at: number;
  updated_at: number;
}

export interface MobileProgress {
  scan_id: string;
  platform: MobilePlatform;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: MobileStatistics;
  created_at: number;
  updated_at: number;
}

export interface MobileListItem {
  scan_id: string;
  platform: MobilePlatform;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: MobileStatistics;
  created_at: number;
  updated_at: number;
}

export const mobileApi = {
  async analyzeApk(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ scan_id: string; status: string; message: string }> {
    return apiClient.upload(tenantUrl('/mobile/analyze/apk'), file, onProgress, 15 * 60 * 1000);
  },

  async decompileApk(
    file: File,
    onProgress?: (pct: number) => void,
  ): Promise<Record<string, any>> {
    return apiClient.upload(tenantUrl('/mobile/analyze/apk/decompile'), file, onProgress, 15 * 60 * 1000);
  },

  async analyzeIpa(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ scan_id: string; status: string; message: string }> {
    return apiClient.upload(tenantUrl('/mobile/analyze/ipa'), file, onProgress, 15 * 60 * 1000);
  },

  async get(scanId: string): Promise<MobileScan> {
    return apiClient.get<MobileScan>(`/mobile/${scanId}`, tenantConfig());
  },

  async getProgress(scanId: string): Promise<MobileProgress> {
    return apiClient.get<MobileProgress>(`/mobile/${scanId}/progress`, tenantConfig());
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/mobile/${scanId}`, tenantConfig());
  },

  async exportPdf(scanId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/mobile/${scanId}/export.pdf`, {
      responseType: 'blob',
      params: tenantConfig().params,
    });
    return response.data;
  },

  async list(params?: {
    platform?: MobilePlatform;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<MobileListItem[]> {
    return apiClient.get<MobileListItem[]>('/mobile', tenantConfig({ params })).then((res) => asArray<MobileListItem>(res));
  },

  /** Frida availability (gated by SIORF_MOBILE_DYNAMIC_ENABLED + the frida package). */
  async dynamicStatus(): Promise<MobileDynamicStatus> {
    return apiClient.get<MobileDynamicStatus>('/mobile/dynamic/status');
  },

  async dynamicDevices(): Promise<MobileDynamicStatus & { success: boolean; devices: Array<{ id: string | null; name: string | null; type: string }> }> {
    return apiClient.get('/mobile/dynamic/devices');
  },

  /** Probe-attach to a process; the server detaches straight away and never fakes success. */
  async dynamicAttach(body: { target: string; device_id: string; spawn?: boolean }): Promise<
    MobileDynamicStatus & { success: boolean; attached: boolean; pid: number | null; target: string }
  > {
    return apiClient.post('/mobile/dynamic/attach', body);
  },
};

export interface MobileDynamicStatus {
  available: boolean;
  enabled: boolean;
  frida_installed: boolean;
  env_flag: string;
  message: string;
}
