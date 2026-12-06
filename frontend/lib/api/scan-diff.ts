import { apiClient } from './client';
import { tenantConfig } from './tenant';

export type ScanDiffType = 'sast' | 'sca' | 'secrets';

export interface ScanDiffRequest {
  scan_type: ScanDiffType;
  baseline_scan_id: string;
  current_scan_id: string;
  persist?: boolean;
}

export interface ScanDiffSummary {
  newly_introduced_count: number;
  fixed_count: number;
  persisted_count: number;
  unmatched_baseline_count: number;
  unmatched_current_count: number;
}

export interface ScanDiffResult {
  diff_id: string | null;
  scan_type: ScanDiffType;
  baseline_scan_id: string;
  current_scan_id: string;
  newly_introduced: Record<string, unknown>[];
  fixed: Record<string, unknown>[];
  persisted: Record<string, unknown>[];
  unmatched_baseline: Record<string, unknown>[];
  unmatched_current: Record<string, unknown>[];
  summary: ScanDiffSummary;
  created_at?: number;
}

export const scanDiffApi = {
  /**
   * Compare two already-stored scans of the same type (sast/sca/secrets),
   * returning which findings are newly introduced, fixed, or persisted.
   */
  async create(request: ScanDiffRequest): Promise<ScanDiffResult> {
    return apiClient.post<ScanDiffResult>('/scan-diff', request, tenantConfig());
  },

  /**
   * Retrieve a previously computed (persist: true) diff by its diff_id.
   */
  async get(diffId: string): Promise<ScanDiffResult> {
    return apiClient.get<ScanDiffResult>(`/scan-diff/${diffId}`, tenantConfig());
  },
};
